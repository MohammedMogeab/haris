//! Packages from `go.mod`.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use haris_types::{
    Dependency, ExternalRef, LangType, Package, RefType, Relationship, sort_packages,
};
use haris_version::gosemver as semver;

use super::modfile::{self, canonical_version};
use crate::{Error, ParseResult, Parser, package_id};

static MAJOR_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(/v[0-9]+)$").expect("valid regex"));
static GOPKG_IN_WITH_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^gopkg\.in/([^/]+)/([^.]+)\..*$").expect("valid regex"));
static GOPKG_IN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^gopkg\.in/([^.]+)\..*$").expect("valid regex"));
static ECHO_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\+echo\.(0|[1-9][0-9]*)(\.|$)").expect("valid regex"));

/// Parses `go.mod` files.
#[derive(Debug, Clone, Copy, Default)]
pub struct GoModParser {
    /// Apply `replace` directives (only meaningful for the main module).
    replace: bool,
    /// Report the minimum Go toolchain as a `stdlib` package.
    use_min_version: bool,
}

impl GoModParser {
    pub fn new(replace: bool, use_min_version: bool) -> Self {
        GoModParser {
            replace,
            use_min_version,
        }
    }
}

/// The source repository of well-known module hosts.
fn vcs_url(path: &str) -> Option<String> {
    if path.starts_with("github.com/") {
        return Some(format!("https://{}", MAJOR_SUFFIX_RE.replace_all(path, "")));
    }
    if GOPKG_IN_WITH_USER_RE.is_match(path) {
        return Some(format!(
            "https://{}",
            GOPKG_IN_WITH_USER_RE.replace_all(path, "github.com/$1/$2")
        ));
    }
    if GOPKG_IN_RE.is_match(path) {
        return Some(format!(
            "https://{}",
            GOPKG_IN_RE.replace_all(path, "github.com/go-$1/$1")
        ));
    }
    None
}

fn external_refs(path: &str) -> Vec<ExternalRef> {
    vcs_url(path)
        .map(|url| {
            vec![ExternalRef {
                ref_type: RefType::Vcs,
                url,
            }]
        })
        .unwrap_or_default()
}

fn id(name: &str, version: &str) -> String {
    package_id(LangType::GoModule, name, version)
}

/// Keeps `+echo.N` builds (used by some forks) instead of dropping build metadata.
fn version_fixer(path: &str, version: &str) -> Result<String, String> {
    if semver::is_valid(version) && ECHO_VERSION_RE.is_match(version) {
        return Ok(version.to_string());
    }
    let canonical = canonical_version(version);
    if !canonical.is_empty() {
        return Ok(canonical);
    }
    Err(format!(
        "invalid version {version:?} of {path}: must be of the form v1.2.3"
    ))
}

fn parse_mod_file(data: &[u8]) -> Result<modfile::ModFile, modfile::Error> {
    let f = modfile::parse(data, None)?;
    if !data.windows(6).any(|w| w == b"+echo.") {
        return Ok(f);
    }
    // Retracted versions would go through the fixer too; blank them out.
    let mut data = data.to_vec();
    for &(start, end) in &f.retract_spans {
        let end = end.min(data.len());
        for b in &mut data[start..end] {
            *b = b' ';
        }
    }
    modfile::parse(&data, Some(version_fixer))
}

/// Go toolchain versions, `1.21.0`, `1.21rc1`; ordering as in `go/version`.
mod gover {
    use std::cmp::Ordering;

    #[derive(Default, PartialEq, Eq)]
    struct Version<'a> {
        major: &'a str,
        minor: &'a str,
        patch: &'a str,
        kind: &'a str,
        pre: &'a str,
    }

    fn cut_int(x: &str) -> Option<(&str, &str)> {
        let i = x.bytes().take_while(u8::is_ascii_digit).count();
        if i == 0 || (x.starts_with('0') && i != 1) {
            return None;
        }
        Some(x.split_at(i))
    }

    fn parse(x: &str) -> Version<'_> {
        (|| {
            let mut v = Version::default();
            let (major, x) = cut_int(x)?;
            v.major = major;
            if x.is_empty() {
                v.minor = "0";
                v.patch = "0";
                return Some(v);
            }
            let (minor, x) = cut_int(x.strip_prefix('.')?)?;
            v.minor = minor;
            if x.is_empty() {
                if cmp_int(v.minor, "21") == Ordering::Less {
                    v.patch = "0";
                }
                return Some(v);
            }
            if let Some(rest) = x.strip_prefix('.') {
                let (patch, rest) = cut_int(rest)?;
                if !rest.is_empty() {
                    return None;
                }
                v.patch = patch;
                return Some(v);
            }
            let i = x.bytes().take_while(|c| !c.is_ascii_digit()).count();
            if i == 0 || !x[..i].bytes().all(|c| c.is_ascii_lowercase()) {
                return None;
            }
            let (kind, x) = x.split_at(i);
            v.kind = kind;
            if x.is_empty() {
                return Some(v);
            }
            let (pre, x) = cut_int(x)?;
            if !x.is_empty() {
                return None;
            }
            v.pre = pre;
            Some(v)
        })()
        .unwrap_or_default()
    }

    fn cmp_int(x: &str, y: &str) -> Ordering {
        x.len().cmp(&y.len()).then_with(|| x.cmp(y))
    }

    fn strip_go(v: &str) -> &str {
        let v = v.split('-').next().unwrap_or(v);
        v.strip_prefix("go").unwrap_or("")
    }

    /// Compares `go1.21rc1`-style versions; invalid ones sort first.
    pub fn compare(x: &str, y: &str) -> Ordering {
        let (a, b) = (parse(strip_go(x)), parse(strip_go(y)));
        cmp_int(a.major, b.major)
            .then_with(|| cmp_int(a.minor, b.minor))
            .then_with(|| cmp_int(a.patch, b.patch))
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| cmp_int(a.pre, b.pre))
    }
}

/// `major.minor` below `major_ver.minor_ver` (with the reference's loose check).
fn less_than(ver: &str, major_ver: i64, minor_ver: i64) -> bool {
    let ss: Vec<&str> = ver.split('.').collect();
    if ver.is_empty() || ss.len() != 2 {
        return false;
    }
    let (Ok(major), Ok(minor)) = (ss[0].parse::<i64>(), ss[1].parse::<i64>()) else {
        return false;
    };
    major <= major_ver && minor < minor_ver
}

fn toolchain_version_from_go_line(ver: &str) -> String {
    let ss: Vec<&str> = ver.split('.').collect();
    let (major_minor, full) = if ss.len() > 2 {
        (ss[..2].join("."), ver.to_string())
    } else if let Some((v, _)) = ver.split_once("rc") {
        (v.to_string(), ver.to_string())
    } else {
        (ver.to_string(), format!("{ver}.0"))
    };
    if less_than(&major_minor, 1, 21) {
        return String::new();
    }
    full
}

/// The minimum toolchain: the `toolchain` directive, else the `go` line from Go 1.21.
fn toolchain_version(toolchain: Option<&str>, go: Option<&str>) -> String {
    if let Some(name) = toolchain.filter(|n| !n.is_empty()) {
        let name = name.split('-').next().unwrap_or(name);
        return name.strip_prefix("go").unwrap_or(name).to_string();
    }
    go.map(toolchain_version_from_go_line).unwrap_or_default()
}

impl GoModParser {
    /// Parses `go.mod`; also reports whether indirect requirements were skipped (Go before
    /// 1.17 does not list them, so `go.sum` is needed for a full list).
    pub fn parse_go_mod(&self, input: &[u8]) -> Result<(ParseResult, bool), Error> {
        let f = parse_mod_file(input).map_err(|e| Error::Format {
            line: e.line,
            message: format!("go.mod parse error: {}", e.message),
        })?;
        let go_version = f.go.as_deref().filter(|v| !v.is_empty()).unwrap_or("1.16");
        let skip_indirect = gover::compare(&format!("go{go_version}"), "go1.17").is_lt();

        let mut pkgs: HashMap<String, Package> = HashMap::new();
        if self.use_min_version {
            let v = toolchain_version(f.toolchain.as_deref(), f.go.as_deref());
            if !v.is_empty() {
                pkgs.insert(
                    "stdlib".into(),
                    Package {
                        id: id("stdlib", &v),
                        name: "stdlib".into(),
                        version: format!("v{v}"),
                        relationship: Relationship::Direct,
                        ..Package::default()
                    },
                );
            }
        }
        for r in &f.require {
            if skip_indirect && r.indirect {
                continue;
            }
            pkgs.insert(
                r.path.clone(),
                Package {
                    id: id(&r.path, &r.version),
                    name: r.path.clone(),
                    version: r.version.clone(),
                    relationship: if r.indirect {
                        Relationship::Indirect
                    } else {
                        Relationship::Direct
                    },
                    external_references: external_refs(&r.path),
                    ..Package::default()
                },
            );
        }
        if self.replace {
            for rep in &f.replace {
                let Some(old) = pkgs.get(&rep.old_path) else {
                    continue;
                };
                if !rep.old_version.is_empty() && old.version != rep.old_version {
                    continue;
                }
                let relationship = old.relationship;
                pkgs.remove(&rep.old_path);
                // A local directory replacement is not a published module.
                if rep.new_version.is_empty() {
                    continue;
                }
                pkgs.insert(
                    rep.new_path.clone(),
                    Package {
                        id: id(&rep.new_path, &rep.new_version),
                        name: rep.new_path.clone(),
                        version: rep.new_version.clone(),
                        relationship,
                        external_references: external_refs(&rep.new_path),
                        ..Package::default()
                    },
                );
            }
        }

        let mut dependencies = Vec::new();
        if let Some(path) = &f.module {
            let root = Package {
                id: id(path, ""),
                name: path.clone(),
                external_references: external_refs(path),
                relationship: Relationship::Root,
                ..Package::default()
            };
            let mut depends_on: Vec<String> = pkgs
                .values()
                .filter(|p| p.relationship == Relationship::Direct)
                .map(|p| p.id.clone())
                .collect();
            depends_on.sort();
            dependencies.push(Dependency {
                id: root.id.clone(),
                depends_on,
            });
            pkgs.insert(root.name.clone(), root);
        }
        let mut packages: Vec<Package> = pkgs.into_values().collect();
        sort_packages(&mut packages);
        Ok((
            ParseResult {
                packages,
                dependencies,
            },
            skip_indirect,
        ))
    }
}

/// Adds modules listed only in `go.sum` as indirect dependencies (needed before Go 1.17,
/// when `go.mod` did not list them). The highest version of each module is used.
pub fn merge_go_sum(packages: &mut Vec<Package>, entries: &[super::gosum::Entry]) {
    if entries.is_empty() {
        return;
    }
    let mut latest: HashMap<&str, &str> = HashMap::new();
    for e in entries {
        let v = latest.entry(e.path.as_str()).or_insert(e.version.as_str());
        if semver::compare(&e.version, v).is_gt() {
            *v = e.version.as_str();
        }
    }
    let known: std::collections::HashSet<String> =
        packages.iter().map(|p| p.name.clone()).collect();
    for (name, version) in latest {
        if known.contains(name) {
            continue;
        }
        packages.push(Package {
            id: id(name, version),
            name: name.to_string(),
            version: version.to_string(),
            relationship: Relationship::Indirect,
            ..Package::default()
        });
    }
    sort_packages(packages);
}

impl Parser for GoModParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        self.parse_go_mod(input).map(|(r, _)| r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_versions() {
        use std::cmp::Ordering::*;
        assert_eq!(gover::compare("go1.16", "go1.17"), Less);
        assert_eq!(gover::compare("go1.17", "go1.17"), Equal);
        assert_eq!(gover::compare("go1.21rc1", "go1.21.0"), Less);
        assert_eq!(gover::compare("go1.21", "go1.21.0"), Less);
        // Invalid versions sort first.
        assert_eq!(gover::compare("go1.21.0rc1", "go1.17"), Less);
    }

    #[test]
    fn toolchain_versions() {
        assert_eq!(toolchain_version(Some("go1.22.3"), Some("1.21")), "1.22.3");
        assert_eq!(toolchain_version(Some("go1.22.3-custom"), None), "1.22.3");
        assert_eq!(toolchain_version(None, Some("1.21")), "1.21.0");
        assert_eq!(toolchain_version(None, Some("1.22.1")), "1.22.1");
        assert_eq!(toolchain_version(None, Some("1.21rc2")), "1.21rc2");
        assert_eq!(toolchain_version(None, Some("1.20")), "");
        assert_eq!(toolchain_version(None, None), "");
    }

    #[test]
    fn go_sum_adds_missing_modules_at_their_highest_version() {
        let (mut r, skip) = GoModParser::new(true, false)
            .parse_go_mod(
                b"module m
go 1.16
require a.com/x v1.0.0
",
            )
            .unwrap();
        assert!(skip);
        let sum = super::super::gosum::parse(
            b"a.com/x v0.9.0 h1:a=
b.com/y v1.2.0 h1:b=
b.com/y v1.10.0/go.mod h1:c=
",
        );
        merge_go_sum(&mut r.packages, &sum);
        let got: Vec<(&str, &str, Relationship)> = r
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.relationship))
            .collect();
        assert_eq!(
            got,
            [
                ("m", "", Relationship::Root),
                ("a.com/x", "v1.0.0", Relationship::Direct),
                ("b.com/y", "v1.10.0", Relationship::Indirect),
            ]
        );
    }

    #[test]
    fn vcs_urls() {
        assert_eq!(
            vcs_url("github.com/a/b/v2").as_deref(),
            Some("https://github.com/a/b")
        );
        assert_eq!(
            vcs_url("gopkg.in/yaml.v3").as_deref(),
            Some("https://github.com/go-yaml/yaml")
        );
        assert_eq!(
            vcs_url("gopkg.in/user/pkg.v1").as_deref(),
            Some("https://github.com/user/pkg")
        );
        assert_eq!(vcs_url("golang.org/x/mod"), None);
    }
}
