//! Parser for `yarn.lock` (Yarn classic v1 and Yarn Berry v2+).

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use haris_types::{Dependency, LangType, Location, Package, sort_dependencies, sort_packages};
use regex::Regex;

use crate::{Error, ParseResult, Parser, package_id};

// `\s` and `\S` are spelled out as ASCII classes.
static PATTERN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^[\t\n\x0C\r ]?\\?"?(?P<package>[^\t\n\x0C\r ]+?)@(?:(?P<protocol>[^\t\n\x0C\r ]+?):)?(?P<version>.+?)\\?"?:?$"#,
    )
    .expect("valid regex")
});
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^"?version:?"?[\t\n\x0C\r ]+"?(?P<version>[^"]+)"?"#).expect("valid regex")
});
static DEPENDENCY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"[\t\n\x0C\r ]{4,}"?(?P<package>.+?)"?:?[\t\n\x0C\r ]"?(?:(?P<protocol>[^\t\n\x0C\r ]+?):)?(?P<version>[^"]+)"?"#,
    )
    .expect("valid regex")
});

/// Parses `yarn.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct YarnParser;

/// Package ID → the version patterns that resolve to it,
/// e.g. `@babel/helper-regex@7.4.4` → [`@babel/helper-regex@^7.0.0`, `@babel/helper-regex@^7.4.4`].
pub type Patterns = BTreeMap<String, Vec<String>>;

fn yarn_id(name: &str, version: &str) -> String {
    package_id(LangType::Yarn, name, version)
}

impl Parser for YarnParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        self.parse_with_patterns(input).map(|(res, _)| res)
    }
}

#[derive(Debug, Default)]
struct Library {
    patterns: Vec<String>,
    name: String,
    version: String,
    location: Location,
}

impl YarnParser {
    pub fn new() -> Self {
        YarnParser
    }

    /// Parses the file and also returns, for each package, the patterns that resolve to it.
    /// Callers use the patterns to match `package.json` ranges to locked packages.
    pub fn parse_with_patterns(&self, input: &[u8]) -> Result<(ParseResult, Patterns), Error> {
        let text = String::from_utf8_lossy(input);
        let mut line_number = 1;
        let mut pkgs = Vec::new();
        // Pattern → package ID, e.g. `ajv@^6.5.5` → `ajv@6.10.0`.
        let mut pattern_ids: HashMap<String, String> = HashMap::new();
        let mut id_patterns: Patterns = BTreeMap::new();
        // Package ID → dependency patterns, in file order of the packages.
        let mut depends_on: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for block in blocks(&text) {
            let (lib, deps, new_line) = parse_block(block, line_number);
            line_number = new_line + 2;
            let Some(lib) = lib else { continue };

            let id = yarn_id(&lib.name, &lib.version);
            pkgs.push(Package {
                id: id.clone(),
                name: lib.name,
                version: lib.version,
                locations: vec![lib.location],
                ..Package::default()
            });
            for pattern in &lib.patterns {
                pattern_ids.insert(pattern.clone(), id.clone());
                if !deps.is_empty() {
                    depends_on.insert(id.clone(), deps.clone());
                }
            }
            id_patterns.insert(id, lib.patterns);
        }

        // Replace dependency patterns with package IDs.
        let mut deps: Vec<Dependency> = depends_on
            .into_iter()
            .map(|(id, patterns)| Dependency {
                id,
                depends_on: patterns
                    .iter()
                    .map(|p| pattern_ids.get(p).cloned().unwrap_or_default())
                    .collect(),
            })
            .collect();
        sort_packages(&mut pkgs);
        sort_dependencies(&mut deps);
        Ok((
            ParseResult {
                packages: pkgs,
                dependencies: deps,
            },
            id_patterns,
        ))
    }
}

/// Splits the file into blocks separated by a blank line (`\n\n`, else `\r\n\r\n`).
fn blocks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(i) = rest.find("\n\n") {
            out.push(&rest[..i]);
            rest = &rest[i + 2..];
        } else if let Some(i) = rest.find("\r\n\r\n") {
            out.push(&rest[..i]);
            rest = &rest[i + 4..];
        } else {
            out.push(rest);
            rest = "";
        }
    }
    out
}

/// Lines split on `\n`, each without a trailing `\r`. A final newline adds no empty line.
fn lines(block: &str) -> Vec<&str> {
    let mut v: Vec<&str> = block.split('\n').collect();
    if v.last() == Some(&"") {
        v.pop();
    }
    v.into_iter()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// Parses one block starting at `line_num`. Returns the package (if the block holds one),
/// its dependency patterns, and the number of the block's last line.
fn parse_block(block: &str, line_num: usize) -> (Option<Library>, Vec<String>, usize) {
    let lines = lines(block);
    let mut consumed = 0;
    let mut empty_lines = 0;
    let mut skip_block = false;
    let mut failed = false;
    let mut lib = Library::default();
    let mut deps = Vec::new();

    let mut iter = lines.iter();
    while let Some(&line) = iter.next() {
        consumed += 1;
        if line.is_empty() {
            empty_lines += 1;
            continue;
        }
        if line.starts_with('#') || skip_block {
            continue;
        }
        if line.starts_with("__metadata") {
            skip_block = true;
            continue;
        }

        // Fields are indented by two spaces and nested keys by four or more.
        let indent = line.len() - line.trim_start_matches(' ').len();
        let line = line.trim();
        let line = line.strip_prefix('"').unwrap_or(line);

        if indent == 2 && line.starts_with("version") {
            match get_version(line) {
                Some(v) => lib.version = v,
                None => {
                    lib.version.clear();
                    skip_block = true;
                    failed = true;
                }
            }
            continue;
        }
        if indent == 2 && line.starts_with("dependencies:") {
            // Reads dependency lines; the line that ends the list is consumed too.
            deps.clear();
            for &dep_line in iter.by_ref() {
                consumed += 1;
                match get_dependency(dep_line) {
                    Some((name, version)) => deps.push(yarn_id(&name, &version)),
                    None => break,
                }
            }
            continue;
        }
        if indent != 0 {
            // Only the block header holds package patterns.
            continue;
        }

        if let Some((name, protocol, patterns)) = parse_package_patterns(line) {
            if !valid_protocol(&protocol) {
                skip_block = true;
                if !ignore_protocol(&protocol) {
                    // Unknown protocol: keep counting lines, then drop the block.
                    failed = true;
                }
                continue;
            }
            lib.patterns = patterns;
            lib.name = name;
        }
    }

    let last_line = (line_num + consumed).saturating_sub(1);
    if failed || lib.name.is_empty() {
        return (None, Vec::new(), last_line);
    }
    lib.location = Location {
        start_line: line_num + empty_lines,
        end_line: last_line,
    };
    (Some(lib), deps, last_line)
}

/// Splits a header like `"a@^1.0.0", "a@^1.2.0":` into the package name, the protocol of
/// the first pattern, and a package ID per pattern.
fn parse_package_patterns(target: &str) -> Option<(String, String, Vec<String>)> {
    let mut split = target.split(", ");
    let first = split.next()?;
    let (name, protocol, _) = parse_pattern(first)?;
    let patterns = target
        .split(", ")
        .map(|p| {
            let version = parse_pattern(p).map(|(_, _, v)| v).unwrap_or_default();
            yarn_id(&name, &version)
        })
        .collect();
    Some((name, protocol, patterns))
}

fn group(caps: &regex::Captures<'_>, name: &str) -> String {
    caps.name(name).map_or("", |m| m.as_str()).to_string()
}

fn parse_pattern(target: &str) -> Option<(String, String, String)> {
    let caps = PATTERN_RE.captures(target)?;
    Some((
        group(&caps, "package"),
        group(&caps, "protocol"),
        group(&caps, "version"),
    ))
}

fn get_version(target: &str) -> Option<String> {
    VERSION_RE.captures(target).map(|c| group(&c, "version"))
}

/// A dependency line. Lines with a non-npm protocol give an empty name and version.
fn get_dependency(target: &str) -> Option<(String, String)> {
    let caps = DEPENDENCY_RE.captures(target)?;
    if !valid_protocol(&group(&caps, "protocol")) {
        return Some((String::new(), String::new()));
    }
    Some((group(&caps, "package"), group(&caps, "version")))
}

/// Only npm packages are scanned.
fn valid_protocol(protocol: &str) -> bool {
    matches!(protocol, "npm" | "")
}

/// Protocols for packages that are not from a registry; they are skipped silently.
fn ignore_protocol(protocol: &str) -> bool {
    matches!(
        protocol,
        "workspace"
            | "patch"
            | "file"
            | "link"
            | "portal"
            | "github"
            | "git"
            | "git+ssh"
            | "git+http"
            | "git+https"
            | "git+file"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_blocks() {
        assert_eq!(blocks("a\n\nb\n\n\nc"), ["a", "b", "\nc"]);
        assert_eq!(blocks("a\r\n\r\nb"), ["a", "b"]);
    }

    #[test]
    fn pattern_parts() {
        assert_eq!(
            parse_pattern(r#"@babel/code-frame@^7.0.0", "#.trim_end_matches(", ")),
            Some(("@babel/code-frame".into(), String::new(), "^7.0.0".into()))
        );
        assert_eq!(
            parse_pattern(r#""@babel/core@npm:7.12.3":"#),
            Some(("@babel/core".into(), "npm".into(), "7.12.3".into()))
        );
    }

    #[test]
    fn dependency_lines() {
        assert_eq!(
            get_dependency(r#"    "@babel/highlight" "^7.10.4""#),
            Some(("@babel/highlight".into(), "^7.10.4".into()))
        );
        assert_eq!(
            get_dependency("    js-tokens: ^4.0.0"),
            Some(("js-tokens".into(), "^4.0.0".into()))
        );
        assert_eq!(get_dependency("  resolved \"x\""), None);
    }
}
