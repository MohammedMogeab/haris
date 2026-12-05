//! Installed Debian and Ubuntu packages from `var/lib/dpkg/status` (or a file in
//! `var/lib/dpkg/status.d/` on distroless images).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use haris_types::Package;
use haris_version::deb;
use regex::Regex;

/// Where dpkg records installed packages.
pub const STATUS_FILE: &str = "var/lib/dpkg/status";
/// Per-package status files on distroless images.
pub const STATUS_DIR: &str = "var/lib/dpkg/status.d/";

/// A block larger than this cannot be read (as with dpkg's own tooling limits).
const MAX_BLOCK: usize = 128 * 1024;

/// `Source: name (version)`; the version is optional.
static SOURCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<name>[^\t\n\x0C\r ]*)( \((?P<version>.*)\))?").expect("valid regex")
});

/// The status file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Header fields of one package block. Keys are matched case-insensitively.
#[derive(Debug, Default)]
struct Header(Vec<(String, String)>);

impl Header {
    /// The first value of `key`, or "".
    fn get(&self, key: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map_or("", |(_, v)| v.as_str())
    }
}

/// A byte allowed in a header field name.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses `Key: value` lines; lines starting with a space or tab continue the previous
/// value (joined with one space). Returns `None` for a malformed block.
fn parse_header(block: &str) -> Option<Header> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = block
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if lines.first().is_some_and(|l| l.starts_with([' ', '\t'])) {
        return None;
    }
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line.is_empty() {
            break;
        }
        // Fold continuation lines.
        let mut full = line.trim_end_matches([' ', '\t']).to_string();
        while i < lines.len() && lines[i].starts_with([' ', '\t']) {
            let cont = lines[i].trim_matches([' ', '\t']);
            full.push(' ');
            full.push_str(cont);
            i += 1;
        }
        let (key, value) = full.split_once(':')?;
        if key.is_empty() {
            continue;
        }
        if !key.bytes().all(is_token_byte) {
            return None;
        }
        fields.push((
            key.to_string(),
            value.trim_start_matches([' ', '\t']).to_string(),
        ));
    }
    Some(Header(fields))
}

/// `deinstall` or `purge` in the `Status` field means the package is not installed.
fn is_installed(status: &str) -> bool {
    !status
        .split_whitespace()
        .any(|s| s == "deinstall" || s == "purge")
}

/// Package names from `Depends`, without version requirements or alternatives:
/// `passwd, debconf (>= 0.5) | debconf-2.0` → `passwd`, `debconf`, `debconf-2.0`.
fn parse_depends(s: &str) -> Vec<String> {
    let mut deps: Vec<String> = Vec::new();
    for dep in s.split(',') {
        for d in dep.split('|') {
            let d = d.split_once('(').map_or(d, |(name, _)| name).trim();
            if !deps.iter().any(|x| x == d) {
                deps.push(d.to_string());
            }
        }
    }
    deps
}

fn parse_package(h: &Header) -> Option<Package> {
    if !is_installed(h.get("Status")) {
        return None;
    }
    let name = h.get("Package");
    let raw_version = h.get("Version");
    if name.is_empty() || raw_version.is_empty() {
        return None;
    }
    let (mut src_name, mut src_version) = (String::new(), String::new());
    let source = h.get("Source");
    if !source.is_empty() {
        if let Some(c) = SOURCE_RE.captures(source) {
            src_name = c.name("name").map_or("", |m| m.as_str()).trim().to_string();
            src_version = c
                .name("version")
                .map_or("", |m| m.as_str())
                .trim()
                .to_string();
        }
    }
    // dpkg derives the source name and version from the binary package when absent.
    if src_name.is_empty() {
        src_name = name.to_string();
    }
    if src_version.is_empty() {
        src_version = raw_version.to_string();
    }
    let v = deb::Version::parse(raw_version).ok()?;
    let sv = deb::Version::parse(&src_version).ok()?;
    Some(Package {
        id: format!("{name}@{raw_version}"),
        name: name.to_string(),
        version: v.upstream().to_string(),
        epoch: v.epoch(),
        release: v.revision().to_string(),
        src_name,
        src_version: sv.upstream().to_string(),
        src_epoch: sv.epoch(),
        src_release: sv.revision().to_string(),
        maintainer: h.get("Maintainer").to_string(),
        arch: h.get("Architecture").to_string(),
        depends_on: parse_depends(h.get("Depends")),
        ..Package::default()
    })
}

/// Parses a dpkg status file into installed packages, sorted by ID.
///
/// Blocks are separated by blank lines. Malformed blocks, removed packages and invalid
/// versions are skipped. Dependencies are resolved to the IDs of installed packages.
pub fn parse_status(data: &[u8]) -> Result<Vec<Package>, Error> {
    let text = String::from_utf8_lossy(data);
    // By ID; a later block with the same ID replaces an earlier one.
    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    // Package name → ID of the last package with that name.
    let mut ids: BTreeMap<String, String> = BTreeMap::new();

    let mut rest: &str = &text;
    while !rest.is_empty() {
        let (block, next) = match rest.find("\n\n") {
            Some(i) => (&rest[..i], &rest[i + 2..]),
            None => (rest, ""),
        };
        rest = next;
        if block.len() > MAX_BLOCK {
            return Err(Error("scan error: package entry too long".into()));
        }
        let Some(header) = parse_header(block) else {
            continue;
        };
        if let Some(pkg) = parse_package(&header) {
            ids.insert(pkg.name.clone(), pkg.id.clone());
            pkgs.insert(pkg.id.clone(), pkg);
        }
    }

    // Resolve dependency names to installed package IDs.
    let mut out: Vec<Package> = pkgs.into_values().collect();
    for pkg in &mut out {
        let mut deps: Vec<String> = pkg
            .depends_on
            .iter()
            .filter_map(|d| ids.get(d).cloned())
            .collect();
        deps.sort();
        pkg.depends_on = deps;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_continuation_lines_and_rejects_bad_blocks() {
        let h = parse_header("Package: a\nDescription: one\n two\n\tthree\nVersion: 1").unwrap();
        assert_eq!(h.get("description"), "one two three");
        assert_eq!(h.get("VERSION"), "1");
        assert!(parse_header(" leading space").is_none());
        assert!(parse_header("no colon here").is_none());
        assert!(parse_header("bad key: x").is_none());
    }

    #[test]
    fn depends_names() {
        assert_eq!(
            parse_depends("passwd, debconf (>= 0.5) | debconf-2.0, passwd"),
            ["passwd", "debconf", "debconf-2.0"]
        );
    }

    #[test]
    fn skips_removed_packages_and_reads_source() {
        let data = b"Package: a\nStatus: install ok installed\nVersion: 1:2.0-3\n\
Source: asrc (1:2.0-1)\nDepends: b (>= 1), missing\nArchitecture: amd64\n\n\
Package: b\nStatus: install ok installed\nVersion: 1.0\n\n\
Package: c\nStatus: deinstall ok config-files\nVersion: 1.0\n";
        let pkgs = parse_status(data).unwrap();
        let ids: Vec<_> = pkgs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["a@1:2.0-3", "b@1.0"]);
        let a = &pkgs[0];
        assert_eq!(
            (a.version.as_str(), a.epoch, a.release.as_str()),
            ("2.0", 1, "3")
        );
        assert_eq!((a.src_name.as_str(), a.src_release.as_str()), ("asrc", "1"));
        assert_eq!(a.depends_on, ["b@1.0"]);
        assert_eq!(a.arch, "amd64");
    }
}
