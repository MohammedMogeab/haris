//! Installed Alpine packages from the apk database (`lib/apk/db/installed`).
//!
//! Each package is a paragraph of `X:value` lines; see
//! <https://wiki.alpinelinux.org/wiki/Apk_spec>. Licences and file lists are not read yet.

use std::collections::{HashMap, HashSet};

use haris_types::Package;
use haris_version::apk;

/// Where apk records installed packages.
pub const INSTALLED_FILES: [&str; 2] = ["lib/apk/db/installed", "usr/lib/apk/db/installed"];

/// Longest line the reader accepts; reading stops at a longer one.
const MAX_LINE: usize = 64 * 1024;

fn is_empty(pkg: &Package) -> bool {
    pkg.name.is_empty() || pkg.version.is_empty()
}

/// Drops a version requirement: `so:libssl.so.1.1=1.1` → `so:libssl.so.1.1`,
/// `musl>=1.2` → `musl`, `python3~3.12` → `python3`.
fn trim_requirement(s: &str) -> &str {
    s.find(['<', '>', '=', '~']).map_or(s, |i| &s[..i])
}

/// Parses the apk installed database into packages in file order.
///
/// Packages without a name or a valid version are skipped; a repeated name keeps the
/// first entry. Dependencies (`D:`) are resolved through package names and `p:` provides.
pub fn parse_installed(data: &[u8]) -> Vec<Package> {
    let text = String::from_utf8_lossy(data);
    let mut pkgs: Vec<Package> = Vec::new();
    let mut pkg = Package::default();
    // The last `V:` value; like apk-tools' reader it is not reset between paragraphs.
    let mut version = String::new();
    // Name or provided capability → package ID.
    let mut provides: HashMap<String, String> = HashMap::new();

    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.len() >= MAX_LINE {
            break;
        }
        if line.len() < 2 {
            if !is_empty(&pkg) {
                pkgs.push(std::mem::take(&mut pkg));
            }
            pkg = Package::default();
            continue;
        }
        let (tag, value) = line.split_at(2);
        match tag {
            "P:" => pkg.name = value.to_string(),
            "V:" => {
                version = value.to_string();
                if !apk::is_valid(&version) {
                    continue;
                }
                pkg.version = version.clone();
            }
            "o:" => {
                pkg.src_name = value.to_string();
                pkg.src_version = version.clone();
            }
            "p:" => {
                for p in value.split_whitespace() {
                    provides.insert(trim_requirement(p).to_string(), pkg.id.clone());
                }
            }
            "D:" => {
                // e.g. `D:!uclibc-utils scanelf musl=1.1.14-r10 so:libc.musl-x86_64.so.1`
                pkg.depends_on = value
                    .split_whitespace()
                    .filter(|d| !d.starts_with('!'))
                    .map(|d| trim_requirement(d).to_string())
                    .collect();
            }
            "A:" => pkg.arch = value.to_string(),
            "m:" => pkg.maintainer = value.to_string(),
            _ => {}
        }
        if !pkg.name.is_empty() && !pkg.version.is_empty() {
            pkg.id = format!("{}@{}", pkg.name, pkg.version);
            provides.insert(pkg.name.clone(), pkg.id.clone());
        }
    }
    if !is_empty(&pkg) {
        pkgs.push(pkg);
    }

    // A repeated package name keeps the first entry.
    let mut seen = HashSet::new();
    pkgs.retain(|p| seen.insert(p.name.clone()));

    for p in &mut pkgs {
        let mut deps: Vec<String> = p
            .depends_on
            .iter()
            .filter_map(|d| provides.get(d).cloned())
            .collect();
        deps.sort();
        deps.dedup();
        p.depends_on = deps;
    }
    pkgs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements() {
        assert_eq!(trim_requirement("so:libssl.so.1.1=1.1"), "so:libssl.so.1.1");
        assert_eq!(trim_requirement("musl>=1.2"), "musl");
        assert_eq!(trim_requirement("python3~3.12"), "python3");
        assert_eq!(trim_requirement("plain"), "plain");
    }

    #[test]
    fn parses_packages_and_resolves_provides() {
        let db = b"P:musl\nV:1.1.14-r10\nA:x86_64\no:musl\np:so:libc.musl-x86_64.so.1=1\n\n\
P:busybox\nV:1.24.2-r9\nD:!uclibc so:libc.musl-x86_64.so.1 musl>=1.0\n\n\
P:nover\n\nP:musl\nV:9.9-r0\n";
        let pkgs = parse_installed(db);
        let ids: Vec<_> = pkgs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["musl@1.1.14-r10", "busybox@1.24.2-r9"]);
        assert_eq!(pkgs[0].src_name, "musl");
        assert_eq!(pkgs[0].src_version, "1.1.14-r10");
        // A later duplicate `musl` takes over the name in the provides map, as upstream does.
        assert_eq!(pkgs[1].depends_on, ["musl@1.1.14-r10", "musl@9.9-r0"]);
    }
}
