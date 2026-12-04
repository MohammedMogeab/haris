//! Parser for `Cargo.lock` (old format and v3/v4).

use std::collections::HashMap;

use haris_types::{Dependency, LangType, Location, Package, sort_dependencies, sort_packages};
use serde::Deserialize;

use crate::{Error, ParseResult, Parser, package_id};

/// Parses `Cargo.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct CargoParser;

impl CargoParser {
    pub fn new() -> Self {
        CargoParser
    }
}

#[derive(Debug, Deserialize)]
struct Lockfile {
    #[serde(default, rename = "package")]
    packages: Vec<CargoPkg>,
}

#[derive(Debug, Deserialize)]
struct CargoPkg {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn cargo_id(name: &str, version: &str) -> String {
    package_id(LangType::Cargo, name, version)
}

impl Parser for CargoParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = std::str::from_utf8(input).map_err(|_| Error::Format {
            line: 0,
            message: "Cargo.lock is not valid UTF-8".into(),
        })?;
        let lockfile: Lockfile = toml::from_str(text).map_err(|e| Error::Format {
            line: e
                .span()
                .map_or(0, |s| 1 + text[..s.start].matches('\n').count()),
            message: e.message().to_string(),
        })?;

        // Line ranges by package ID, from a line-based scan of the file.
        let positions = package_positions(text);

        // Versions of uniquely named dependencies (lockfile v3+ omit the version).
        // When a name repeats, the last entry wins.
        let by_name: HashMap<&str, &CargoPkg> = lockfile
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        let mut pkgs = Vec::with_capacity(lockfile.packages.len());
        let mut deps = Vec::new();
        for lpkg in &lockfile.packages {
            let id = cargo_id(&lpkg.name, &lpkg.version);
            let locations = positions.get(&id).map(|l| vec![*l]).unwrap_or_default();
            if let Some(dep) = dependencies(&id, lpkg, &by_name) {
                deps.push(dep);
            }
            pkgs.push(Package {
                id,
                name: lpkg.name.clone(),
                version: lpkg.version.clone(),
                locations,
                ..Package::default()
            });
        }
        sort_packages(&mut pkgs);
        sort_dependencies(&mut deps);
        Ok(ParseResult {
            packages: pkgs,
            dependencies: deps,
        })
    }
}

/// Resolves dependency entries, which look like:
/// - old Cargo.lock: `"unsafe-any 0.4.2 (registry+https://github.com/rust-lang/crates.io-index)"`
/// - new Cargo.lock: `"unsafe-any"` if only one version is locked,
///   `"unsafe-any 0.4.2"` if several are.
fn dependencies(
    id: &str,
    pkg: &CargoPkg,
    by_name: &HashMap<&str, &CargoPkg>,
) -> Option<Dependency> {
    let mut depends_on: Vec<String> = pkg
        .dependencies
        .iter()
        .filter_map(|entry| {
            let fields: Vec<&str> = entry.split_whitespace().collect();
            match fields.as_slice() {
                [name] => by_name.get(name).map(|p| cargo_id(name, &p.version)),
                [name, version] | [name, version, _] => Some(cargo_id(name, version)),
                _ => None,
            }
        })
        .collect();
    if depends_on.is_empty() {
        return None;
    }
    depends_on.sort();
    Some(Dependency {
        id: id.to_string(),
        depends_on,
    })
}

/// Finds the line range of each `[[package]]` table by scanning lines, keyed by package ID.
///
/// A naive line scan: a table starts at a line beginning with `[` and ends
/// at the line before the next blank line or table header.
fn package_positions(text: &str) -> HashMap<String, Location> {
    #[derive(Default)]
    struct Current {
        name: String,
        version: String,
        start: usize,
        end: usize,
    }
    impl Current {
        fn set_end_if_empty(&mut self, n: usize) {
            if self.end == 0 {
                self.end = n;
            }
        }
        fn location(&self) -> Location {
            Location {
                start_line: self.start,
                end_line: self.end,
            }
        }
    }

    let mut idx = HashMap::new();
    let mut cur = Current::default();
    let mut line_num = 1;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if !cur.name.is_empty() {
                cur.set_end_if_empty(line_num - 1);
                idx.insert(cargo_id(&cur.name, &cur.version), cur.location());
            }
            cur = Current {
                start: line_num,
                ..Current::default()
            };
        } else if trimmed.starts_with("name =") {
            cur.name = property_value(line);
        } else if trimmed.starts_with("version =") {
            cur.version = property_value(line);
        } else if trimmed.is_empty() {
            cur.set_end_if_empty(line_num - 1);
        }
        line_num += 1;
    }
    // The last table. Its key is built with "name@version" even when the version is
    // empty, unlike the package ID rule; kept for identical results.
    if !cur.name.is_empty() {
        cur.set_end_if_empty(line_num - 1);
        idx.insert(format!("{}@{}", cur.name, cur.version), cur.location());
    }
    idx
}

/// The value of a `key = "value"` line, or empty if the line has more than one `=`.
fn property_value(line: &str) -> String {
    let parts: Vec<&str> = line.split('=').collect();
    match parts.as_slice() {
        [_, value] => value.trim_matches(|c| c == ' ' || c == '"').to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_value_trims_quotes_and_spaces() {
        assert_eq!(property_value(r#"name = "libc""#), "libc");
        assert_eq!(property_value("version ="), "");
        assert_eq!(property_value(r#"a = "b=c""#), "");
    }

    #[test]
    fn table_ends_before_blank_line() {
        let text = "[[package]]\nname = \"a\"\nversion = \"1\"\n\n[[package]]\nname = \"b\"\nversion = \"2\"\n";
        let idx = package_positions(text);
        assert_eq!(
            idx["a@1"],
            Location {
                start_line: 1,
                end_line: 3
            }
        );
        assert_eq!(
            idx["b@2"],
            Location {
                start_line: 5,
                end_line: 7
            }
        );
    }

    #[test]
    fn package_without_dependencies_has_no_dependency_entry() {
        let res = CargoParser::new()
            .parse(b"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n")
            .unwrap();
        assert_eq!(res.packages.len(), 1);
        assert!(res.dependencies.is_empty());
    }

    #[test]
    fn unknown_unique_dependency_is_skipped() {
        let res = CargoParser::new()
            .parse(b"[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"missing\"]\n")
            .unwrap();
        assert!(res.dependencies.is_empty());
    }
}
