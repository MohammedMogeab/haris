//! `pylock.toml` (PEP 751).

use std::collections::BTreeMap;

use haris_types::{Dependency, LangType, Package, Relationship, sort_dependencies, sort_packages};
use serde::Deserialize;

use super::normalize_pkg_name;
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct PylockParser;

impl PylockParser {
    pub fn new() -> Self {
        PylockParser
    }
}

#[derive(Debug, Default, Deserialize)]
struct Lock {
    #[serde(default)]
    packages: Vec<LockPackage>,
}

#[derive(Debug, Default, Deserialize)]
struct LockPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    dependencies: Vec<DepRef>,
    #[serde(default)]
    directory: Directory,
}

#[derive(Debug, Default, Deserialize)]
struct Directory {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Default, Deserialize)]
struct DepRef {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
}

fn id(name: &str, version: &str) -> String {
    package_id(LangType::PyLock, name, version)
}

impl Parser for PylockParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = std::str::from_utf8(input).map_err(|_| Error::Format {
            line: 0,
            message: "pylock.toml is not valid UTF-8".into(),
        })?;
        let lock: Lock = toml::from_str(text).map_err(|e| Error::Format {
            line: 0,
            message: format!("failed to decode pylock.toml: {e}"),
        })?;
        let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
        let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pkg in &lock.packages {
            let name = normalize_pkg_name(&pkg.name, true);
            let pkg_id = id(&name, &pkg.version);
            pkgs.insert(
                pkg_id.clone(),
                Package {
                    id: pkg_id.clone(),
                    name,
                    version: pkg.version.clone(),
                    relationship: if pkg.directory.path.is_empty() {
                        Relationship::Unknown
                    } else {
                        Relationship::Root
                    },
                    ..Package::default()
                },
            );
            let mut depends_on: Vec<String> = pkg
                .dependencies
                .iter()
                .map(|d| id(&normalize_pkg_name(&d.name, true), &d.version))
                .collect();
            if !depends_on.is_empty() {
                depends_on.sort();
                deps.insert(pkg_id, depends_on);
            }
        }
        let mut dependencies: Vec<Dependency> = deps
            .into_iter()
            .map(|(pkg_id, depends_on)| Dependency {
                depends_on: depends_on
                    .into_iter()
                    .filter(|d| pkgs.contains_key(d))
                    .collect(),
                id: pkg_id,
            })
            .collect();
        sort_dependencies(&mut dependencies);
        let mut packages: Vec<Package> = pkgs.into_values().collect();
        sort_packages(&mut packages);
        Ok(ParseResult {
            packages,
            dependencies,
        })
    }
}
