//! Parser for `poetry.lock`.

use std::collections::BTreeMap;

use haris_types::{Dependency, LangType, Package};
use haris_version::pep440;
use serde::Deserialize;

use super::normalize_pkg_name;
use crate::{Error, ParseResult, Parser, package_id};

/// Parses `poetry.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PoetryParser;

impl PoetryParser {
    pub fn new() -> Self {
        PoetryParser
    }
}

#[derive(Debug, Deserialize)]
struct Lockfile {
    #[serde(default, rename = "package")]
    packages: Vec<PoetryPackage>,
}

// Fields that are not used are still declared so a wrong type is an error.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct PoetryPackage {
    #[serde(default)]
    category: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    marker: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    optional: bool,
    #[serde(default, rename = "python-versions")]
    python_versions: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    dependencies: BTreeMap<String, toml::Value>,
}

fn poetry_id(name: &str, version: &str) -> String {
    package_id(LangType::Poetry, name, version)
}

impl Parser for PoetryParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = std::str::from_utf8(input).map_err(|_| Error::Format {
            line: 0,
            message: "poetry.lock is not valid UTF-8".into(),
        })?;
        let lockfile: Lockfile = toml::from_str(text).map_err(|e| Error::Format {
            line: e
                .span()
                .map_or(0, |s| 1 + text[..s.start].matches('\n').count()),
            message: format!("failed to decode poetry.lock: {}", e.message()),
        })?;

        // Installed versions by name, to resolve dependency ranges. Dev packages are left out.
        let mut versions: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for p in lockfile.packages.iter().filter(|p| p.category != "dev") {
            versions
                .entry(p.name.as_str())
                .or_default()
                .push(&p.version);
        }

        let mut pkgs = Vec::new();
        let mut deps = Vec::new();
        for p in &lockfile.packages {
            let id = poetry_id(&p.name, &p.version);
            pkgs.push(Package {
                id: id.clone(),
                name: p.name.clone(),
                version: p.version.clone(),
                // `category = "dev"`, or groups that don't include `main`.
                dev: p.category == "dev"
                    || (!p.groups.is_empty() && !p.groups.iter().any(|g| g == "main")),
                ..Package::default()
            });
            let mut depends_on: Vec<String> = p
                .dependencies
                .iter()
                .filter_map(|(name, range)| resolve(name, range, &versions))
                .collect();
            depends_on.sort();
            if !depends_on.is_empty() {
                deps.push(Dependency { id, depends_on });
            }
        }
        Ok(ParseResult {
            packages: pkgs,
            dependencies: deps,
        })
    }
}

/// The ID of the first installed version of `name` that satisfies `range`.
/// A range is a string, or a table with a `version` key.
fn resolve(
    name: &str,
    range: &toml::Value,
    versions: &BTreeMap<&str, Vec<&str>>,
) -> Option<String> {
    let name = normalize_pkg_name(name, true);
    let candidates = versions.get(name.as_str())?;
    let range = match range {
        toml::Value::String(s) => s.as_str(),
        toml::Value::Table(t) => t.get("version").and_then(|v| v.as_str()).unwrap_or(""),
        _ => "",
    };
    for version in candidates {
        // A version or range that cannot be parsed ends the search.
        let v = pep440::Version::parse(version).ok()?;
        let options = pep440::Options {
            include_pre_release: true,
            ..pep440::Options::default()
        };
        let spec = pep440::Specifiers::parse_with(range, options).ok()?;
        if spec.check(&v) {
            return Some(poetry_id(&name, version));
        }
    }
    None
}
