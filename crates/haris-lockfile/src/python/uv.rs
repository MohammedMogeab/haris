//! Parser for `uv.lock`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use haris_types::{Dependency, LangType, Package, Relationship, sort_dependencies, sort_packages};
use serde::Deserialize;

use crate::{Error, ParseResult, Parser, package_id};

/// Parses `uv.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct UvParser;

impl UvParser {
    pub fn new() -> Self {
        UvParser
    }
}

#[derive(Debug, Default, Deserialize)]
struct Lock {
    #[serde(default)]
    manifest: Manifest,
    #[serde(default, rename = "package")]
    packages: Vec<UvPackage>,
}

#[derive(Debug, Default, Deserialize)]
struct Manifest {
    #[serde(default)]
    members: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct UvPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    source: Source,
    #[serde(default)]
    dependencies: Vec<DepRef>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, Vec<DepRef>>,
    #[serde(default, rename = "optional-dependencies")]
    optional_dependencies: BTreeMap<String, Vec<DepRef>>,
}

#[derive(Debug, Default, Deserialize)]
struct Source {
    #[serde(default)]
    editable: String,
    #[serde(default, rename = "virtual")]
    virtual_: String,
}

#[derive(Debug, Default, Deserialize)]
struct DepRef {
    #[serde(default)]
    name: String,
}

impl UvPackage {
    /// The project itself: an editable or virtual package at `.`.
    fn is_root(&self) -> bool {
        self.source.editable == "." || self.source.virtual_ == "."
    }

    /// Regular and optional dependencies.
    fn non_dev_deps(&self) -> BTreeSet<&str> {
        self.dependencies
            .iter()
            .chain(self.optional_dependencies.values().flatten())
            .map(|d| d.name.as_str())
            .collect()
    }

    /// All dependencies, including development groups.
    fn direct_deps(&self) -> BTreeSet<&str> {
        let mut deps = self.non_dev_deps();
        deps.extend(
            self.dev_dependencies
                .values()
                .flatten()
                .map(|d| d.name.as_str()),
        );
        deps
    }
}

fn uv_id(name: &str, version: &str) -> String {
    package_id(LangType::Uv, name, version)
}

impl Parser for UvParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = std::str::from_utf8(input).map_err(|_| Error::Format {
            line: 0,
            message: "uv.lock is not valid UTF-8".into(),
        })?;
        let lock: Lock = toml::from_str(text).map_err(|e| Error::Format {
            line: e
                .span()
                .map_or(0, |s| 1 + text[..s.start].matches('\n').count()),
            message: format!("failed to decode uv lock file: {}", e.message()),
        })?;

        // The root package, workspace members, and the direct dependencies of both.
        let mut root: Option<&str> = None;
        let mut workspaces: BTreeSet<&str> = BTreeSet::new();
        let mut direct: BTreeSet<&str> = BTreeSet::new();
        for p in &lock.packages {
            if p.is_root() {
                if root.is_some() {
                    return Err(Error::Format {
                        line: 0,
                        message: "uv lockfile must contain 1 root package".into(),
                    });
                }
                root = Some(&p.name);
                direct.extend(p.direct_deps());
            } else if lock.manifest.members.contains(&p.name) {
                workspaces.insert(&p.name);
                direct.extend(p.direct_deps());
            }
        }

        // By name; a repeated name keeps the last entry.
        let by_name: HashMap<&str, &UvPackage> =
            lock.packages.iter().map(|p| (p.name.as_str(), p)).collect();

        // Production packages are those reachable from the root or a workspace member
        // through non-dev dependencies.
        let mut prod: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<&str> = root.into_iter().chain(workspaces.iter().copied()).collect();
        while let Some(name) = stack.pop() {
            let Some(p) = by_name.get(name) else { continue };
            if prod.insert(name) {
                stack.extend(p.non_dev_deps());
            }
        }

        let mut pkgs = Vec::new();
        let mut deps = Vec::new();
        for p in &lock.packages {
            let id = uv_id(&p.name, &p.version);
            let name = p.name.as_str();
            let relationship = if Some(name) == root {
                Relationship::Root
            } else if workspaces.contains(name) {
                Relationship::Workspace
            } else if direct.contains(name) {
                Relationship::Direct
            } else {
                Relationship::Indirect
            };
            pkgs.push(Package {
                id: id.clone(),
                name: p.name.clone(),
                version: p.version.clone(),
                relationship,
                dev: !prod.contains(name),
                ..Package::default()
            });

            let mut names = p.direct_deps();
            // The root package depends on every workspace member.
            if Some(name) == root {
                names.extend(workspaces.iter().copied());
            }
            let mut depends_on: Vec<String> = names
                .into_iter()
                .filter_map(|n| by_name.get(n).map(|d| uv_id(n, &d.version)))
                .collect();
            if !depends_on.is_empty() {
                depends_on.sort();
                deps.push(Dependency { id, depends_on });
            }
        }
        sort_packages(&mut pkgs);
        sort_dependencies(&mut deps);
        Ok(ParseResult {
            packages: pkgs,
            dependencies: deps,
        })
    }
}
