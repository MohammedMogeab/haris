//! `*.deps.json`: the dependency manifest of a built .NET application.
//!
//! `libraries` lists every package and project; the `targets` entry named by
//! `runtimeTarget` says which are loaded at run time and what each depends on. Libraries
//! without runtime assets are dropped. When the target is missing, every library is kept.

use std::collections::{HashMap, HashSet};

use haris_types::{Dependency, LangType, Package, Relationship, sort_dependencies, sort_packages};

use crate::decode::{object_field, str_field, string_map};
use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

const RUNTIME_PACK_PREFIX: &str = "runtimepack.";

#[derive(Debug, Default, Clone, Copy)]
pub struct CoreDepsParser;

impl CoreDepsParser {
    pub fn new() -> Self {
        CoreDepsParser
    }
}

fn id(name: &str, version: &str) -> String {
    let name = name.strip_prefix(RUNTIME_PACK_PREFIX).unwrap_or(name);
    package_id(LangType::DotNetCore, name, version)
}

struct TargetLib {
    dependencies: Vec<(String, String)>,
    /// Has `runtime`, `runtimeTargets` or `native` assets (any non-null value).
    is_runtime: bool,
}

fn has_value(node: &Node, key: &str) -> bool {
    node.get(key).is_some_and(|n| !n.is_null())
}

fn object(node: &Node, what: &str) -> Result<(), Error> {
    match node.value {
        Value::Object(_) | Value::Null => Ok(()),
        _ => Err(Error::format(node, format!("{what} must be an object"))),
    }
}

impl Parser for CoreDepsParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        object(&root, ".deps.json")?;
        let target_name = match root.get("runtimeTarget") {
            Some(rt) => {
                object(rt, "runtimeTarget")?;
                str_field(rt, "name")?
            }
            None => String::new(),
        };
        let libraries = object_field(&root, "libraries")?.unwrap_or_default();
        let targets = object_field(&root, "targets")?.unwrap_or_default();

        // All targets are decoded (and type-checked); later duplicates cannot occur.
        let mut target_libs: Option<HashMap<String, TargetLib>> = None;
        let mut all_targets: Vec<(&str, HashMap<String, TargetLib>)> = Vec::new();
        for (name, libs) in targets {
            object(libs, "target")?;
            let mut map = HashMap::new();
            for (key, lib) in libs.as_object().unwrap_or_default() {
                object(lib, "target library")?;
                let (n, v) = key.split_once('/').unwrap_or((key.as_str(), ""));
                map.insert(
                    id(n, v),
                    TargetLib {
                        dependencies: string_map(lib, "dependencies")?.unwrap_or_default(),
                        is_runtime: has_value(lib, "runtime")
                            || has_value(lib, "runtimeTargets")
                            || has_value(lib, "native"),
                    },
                );
            }
            all_targets.push((name.as_str(), map));
        }
        for (name, map) in all_targets {
            if name == target_name {
                target_libs = Some(map);
            }
        }
        let found = target_libs.is_some();
        let target_libs = target_libs.unwrap_or_default();

        // Collect packages.
        let mut pkgs: HashMap<String, Package> = HashMap::new();
        let mut projects: Vec<String> = Vec::new();
        for (name_ver, lib) in libraries {
            object(lib, "library")?;
            let kind = str_field(lib, "type")?;
            let Some((name, version)) = name_ver.split_once('/') else {
                continue;
            };
            let k = kind.to_lowercase();
            if k != "package" && k != "project" && k != "runtimepack" {
                continue;
            }
            let name = name.strip_prefix(RUNTIME_PACK_PREFIX).unwrap_or(name);
            let pkg_id = id(name, version);
            if found && target_libs.get(&pkg_id).is_some_and(|t| !t.is_runtime) {
                continue;
            }
            if k == "project" {
                projects.push(pkg_id.clone());
            }
            pkgs.insert(
                pkg_id.clone(),
                Package {
                    id: pkg_id,
                    name: name.to_string(),
                    version: version.to_string(),
                    locations: vec![lib.location()],
                    ..Package::default()
                },
            );
        }

        // The root project is the only project no other library references.
        let referenced: HashSet<String> = target_libs
            .values()
            .flat_map(|t| t.dependencies.iter().map(|(n, v)| id(n, v)))
            .collect();
        let roots: Vec<&String> = projects
            .iter()
            .filter(|p| !referenced.contains(*p))
            .collect();
        let root_id = if roots.len() == 1 {
            roots[0].clone()
        } else {
            String::new()
        };
        if !root_id.is_empty() {
            for project in &projects {
                if let Some(p) = pkgs.get_mut(project) {
                    p.relationship = if *project == root_id {
                        Relationship::Root
                    } else {
                        Relationship::Workspace
                    };
                }
            }
        }

        if pkgs.is_empty() {
            return Ok(ParseResult::default());
        }
        if !found {
            let mut packages: Vec<Package> = pkgs.into_values().collect();
            sort_packages(&mut packages);
            return Ok(ParseResult {
                packages,
                dependencies: Vec::new(),
            });
        }

        let direct: Vec<String> = target_libs
            .get(&root_id)
            .map(|t| t.dependencies.iter().map(|(n, v)| id(n, v)).collect())
            .unwrap_or_default();
        let ids: HashSet<String> = pkgs.keys().cloned().collect();
        let mut deps = Vec::new();
        for (pkg_id, pkg) in pkgs.iter_mut() {
            if !direct.is_empty() && pkg.relationship == Relationship::Unknown {
                pkg.relationship = if direct.contains(pkg_id) {
                    Relationship::Direct
                } else {
                    Relationship::Indirect
                };
            }
            let Some(lib) = target_libs.get(pkg_id) else {
                continue;
            };
            let mut depends_on: Vec<String> = lib
                .dependencies
                .iter()
                .map(|(n, v)| id(n, v))
                .filter(|d| ids.contains(d))
                .collect();
            if !depends_on.is_empty() {
                depends_on.sort();
                deps.push(Dependency {
                    id: pkg_id.clone(),
                    depends_on,
                });
            }
        }
        let mut packages: Vec<Package> = pkgs.into_values().collect();
        sort_packages(&mut packages);
        sort_dependencies(&mut deps);
        Ok(ParseResult {
            packages,
            dependencies: deps,
        })
    }
}
