//! `packages.lock.json`: NuGet's lockfile. Packages are listed per target framework;
//! `Direct` and `Transitive` entries are packages, `Project` entries are skipped.

use std::collections::HashMap;

use haris_types::{Dependency, LangType, Package, Relationship, sort_dependencies};

use crate::decode::{object_field, str_field, string_map};
use crate::json::{self, Value};
use crate::nodejs::unique_packages;
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct NugetLockParser;

impl NugetLockParser {
    pub fn new() -> Self {
        NugetLockParser
    }
}

fn id(name: &str, version: &str) -> String {
    package_id(LangType::NuGet, name, version)
}

impl Parser for NugetLockParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        if !matches!(root.value, Value::Object(_) | Value::Null) {
            return Err(Error::format(&root, "packages.lock.json must be an object"));
        }
        // Validates the version field's type.
        crate::decode::int_field(&root, "version")?;
        let targets = object_field(&root, "dependencies")?.unwrap_or_default();

        let mut pkgs = Vec::new();
        let mut deps: Vec<(String, Vec<String>)> = Vec::new();
        let mut dep_index: HashMap<String, usize> = HashMap::new();
        for (_, target) in targets {
            let Some(entries) = (match &target.value {
                Value::Null => None,
                Value::Object(m) => Some(m),
                _ => return Err(Error::format(target, "target must be an object")),
            }) else {
                continue;
            };
            // Resolved versions in this target, for dependency IDs.
            let mut resolved: HashMap<&str, String> = HashMap::new();
            for (name, node) in entries {
                if !matches!(node.value, Value::Object(_) | Value::Null) {
                    return Err(Error::format(node, "dependency must be an object"));
                }
                resolved.insert(name, str_field(node, "resolved")?);
            }
            for (name, node) in entries {
                let kind = str_field(node, "type")?;
                if kind == "Project" {
                    continue;
                }
                let version = str_field(node, "resolved")?;
                let pkg_id = id(name, &version);
                pkgs.push(Package {
                    id: pkg_id.clone(),
                    name: name.clone(),
                    version,
                    relationship: if kind == "Direct" {
                        Relationship::Direct
                    } else {
                        Relationship::Indirect
                    },
                    locations: vec![node.location()],
                    ..Package::default()
                });
                let depends_on: Vec<String> = string_map(node, "dependencies")?
                    .unwrap_or_default()
                    .iter()
                    .map(|(dep, _)| id(dep, resolved.get(dep.as_str()).map_or("", String::as_str)))
                    .collect();
                match dep_index.get(&pkg_id) {
                    Some(&i) => {
                        for d in depends_on {
                            if !deps[i].1.contains(&d) {
                                deps[i].1.push(d);
                            }
                        }
                    }
                    None if !depends_on.is_empty() => {
                        dep_index.insert(pkg_id.clone(), deps.len());
                        deps.push((pkg_id, depends_on));
                    }
                    None => {}
                }
            }
        }
        let mut dependencies: Vec<Dependency> = deps
            .into_iter()
            .map(|(id, depends_on)| Dependency { id, depends_on })
            .collect();
        sort_dependencies(&mut dependencies);
        Ok(ParseResult {
            packages: unique_packages(pkgs),
            dependencies,
        })
    }
}
