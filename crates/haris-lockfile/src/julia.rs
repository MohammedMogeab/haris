//! Julia: `Manifest.toml`, in the old format (top-level `[[Name]]` tables) or the
//! versioned one (`julia_version`, `manifest_format` and `[[deps.Name]]` tables).
//! Package IDs are the packages' UUIDs.

use std::collections::{BTreeMap, HashMap};

use haris_types::{Dependency, Location, Package, sort_dependencies, sort_packages};
use toml::Value;

use crate::{Error, ParseResult, Parser};

#[derive(Debug, Default, Clone, Copy)]
pub struct JuliaManifestParser;

impl JuliaManifestParser {
    pub fn new() -> Self {
        JuliaManifestParser
    }
}

#[derive(Debug, Clone, Default)]
struct Dep {
    deps: Option<Value>,
    uuid: String,
    version: String,
    depends_on: Vec<String>,
}

type Deps = BTreeMap<String, Vec<Dep>>;

fn err(message: impl Into<String>) -> Error {
    Error::Format {
        line: 0,
        message: message.into(),
    }
}

fn string_of(table: &toml::Table, key: &str) -> Result<String, Error> {
    match table.get(key) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(err(format!("{key} must be a string"))),
    }
}

/// A `name → [table, ...]` map of dependencies.
fn decode_deps(table: &toml::Table) -> Result<Deps, Error> {
    let mut out = Deps::new();
    for (name, value) in table {
        let Value::Array(items) = value else {
            return Err(err(format!("{name}: expected an array of tables")));
        };
        let mut deps = Vec::new();
        for item in items {
            let Value::Table(t) = item else {
                return Err(err(format!("{name}: expected a table")));
            };
            deps.push(Dep {
                deps: t.get("deps").cloned(),
                uuid: string_of(t, "uuid")?,
                version: string_of(t, "version")?,
                depends_on: Vec::new(),
            });
        }
        out.insert(name.clone(), deps);
    }
    Ok(out)
}

/// `deps` is a list of names or a table of name → UUID.
fn resolve_depends_on(dep: &Dep, all: &Deps) -> Result<Vec<String>, Error> {
    let mut uuids = match &dep.deps {
        None => Vec::new(),
        Some(Value::Array(names)) => {
            let mut uuids = Vec::new();
            for n in names {
                let Value::String(name) = n else {
                    return Err(err("deps must be a list of names or a table"));
                };
                match all.get(name).map(Vec::as_slice) {
                    Some([one]) => uuids.push(one.uuid.clone()),
                    Some([]) | None => {
                        return Err(err(format!(
                            "Dependency {name:?} has invalid format (parsed no deps)"
                        )));
                    }
                    Some(_) => {
                        return Err(err(format!(
                            "Dependency {name:?} has invalid format (parsed multiple deps)"
                        )));
                    }
                }
            }
            uuids
        }
        Some(Value::Table(t)) => t
            .values()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => Err(err("deps table values must be strings")),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(err("deps must be a list of names or a table")),
    };
    uuids.sort();
    Ok(uuids)
}

/// Line ranges of `[...]` sections by the UUID they declare.
fn line_index(text: &str) -> HashMap<String, (usize, usize)> {
    let mut idx = HashMap::new();
    let (mut uuid, mut start, mut end) = (String::new(), 0usize, 0usize);
    let value = |line: &str| -> String {
        let parts: Vec<&str> = line.split('=').collect();
        if parts.len() == 2 {
            parts[1].trim_matches([' ', '"']).to_string()
        } else {
            String::new()
        }
    };
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut n = 1;
    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if !uuid.is_empty() {
                if end == 0 {
                    end = n - 1;
                }
                idx.insert(std::mem::take(&mut uuid), (start, end));
            }
            uuid.clear();
            start = n;
            end = 0;
        } else if trimmed.starts_with("uuid =") {
            uuid = value(line);
        } else if trimmed.is_empty() && end == 0 {
            end = n - 1;
        }
        n += 1;
    }
    if !uuid.is_empty() {
        if end == 0 {
            end = n - 1;
        }
        idx.insert(uuid, (start, end));
    }
    idx
}

impl Parser for JuliaManifestParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text =
            std::str::from_utf8(input).map_err(|_| err("Manifest.toml is not valid UTF-8"))?;
        let root: toml::Table =
            toml::from_str(text).map_err(|e| err(format!("decode error: {e}")))?;

        // The old format is tried first; the versioned one if it does not fit.
        let (julia_version, mut deps) = match decode_deps(&root) {
            Ok(old) => ("unknown".to_string(), old),
            Err(_) => {
                let julia = string_of(&root, "julia_version")?;
                let format = string_of(&root, "manifest_format")?;
                let deps = match root.get("deps") {
                    None => Deps::new(),
                    Some(Value::Table(t)) => decode_deps(t)?,
                    Some(_) => return Err(err("deps must be a table")),
                };
                if format.is_empty() {
                    // Not versioned after all: what the old decoding produced is used.
                    ("unknown".to_string(), Deps::new())
                } else {
                    (julia, deps)
                }
            }
        };

        let snapshot = deps.clone();
        for list in deps.values_mut() {
            for dep in list.iter_mut() {
                dep.depends_on = resolve_depends_on(dep, &snapshot)?;
            }
        }

        let lines = line_index(text);
        let mut packages = Vec::new();
        let mut dependencies = Vec::new();
        for (name, list) in &deps {
            for dep in list {
                let version = if dep.version.is_empty() {
                    julia_version.clone()
                } else {
                    dep.version.clone()
                };
                packages.push(Package {
                    id: dep.uuid.clone(),
                    name: name.clone(),
                    version,
                    locations: lines
                        .get(&dep.uuid)
                        .map(|&(s, e)| {
                            vec![Location {
                                start_line: s,
                                end_line: e,
                            }]
                        })
                        .unwrap_or_default(),
                    ..Package::default()
                });
                if !dep.depends_on.is_empty() {
                    dependencies.push(Dependency {
                        id: dep.uuid.clone(),
                        depends_on: dep.depends_on.clone(),
                    });
                }
            }
        }
        sort_packages(&mut packages);
        sort_dependencies(&mut dependencies);
        Ok(ParseResult {
            packages,
            dependencies,
        })
    }
}

/// Applies the project's `Project.toml` next to the manifest: packages reachable from
/// `[deps]` are kept as direct (and their dependencies as indirect); those reachable from
/// `[extras]` are kept as dev packages. Other packages are dropped. A package reachable
/// from both is listed twice, as in the reference.
pub fn apply_project(result: &ParseResult, project_toml: &[u8]) -> Result<Vec<Package>, Error> {
    let text =
        std::str::from_utf8(project_toml).map_err(|_| err("Project.toml is not valid UTF-8"))?;
    let root: toml::Table = toml::from_str(text).map_err(|e| err(format!("decode error: {e}")))?;
    let uuids = |key: &str| -> Result<Vec<String>, Error> {
        match root.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Table(t)) => t
                .values()
                .map(|v| match v {
                    Value::String(s) => Ok(s.clone()),
                    _ => Err(err(format!("{key} values must be strings"))),
                })
                .collect(),
            Some(_) => Err(err(format!("{key} must be a table"))),
        }
    };
    let (deps, extras) = (uuids("deps")?, uuids("extras")?);

    let depends_on: HashMap<&str, &[String]> = result
        .dependencies
        .iter()
        .map(|d| (d.id.as_str(), d.depends_on.as_slice()))
        .collect();
    let by_id: HashMap<&str, &Package> =
        result.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let walk = |direct: &[String], dev: bool| -> Vec<Package> {
        let mut visited: BTreeMap<String, Package> = BTreeMap::new();
        let mut queue: Vec<(String, bool)> = Vec::new();
        for uuid in direct {
            if let Some(p) = by_id.get(uuid.as_str()) {
                let mut p = (*p).clone();
                p.relationship = haris_types::Relationship::Direct;
                p.dev = dev;
                visited.insert(p.id.clone(), p);
                queue.push((uuid.clone(), dev));
            }
        }
        while let Some((id, dev)) = queue.pop() {
            for child in depends_on.get(id.as_str()).copied().unwrap_or_default() {
                if visited.contains_key(child) {
                    continue;
                }
                let Some(p) = by_id.get(child.as_str()) else {
                    continue;
                };
                let mut p = (*p).clone();
                p.relationship = haris_types::Relationship::Indirect;
                p.dev = dev;
                visited.insert(p.id.clone(), p);
                queue.push((child.clone(), dev));
            }
        }
        visited.into_values().collect()
    };
    let mut packages = walk(&deps, false);
    packages.extend(walk(&extras, true));
    sort_packages(&mut packages);
    Ok(packages)
}
