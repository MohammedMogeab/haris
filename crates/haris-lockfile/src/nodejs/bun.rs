//! `bun.lock` (Bun's text lockfile, JSON with comments and trailing commas).
//!
//! `packages` maps install paths (`a`, `a/b` for a nested copy) to
//! `[identifier, ...metadata]` entries; `workspaces` lists each workspace's dependencies.
//! Packages reachable from production dependencies of a workspace are not dev packages.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use haris_types::{Dependency, LangType, Package, Relationship, sort_dependencies, sort_packages};
use haris_version::semver;

use crate::decode::{int_field, object_field, str_field, string_map};
use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct BunParser;

impl BunParser {
    pub fn new() -> Self {
        BunParser
    }
}

#[derive(Default)]
struct Workspace {
    version: String,
    dependencies: Vec<String>,
    dev: Vec<String>,
    optional: Vec<String>,
    peer: Vec<String>,
}

fn decode_workspace(node: &Node) -> Result<Workspace, Error> {
    if !matches!(node.value, Value::Object(_) | Value::Null) {
        return Err(Error::format(node, "workspace must be an object"));
    }
    str_field(node, "name")?;
    let keys = |k: &str| -> Result<Vec<String>, Error> {
        Ok(string_map(node, k)?
            .unwrap_or_default()
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    };
    Ok(Workspace {
        version: str_field(node, "version")?,
        dependencies: keys("dependencies")?,
        dev: keys("devDependencies")?,
        optional: keys("optionalDependencies")?,
        peer: keys("peerDependencies")?,
    })
}

/// `@scope/name@1.0.0` → (`@scope/name`, `1.0.0`).
fn split_identifier(identifier: &str) -> (String, String) {
    let (rest, scoped) = match identifier.strip_prefix('@') {
        Some(r) => (r, true),
        None => (identifier, false),
    };
    let (name, version) = rest.split_once('@').unwrap_or((rest, ""));
    let name = if scoped {
        format!("@{name}")
    } else {
        name.to_string()
    };
    (name, version.to_string())
}

/// Path segments, keeping `@scope/name` together.
fn split_path(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        if parts[i].starts_with('@') && i + 1 < parts.len() {
            out.push(format!("{}/{}", parts[i], parts[i + 1]));
            i += 2;
        } else {
            out.push(parts[i].to_string());
            i += 1;
        }
    }
    out
}

/// The install path of `dep` as seen from `path`: the nearest enclosing copy, else the
/// top-level one.
fn resolve(path: &str, dep: &str, pkgs: &HashMap<String, Package>) -> Option<String> {
    let segments = split_path(path);
    for i in (1..=segments.len()).rev() {
        let parent = segments[..i].join("/");
        if !pkgs.contains_key(&parent) {
            break;
        }
        let candidate = format!("{parent}/{dep}");
        if pkgs.contains_key(&candidate) {
            return Some(candidate);
        }
    }
    pkgs.contains_key(dep).then(|| dep.to_string())
}

fn walk_prod(
    path: &str,
    pkgs: &mut HashMap<String, Package>,
    deps: &HashMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
) {
    if !visited.insert(path.to_string()) {
        return;
    }
    let Some(pkg) = pkgs.get_mut(path) else {
        return;
    };
    pkg.dev = false;
    if pkg.relationship == Relationship::Workspace {
        return;
    }
    for dep in deps.get(path).cloned().unwrap_or_default() {
        walk_prod(&dep, pkgs, deps, visited);
    }
}

impl Parser for BunParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(&json::jsonc_to_json(input))?;
        if !matches!(root.value, Value::Object(_) | Value::Null) {
            return Err(Error::format(&root, "bun.lock must be an object"));
        }
        int_field(&root, "lockfileVersion")?;
        let mut workspaces: BTreeMap<String, Workspace> = BTreeMap::new();
        for (dir, node) in object_field(&root, "workspaces")?.unwrap_or_default() {
            workspaces.insert(dir.clone(), decode_workspace(node)?);
        }

        // Decode the entries first: [identifier, (meta | ..., ..., meta)].
        let mut entries = Vec::new();
        for (path, node) in object_field(&root, "packages")?.unwrap_or_default() {
            let Value::Array(items) = &node.value else {
                return Err(Error::format(node, "expected package format"));
            };
            let first = items
                .first()
                .ok_or_else(|| Error::format(node, "invalid package entry: not enough elements"))?;
            let identifier = match &first.value {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                _ => return Err(Error::format(first, "package identifier must be a string")),
            };
            let meta = match items.len() {
                1 => None,
                2 | 3 => Some(&items[1]),
                _ => Some(&items[2]),
            };
            let dep_names: Vec<String> = match meta.map(|m| &m.value) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Object(_)) => match meta.and_then(|m| m.get("dependencies")) {
                    Some(Node {
                        value: Value::Object(members),
                        ..
                    }) => members.iter().map(|(k, _)| k.clone()).collect(),
                    _ => Vec::new(),
                },
                Some(_) => return Err(Error::format(node, "package metadata must be an object")),
            };
            entries.push((path.clone(), identifier, dep_names, node.location()));
        }

        let mut pkgs: HashMap<String, Package> = HashMap::new();
        let mut dep_names: HashMap<String, Vec<String>> = HashMap::new();
        let mut ws_paths: HashMap<String, String> = HashMap::from([(String::new(), String::new())]);
        for (path, identifier, names, location) in entries {
            let (name, mut version) = split_identifier(&identifier);
            if name.is_empty() {
                continue;
            }
            let mut relationship = Relationship::Indirect;
            if let Some(dir) = version.strip_prefix("workspace:").map(str::to_string) {
                let empty = Workspace::default();
                let ws = workspaces.get(&dir).unwrap_or(&empty);
                ws_paths.insert(dir.clone(), path.clone());
                version = ws.version.clone();
                relationship = Relationship::Workspace;
                let all: Vec<String> = ws
                    .dependencies
                    .iter()
                    .chain(&ws.peer)
                    .chain(&ws.optional)
                    .chain(&ws.dev)
                    .cloned()
                    .collect();
                dep_names.insert(path.clone(), all);
            }
            if !version.is_empty() && semver::Version::parse(&version).is_err() {
                version.clear();
            }
            pkgs.insert(
                path.clone(),
                Package {
                    id: package_id(LangType::Bun, &name, &version),
                    name,
                    version,
                    relationship,
                    dev: relationship != Relationship::Workspace,
                    locations: vec![location],
                    ..Package::default()
                },
            );
            if !names.is_empty() {
                dep_names.entry(path).or_default().extend(names);
            }
        }

        // Dependencies by install path.
        let mut deps: HashMap<String, Vec<String>> = HashMap::new();
        for (path, names) in &dep_names {
            let mut resolved: Vec<String> = names
                .iter()
                .filter_map(|n| resolve(path, n, &pkgs))
                .collect();
            if !resolved.is_empty() {
                resolved.sort();
                deps.insert(path.clone(), resolved);
            }
        }

        // Direct dependencies of the workspaces.
        let mut prod: BTreeSet<String> = BTreeSet::new();
        let mut dev: BTreeSet<String> = BTreeSet::new();
        for (dir, ws) in &workspaces {
            let base = ws_paths.get(dir).cloned().unwrap_or_default();
            let add = |names: &[String], set: &mut BTreeSet<String>| {
                for n in names {
                    if let Some(p) = resolve(&base, n, &pkgs) {
                        set.insert(p);
                    }
                }
            };
            add(&ws.dependencies, &mut prod);
            add(&ws.peer, &mut prod);
            add(&ws.optional, &mut prod);
            add(&ws.dev, &mut dev);
        }
        for (path, pkg) in pkgs.iter_mut() {
            if pkg.relationship != Relationship::Workspace
                && (prod.contains(path) || dev.contains(path))
            {
                pkg.relationship = Relationship::Direct;
            }
        }
        for path in &prod {
            if pkgs.get(path).map(|p| p.relationship) != Some(Relationship::Direct) {
                continue;
            }
            walk_prod(path, &mut pkgs, &deps, &mut BTreeSet::new());
        }

        // Merge copies of the same package.
        let mut merged: BTreeMap<String, Package> = BTreeMap::new();
        let mut paths: Vec<&String> = pkgs.keys().collect();
        paths.sort();
        for path in paths {
            let pkg = pkgs[path].clone();
            match merged.get_mut(&pkg.id) {
                Some(saved) => {
                    saved.dev = saved.dev && pkg.dev;
                    if saved.relationship == Relationship::Indirect
                        && pkg.relationship == Relationship::Direct
                    {
                        saved.relationship = Relationship::Direct;
                    }
                    saved.locations.extend(pkg.locations);
                    saved.locations.sort_by_key(|l| (l.start_line, l.end_line));
                }
                None => {
                    merged.insert(pkg.id.clone(), pkg);
                }
            }
        }
        let mut depends_on: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (path, dep_paths) in &deps {
            let id = pkgs[path].id.clone();
            depends_on
                .entry(id)
                .or_default()
                .extend(dep_paths.iter().map(|d| pkgs[d].id.clone()));
        }
        let mut dependencies: Vec<Dependency> = depends_on
            .into_iter()
            .map(|(id, mut ids)| {
                ids.sort();
                ids.dedup();
                Dependency {
                    id,
                    depends_on: ids,
                }
            })
            .collect();
        let mut packages: Vec<Package> = merged.into_values().collect();
        sort_packages(&mut packages);
        sort_dependencies(&mut dependencies);
        Ok(ParseResult {
            packages,
            dependencies,
        })
    }
}
