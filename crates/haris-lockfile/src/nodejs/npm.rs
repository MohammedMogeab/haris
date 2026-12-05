//! Parser for npm `package-lock.json` (lockfile versions 1, 2 and 3).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use haris_types::{
    Dependency, ExternalRef, LangType, Location, Package, RefType, Relationship, sort_dependencies,
    sort_external_refs,
};

use super::packagejson::{license_names, parse_workspaces};
use super::unique_packages;
use crate::decode::{bool_field, expect_object, int_field, object_field, str_field, string_map};
use crate::glob::path_match;
use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

const NODE_MODULES: &str = "node_modules";

/// Parses `package-lock.json` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct NpmParser;

impl NpmParser {
    pub fn new() -> Self {
        NpmParser
    }
}

fn npm_id(name: &str, version: &str) -> String {
    package_id(LangType::Npm, name, version)
}

/// An entry of the v2/v3 `packages` section.
#[derive(Debug, Clone, Default)]
struct LockPackage {
    name: String,
    version: String,
    licenses: Vec<String>,
    dependencies: Option<Vec<(String, String)>>,
    optional_dependencies: Option<Vec<(String, String)>>,
    dev_dependencies: Option<Vec<(String, String)>>,
    peer_dependencies: Option<Vec<(String, String)>>,
    resolved: String,
    dev: bool,
    link: bool,
    workspaces: Vec<String>,
    location: Location,
}

/// An entry of the v1 `dependencies` section.
#[derive(Debug, Clone, Default)]
struct LockDependency {
    version: String,
    dev: bool,
    dependencies: Option<Vec<(String, LockDependency)>>,
    requires: Vec<(String, String)>,
    resolved: String,
    location: Location,
}

impl Parser for NpmParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        expect_object(&root, "package-lock.json")?;
        let version = int_field(&root, "lockfileVersion")?;
        // Both sections are decoded whatever the version, so a malformed one is an error.
        let v1_deps = match object_field(&root, "dependencies")? {
            Some(members) => decode_v1_map(members)?,
            None => Vec::new(),
        };
        let mut packages = BTreeMap::new();
        if let Some(members) = object_field(&root, "packages")? {
            for (path, node) in members {
                packages.insert(path.clone(), decode_package(node)?);
            }
        }

        let (pkgs, deps) = if version == 1 {
            let mut pkgs = Vec::new();
            let mut deps = Vec::new();
            parse_v1(&v1_deps, HashMap::new(), &mut pkgs, &mut deps);
            (pkgs, deps)
        } else {
            parse_v2(packages)
        };
        Ok(ParseResult {
            packages: unique_packages(pkgs),
            dependencies: unique_deps(deps),
        })
    }
}

/// The `resolved` field: a URL string, or `true`/`false` meaning no reference
/// (npm 6 writes `false` for bundled dependencies). Any other type is an error.
fn resolved_field(obj: &Node) -> Result<String, Error> {
    match obj.get("resolved") {
        None => Ok(String::new()),
        Some(n) => match &n.value {
            Value::String(s) => Ok(s.clone()),
            Value::Bool(_) => Ok(String::new()),
            _ => Err(Error::format(n, "unexpected `resolved` field type")),
        },
    }
}

fn decode_package(node: &Node) -> Result<LockPackage, Error> {
    expect_object(node, "a package entry")?;
    Ok(LockPackage {
        name: str_field(node, "name")?,
        version: str_field(node, "version")?,
        licenses: license_names(node.get("license")),
        dependencies: string_map(node, "dependencies")?,
        optional_dependencies: string_map(node, "optionalDependencies")?,
        dev_dependencies: string_map(node, "devDependencies")?,
        peer_dependencies: string_map(node, "peerDependencies")?,
        resolved: resolved_field(node)?,
        dev: bool_field(node, "dev")?,
        link: bool_field(node, "link")?,
        workspaces: parse_workspaces(node.get("workspaces")),
        location: node.location(),
    })
}

fn decode_v1_map(members: &[(String, Node)]) -> Result<Vec<(String, LockDependency)>, Error> {
    members
        .iter()
        .map(|(name, node)| Ok((name.clone(), decode_v1(node)?)))
        .collect()
}

fn decode_v1(node: &Node) -> Result<LockDependency, Error> {
    expect_object(node, "a dependency entry")?;
    Ok(LockDependency {
        version: str_field(node, "version")?,
        dev: bool_field(node, "dev")?,
        dependencies: object_field(node, "dependencies")?
            .map(decode_v1_map)
            .transpose()?,
        requires: string_map(node, "requires")?.unwrap_or_default(),
        resolved: resolved_field(node)?,
        location: node.location(),
    })
}

fn other_ref(resolved: &str) -> Vec<ExternalRef> {
    if resolved.is_empty() {
        Vec::new()
    } else {
        vec![ExternalRef::new(RefType::Other, resolved)]
    }
}

/// Lockfile v1: nested `dependencies` with `requires` ranges resolved against the nearest
/// enclosing versions.
fn parse_v1(
    dependencies: &[(String, LockDependency)],
    mut versions: HashMap<String, String>,
    pkgs: &mut Vec<Package>,
    deps: &mut Vec<Dependency>,
) {
    // Nested versions take precedence over those of outer levels.
    for (name, dep) in dependencies {
        versions.insert(name.clone(), dep.version.clone());
    }
    for (name, dep) in dependencies {
        let id = npm_id(name, &dep.version);
        pkgs.push(Package {
            id: id.clone(),
            name: name.clone(),
            version: dep.version.clone(),
            dev: dep.dev,
            // The v1 schema doesn't say which dependencies are direct.
            relationship: Relationship::Unknown,
            external_references: other_ref(&dep.resolved),
            locations: vec![dep.location],
            ..Package::default()
        });

        let depends_on: Vec<String> = dep
            .requires
            .iter()
            .filter_map(|(req, _range)| {
                // Nested dependencies first, then the enclosing levels.
                let nested = dep
                    .dependencies
                    .as_ref()
                    .and_then(|d| d.iter().find(|(n, _)| n == req))
                    .map(|(_, d)| d.version.as_str());
                nested
                    .or_else(|| versions.get(req).map(String::as_str))
                    .map(|v| npm_id(req, v))
            })
            .collect();
        if !depends_on.is_empty() {
            deps.push(Dependency { id, depends_on });
        }

        if let Some(children) = &dep.dependencies {
            parse_v1(children, versions.clone(), pkgs, deps);
        }
    }
}

/// Lockfile v2/v3: a flat `packages` map keyed by install path.
fn parse_v2(mut packages: BTreeMap<String, LockPackage>) -> (Vec<Package>, Vec<Dependency>) {
    resolve_links(&mut packages);

    // Install paths of direct dependencies, e.g. `node_modules/body-parser`.
    let root = packages.get("").cloned().unwrap_or_default();
    let direct: HashSet<String> = [
        &root.dependencies,
        &root.optional_dependencies,
        &root.dev_dependencies,
        &root.peer_dependencies,
    ]
    .into_iter()
    .flatten()
    .flatten()
    .map(|(name, _)| format!("{NODE_MODULES}/{name}"))
    .filter(|path| packages.contains_key(path))
    .collect();

    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    let mut deps = Vec::new();
    for (path, pkg) in &packages {
        if !path.starts_with(NODE_MODULES) {
            continue;
        }
        // `name` is set when the package name differs from its folder name.
        let name = if pkg.name.is_empty() {
            pkg_name_from_path(path)
        } else {
            pkg.name.clone()
        };
        let id = npm_id(&name, &pkg.version);
        let refs = other_ref(&pkg.resolved);
        let indirect = !direct.contains(path);

        // The same package can be installed in several places; merge them.
        if let Some(saved) = pkgs.get_mut(&id) {
            saved.dev = saved.dev && pkg.dev;
            if saved.relationship == Relationship::Indirect && !indirect {
                saved.relationship = Relationship::Direct;
            }
            for r in refs {
                if !saved.external_references.contains(&r) {
                    saved.external_references.push(r);
                    sort_external_refs(&mut saved.external_references);
                }
            }
            saved.locations.push(pkg.location);
            saved.locations.sort_by_key(|l| l.start_line);
            if saved.licenses.is_empty() && !pkg.licenses.is_empty() {
                saved.licenses = pkg.licenses.clone();
            }
            continue;
        }

        pkgs.insert(
            id.clone(),
            Package {
                id: id.clone(),
                name,
                version: pkg.version.clone(),
                licenses: pkg.licenses.clone(),
                relationship: if indirect {
                    Relationship::Indirect
                } else {
                    Relationship::Direct
                },
                dev: pkg.dev,
                external_references: refs,
                locations: vec![pkg.location],
                ..Package::default()
            },
        );

        // npm builds the graph from regular, optional and peer dependencies.
        let names: BTreeSet<&str> = [
            &pkg.dependencies,
            &pkg.optional_dependencies,
            &pkg.peer_dependencies,
        ]
        .into_iter()
        .flatten()
        .flatten()
        .map(|(n, _)| n.as_str())
        .collect();
        let depends_on: Vec<String> = names
            .into_iter()
            .filter_map(|n| find_depends_on(path, n, &packages))
            .collect();
        if !depends_on.is_empty() {
            deps.push(Dependency { id, depends_on });
        }
    }
    (pkgs.into_values().collect(), deps)
}

/// Moves linked local packages (e.g. workspaces) under `node_modules`.
///
/// `node_modules/func1` with `"link": true, "resolved": "function/func1"` points at the
/// real package at `function/func1`; that package is moved to `node_modules/func1`.
/// See <https://docs.npmjs.com/cli/v9/configuring-npm/package-lock-json#packages>
fn resolve_links(packages: &mut BTreeMap<String, LockPackage>) {
    // A link with an empty `resolved` is broken; drop it rather than report an empty package.
    packages.retain(|_, p| !(p.link && p.resolved.is_empty()));
    let links: Vec<(String, String)> = packages
        .iter()
        .filter(|(_, p)| p.link)
        .map(|(path, p)| (path.clone(), p.resolved.clone()))
        .collect();
    if links.is_empty() {
        return;
    }

    let mut root = packages.get("").cloned().unwrap_or_default();
    let mut root_deps = root.dependencies.take().unwrap_or_default();
    let workspaces = root.workspaces.clone();

    let snapshot: Vec<(String, LockPackage)> = packages
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (pkg_path, mut pkg) in snapshot {
        for (link_path, target) in &links {
            // "packages/ui" must not claim "packages/ui-kit".
            let Some(rest) = pkg_path.strip_prefix(target.as_str()) else {
                continue;
            };
            if !rest.is_empty() && !rest.starts_with('/') {
                continue;
            }
            // The target has no `resolved` field; copy it from the link.
            if pkg.resolved.is_empty() {
                pkg.resolved = target.clone();
            }
            let version = pkg.version.clone();
            packages.remove(&pkg_path);
            packages.insert(format!("{link_path}{rest}"), pkg);

            if is_workspace(&pkg_path, &workspaces) {
                let name = pkg_name_from_path(link_path);
                match root_deps.iter_mut().find(|(n, _)| *n == name) {
                    Some(entry) => entry.1 = version,
                    None => root_deps.push((name, version)),
                }
            }
            break;
        }
    }
    root.dependencies = Some(root_deps);
    packages.insert(String::new(), root);
}

fn is_workspace(pkg_path: &str, workspaces: &[String]) -> bool {
    // Malformed patterns are skipped.
    workspaces
        .iter()
        .any(|w| path_match(w, pkg_path) == Ok(true))
}

/// Resolves a dependency the way Node does: the nearest `node_modules` directory first.
///
/// For `node_modules/body-parser/node_modules/debug` and `ms` it tries:
/// - `node_modules/body-parser/node_modules/debug/node_modules/ms`
/// - `node_modules/body-parser/node_modules/ms`
/// - `node_modules/ms`
fn find_depends_on(
    pkg_path: &str,
    dep_name: &str,
    packages: &BTreeMap<String, LockPackage>,
) -> Option<String> {
    let dep_path = format!("{pkg_path}/{NODE_MODULES}");
    let parts: Vec<&str> = dep_path.split('/').collect();
    (0..parts.len())
        .rev()
        .filter(|&i| parts[i] == NODE_MODULES)
        .find_map(|i| {
            let module_path = format!("{}/{dep_name}", parts[..=i].join("/"));
            packages
                .get(&module_path)
                .map(|dep| npm_id(dep_name, &dep.version))
        })
}

/// The package name from its install path: the part after the last `node_modules/`.
///
/// - `node_modules/string-width` → `string-width`
/// - `node_modules/@scope/pkg` → `@scope/pkg`
/// - a path without `node_modules` is returned unchanged; `node_modules/` gives "".
pub fn pkg_name_from_path(pkg_path: &str) -> String {
    match pkg_path.rfind(NODE_MODULES) {
        None => pkg_path.to_string(),
        Some(i) => {
            let after = &pkg_path[i + NODE_MODULES.len()..];
            after.strip_prefix('/').unwrap_or(after).to_string()
        }
    }
}

/// Sorts each dependency's targets, drops exact duplicates, and sorts by package ID.
fn unique_deps(deps: Vec<Dependency>) -> Vec<Dependency> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for mut dep in deps {
        dep.depends_on.sort();
        if seen.insert(format!("{}:{}", dep.id, dep.depends_on.join(","))) {
            out.push(dep);
        }
    }
    sort_dependencies(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkg_name_from_path_cases() {
        let cases = [
            ("node_modules/package-name", "package-name"),
            (
                "node_modules/@package-namespace/package-name",
                "@package-namespace/package-name",
            ),
            (
                "node_modules/package-name/node_modules/sub-sub-package",
                "sub-sub-package",
            ),
            ("no/node/modules/dir", "no/node/modules/dir"),
            ("node_modules", ""),
            ("node_modules/", ""),
        ];
        for (path, want) in cases {
            assert_eq!(pkg_name_from_path(path), want, "{path}");
        }
    }
}
