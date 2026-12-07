//! Cargo: `Cargo.lock` lists dev-dependencies too, so the project's `Cargo.toml` (and its
//! workspace members) are used to keep only packages reachable from regular dependencies.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use haris_lockfile::package_id;
use haris_types::{LangType, Package, Relationship, sort_packages};
use haris_version::{generic, semver};
use toml::Value;

use super::{glob, join, on_disk};

// ---- Structure hash (ID of a manifest without a package name) ----------------------------

/// 64-bit FNV-1.
fn fnv1(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= u64::from(b);
    }
    h
}

fn ordered(a: u64, b: u64) -> u64 {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&a.to_le_bytes());
    buf[8..].copy_from_slice(&b.to_le_bytes());
    fnv1(&buf)
}

fn finish(a: u64) -> u64 {
    fnv1(&a.to_le_bytes())
}

/// A value to hash, shaped like the decoded manifest.
enum H<'a> {
    Str(&'a str),
    Toml(&'a Value),
    /// A map (`None` when absent: the zero value).
    Map(Option<Vec<(&'a str, H<'a>)>>),
    Strings(Option<&'a [String]>),
    /// A struct: type name and fields (a field that is `None` has its zero value).
    Struct(&'static str, Vec<(&'static str, Option<H<'a>>)>),
}

fn hash_str(s: &str) -> u64 {
    fnv1(s.as_bytes())
}

fn hash_toml(v: &Value) -> u64 {
    match v {
        Value::String(s) => hash_str(s),
        Value::Integer(i) => fnv1(&i.to_le_bytes()),
        Value::Float(f) => fnv1(&f.to_le_bytes()),
        Value::Boolean(b) => fnv1(&[u8::from(*b)]),
        Value::Datetime(d) => hash_str(&d.to_string()),
        Value::Array(items) => items.iter().fold(0, |h, i| ordered(h, hash_toml(i))),
        Value::Table(t) => finish(
            t.iter()
                .fold(0, |h, (k, v)| h ^ ordered(hash_str(k), hash_toml(v))),
        ),
    }
}

fn is_zero(h: &H) -> bool {
    match h {
        H::Str(s) => s.is_empty(),
        H::Toml(_) => false,
        H::Map(m) => m.is_none(),
        H::Strings(s) => s.is_none(),
        H::Struct(_, fields) => fields.iter().all(|(_, f)| f.as_ref().is_none_or(is_zero)),
    }
}

fn hash(h: &H) -> u64 {
    match h {
        H::Str(s) => hash_str(s),
        H::Toml(v) => hash_toml(v),
        H::Map(m) => finish(
            m.iter()
                .flatten()
                .fold(0, |acc, (k, v)| acc ^ ordered(hash_str(k), hash(v))),
        ),
        H::Strings(s) => s
            .iter()
            .flat_map(|s| s.iter())
            .fold(0, |acc, i| ordered(acc, hash_str(i))),
        H::Struct(name, fields) => {
            let mut acc = hash_str(name);
            for (field, value) in fields {
                // Zero-valued fields are skipped (and do not re-hash the accumulator).
                let Some(value) = value.as_ref().filter(|v| !is_zero(v)) else {
                    continue;
                };
                acc ^= ordered(hash_str(field), hash(value));
                acc = finish(acc);
            }
            acc
        }
    }
}

// ---- Manifest ----------------------------------------------------------------------------

/// A target's dependency tables, by key (`dependencies`, `dev-dependencies`, ...).
type TargetTables = Vec<(String, toml::Table)>;

/// What a manifest contributes: its ID, dependencies, workspace members and the
/// workspace version.
type Parsed = (String, toml::Table, Vec<String>, String);

#[derive(Default)]
struct Manifest {
    name: String,
    version: Option<Value>,
    dependencies: Option<toml::Table>,
    /// target → (key → table)
    target: Option<Vec<(String, TargetTables)>>,
    ws_dependencies: Option<toml::Table>,
    ws_members: Option<Vec<String>>,
    ws_version: String,
}

fn err(m: impl Into<String>) -> String {
    format!("toml decode error: {}", m.into())
}

fn table<'a>(v: Option<&'a Value>, what: &str) -> Result<Option<&'a toml::Table>, String> {
    match v {
        None => Ok(None),
        Some(Value::Table(t)) => Ok(Some(t)),
        Some(_) => Err(err(format!("{what} must be a table"))),
    }
}

fn decode(data: &[u8]) -> Result<Manifest, String> {
    let text = std::str::from_utf8(data).map_err(|_| err("not valid UTF-8"))?;
    let root: toml::Table = toml::from_str(text).map_err(|e| err(e.to_string()))?;
    let mut m = Manifest::default();
    if let Some(pkg) = table(root.get("package"), "package")? {
        m.name = match pkg.get("name") {
            None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(err("package.name must be a string")),
        };
        m.version = pkg.get("version").cloned();
    }
    m.dependencies = table(root.get("dependencies"), "dependencies")?.cloned();
    if let Some(targets) = table(root.get("target"), "target")? {
        let mut out = Vec::new();
        for (name, t) in targets {
            let Value::Table(t) = t else {
                return Err(err("target must be a table of tables"));
            };
            let mut keys = Vec::new();
            for (k, v) in t {
                let Value::Table(v) = v else {
                    return Err(err("target dependencies must be tables"));
                };
                keys.push((k.clone(), v.clone()));
            }
            out.push((name.clone(), keys));
        }
        m.target = Some(out);
    }
    if let Some(ws) = table(root.get("workspace"), "workspace")? {
        m.ws_dependencies = table(ws.get("dependencies"), "workspace.dependencies")?.cloned();
        m.ws_members = match ws.get("members") {
            None => None,
            Some(Value::Array(items)) => Some(
                items
                    .iter()
                    .map(|i| match i {
                        Value::String(s) => Ok(s.clone()),
                        _ => Err(err("members must be strings")),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            Some(_) => return Err(err("members must be an array")),
        };
        if let Some(p) = table(ws.get("package"), "workspace.package")? {
            m.ws_version = match p.get("version") {
                None => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err(err("workspace.package.version must be a string")),
            };
        }
    }
    Ok(m)
}

fn toml_map(t: &Option<toml::Table>) -> H<'_> {
    H::Map(
        t.as_ref()
            .map(|t| t.iter().map(|(k, v)| (k.as_str(), H::Toml(v))).collect()),
    )
}

/// The ID of a manifest: `name@version`, or a hash of its contents when it has no
/// package name (a virtual workspace manifest).
fn manifest_id(m: &Manifest, version: &str) -> String {
    if !m.name.is_empty() {
        return package_id(LangType::Cargo, &m.name, version);
    }
    let target = H::Map(m.target.as_ref().map(|targets| {
        targets
            .iter()
            .map(|(name, keys)| {
                let inner = H::Map(Some(
                    keys.iter()
                        .map(|(k, t)| {
                            (
                                k.as_str(),
                                H::Map(Some(
                                    t.iter().map(|(kk, v)| (kk.as_str(), H::Toml(v))).collect(),
                                )),
                            )
                        })
                        .collect(),
                ));
                (name.as_str(), inner)
            })
            .collect()
    }));
    let structure = H::Struct(
        "cargoToml",
        vec![
            (
                "Package",
                Some(H::Struct(
                    "Package",
                    vec![
                        ("Name", Some(H::Str(&m.name))),
                        ("Version", m.version.as_ref().map(H::Toml)),
                    ],
                )),
            ),
            ("Dependencies", Some(toml_map(&m.dependencies))),
            ("Target", Some(target)),
            (
                "Workspace",
                Some(H::Struct(
                    "cargoTomlWorkspace",
                    vec![
                        ("Dependencies", Some(toml_map(&m.ws_dependencies))),
                        ("Members", Some(H::Strings(m.ws_members.as_deref()))),
                        (
                            "Package",
                            Some(H::Struct(
                                "",
                                vec![("Version", Some(H::Str(&m.ws_version)))],
                            )),
                        ),
                    ],
                )),
            ),
        ],
    );
    format!("{:x}", hash(&structure))
}

/// A manifest's ID, its dependencies (regular, per-target and workspace ones), its
/// workspace members and the workspace version.
fn parse_manifest(
    root: &Path,
    rel: &str,
    workspace_version: &str,
) -> Result<Option<Parsed>, String> {
    let data = match std::fs::read(on_disk(root, rel)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let m = decode(&data)?;
    let ws_version = if workspace_version.is_empty() {
        m.ws_version.clone()
    } else {
        workspace_version.to_string()
    };
    let version = match &m.version {
        None => ws_version.clone(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Table(t)) if t.get("workspace") == Some(&Value::Boolean(true)) => {
            ws_version.clone()
        }
        _ => String::new(),
    };
    let id = manifest_id(&m, &version);
    let mut deps = toml::Table::new();
    deps.extend(m.dependencies.clone().unwrap_or_default());
    for (_, keys) in m.target.iter().flatten() {
        for (k, t) in keys {
            if k == "dependencies" {
                deps.extend(t.clone());
            }
        }
    }
    deps.extend(m.ws_dependencies.clone().unwrap_or_default());
    Ok(Some((
        id,
        deps,
        m.ws_members.unwrap_or_default(),
        ws_version,
    )))
}

/// Whether `version` satisfies a Cargo requirement (a bare version means `^version`).
fn match_version(version: &str, constraint: &str) -> Result<bool, String> {
    if constraint.is_empty() {
        return Ok(true);
    }
    let constraint = if generic::Version::parse(constraint).is_ok() {
        format!("^{constraint}")
    } else {
        constraint.to_string()
    };
    let v = semver::Version::parse(version).map_err(|e| format!("version error: {e}"))?;
    let c = semver::Constraints::parse(&constraint).map_err(|e| e.to_string())?;
    Ok(c.check(&v))
}

fn walk_indirect(
    pkg: &Package,
    all: &BTreeMap<String, Package>,
    kept: &mut BTreeMap<String, Package>,
) {
    for id in &pkg.depends_on {
        if kept.contains_key(id) {
            continue;
        }
        let Some(mut dep) = all.get(id).cloned() else {
            continue;
        };
        dep.relationship = Relationship::Indirect;
        kept.insert(dep.id.clone(), dep.clone());
        walk_indirect(&dep, all, kept);
    }
}

/// Keeps the packages reachable from the dependencies declared in the `Cargo.toml` in
/// `dir` (relative to `root`) and its workspace members, marking direct and indirect ones.
/// `Ok(None)` without a `Cargo.toml`.
pub fn apply_cargo_toml(
    root: &Path,
    dir: &str,
    packages: &[Package],
) -> Result<Option<Vec<Package>>, String> {
    let rel = join(dir, "Cargo.toml");
    let Some((root_id, mut deps, members, ws_version)) = parse_manifest(root, &rel, "")? else {
        return Ok(None);
    };
    let mut workspaces = Vec::new();
    for member in &members {
        let pattern = join(&join(dir, member), "Cargo.toml");
        let Ok(paths) = glob(root, &pattern) else {
            continue;
        };
        for p in paths {
            let Ok(Some((id, member_deps, _, _))) = parse_manifest(root, &p, &ws_version) else {
                continue;
            };
            workspaces.push(id);
            // The root's entries win over a member's.
            let mut merged = member_deps;
            merged.extend(deps);
            deps = merged;
        }
    }
    let direct: Vec<(String, String)> = deps
        .iter()
        .filter_map(|(name, v)| match v {
            Value::String(c) => Some((name.clone(), c.clone())),
            Value::Table(t) => {
                let c = match t.get("version") {
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                let n = match t.get("package") {
                    Some(Value::String(s)) => s.clone(),
                    _ => name.clone(),
                };
                Some((n, c))
            }
            _ => None,
        })
        .collect();

    let all: BTreeMap<String, Package> =
        packages.iter().map(|p| (p.id.clone(), p.clone())).collect();
    let mut lock_deps: HashSet<String> = HashSet::new();
    for id in std::iter::once(&root_id).chain(&workspaces) {
        if let Some(p) = all.get(id) {
            lock_deps.extend(p.depends_on.iter().cloned());
        }
    }
    let mut kept: BTreeMap<String, Package> = BTreeMap::new();
    for (name, constraint) in &direct {
        for pkg in packages {
            if pkg.name != *name || pkg.id == root_id || workspaces.contains(&pkg.id) {
                continue;
            }
            if constraint.is_empty() && !lock_deps.contains(&pkg.id) {
                continue;
            }
            if let Ok(true) = match_version(&pkg.version, constraint) {
                let mut p = pkg.clone();
                p.relationship = Relationship::Direct;
                kept.insert(p.id.clone(), p);
                break;
            }
        }
    }
    let directs: Vec<Package> = kept.values().cloned().collect();
    for pkg in &directs {
        walk_indirect(pkg, &all, &mut kept);
    }
    for (id, pkg) in &all {
        let relationship = if *id == root_id {
            Relationship::Root
        } else if workspaces.contains(id) {
            Relationship::Workspace
        } else {
            continue;
        };
        let mut p = pkg.clone();
        p.relationship = relationship;
        p.depends_on
            .retain(|d| kept.contains_key(d) || workspaces.contains(d));
        kept.insert(id.clone(), p);
    }
    kept.entry(root_id.clone()).or_insert_with(|| Package {
        id: root_id.clone(),
        relationship: Relationship::Root,
        depends_on: workspaces.clone(),
        ..Package::default()
    });
    let mut out: Vec<Package> = kept.into_values().collect();
    sort_packages(&mut out);
    Ok(Some(out))
}
