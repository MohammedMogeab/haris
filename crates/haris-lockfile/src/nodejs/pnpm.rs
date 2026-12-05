//! Parser for `pnpm-lock.yaml` (lockfile versions 5, 6 and 9).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use haris_types::{
    Dependency, ExternalRef, LangType, Package, RefType, Relationship, sort_dependencies,
    sort_packages,
};
use haris_version::semver;
use yaml_rust2::{Yaml, YamlLoader};

use crate::{Error, ParseResult, Parser, package_id};

/// Parses `pnpm-lock.yaml` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PnpmParser;

impl PnpmParser {
    pub fn new() -> Self {
        PnpmParser
    }
}

fn pnpm_id(name: &str, version: &str) -> String {
    package_id(LangType::Pnpm, name, version)
}

fn yaml_err(message: impl Into<String>) -> Error {
    Error::Format {
        line: 0,
        message: message.into(),
    }
}

// ---- Typed access to YAML values -------------------------------------------------------

type StrMap = BTreeMap<String, String>;

/// A scalar as text. `null` and a missing value read as "".
fn scalar(y: &Yaml, what: &str) -> Result<String, Error> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Ok(s.clone()),
        Yaml::Integer(i) => Ok(i.to_string()),
        Yaml::Boolean(b) => Ok(b.to_string()),
        Yaml::Null | Yaml::BadValue => Ok(String::new()),
        _ => Err(yaml_err(format!("{what} must be a scalar"))),
    }
}

fn field<'a>(y: &'a Yaml, key: &str) -> &'a Yaml {
    &y[key]
}

/// A mapping as (key, value) pairs. `null` or missing reads as `None`.
fn mapping<'a>(y: &'a Yaml, what: &str) -> Result<Option<Vec<(String, &'a Yaml)>>, Error> {
    match y {
        Yaml::Null | Yaml::BadValue => Ok(None),
        Yaml::Hash(h) => h
            .iter()
            .map(|(k, v)| Ok((scalar(k, what)?, v)))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err(yaml_err(format!("{what} must be a mapping"))),
    }
}

fn str_map(y: &Yaml, what: &str) -> Result<StrMap, Error> {
    mapping(y, what)?
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| Ok((k, scalar(v, what)?)))
        .collect()
}

fn bool_value(y: &Yaml, what: &str) -> Result<bool, Error> {
    match y {
        Yaml::Boolean(b) => Ok(*b),
        Yaml::Null | Yaml::BadValue => Ok(false),
        _ => Err(yaml_err(format!("{what} must be a boolean"))),
    }
}

// ---- The lockfile model -----------------------------------------------------------------

#[derive(Debug, Default)]
struct PackageInfo {
    dependencies: StrMap,
    is_dev: bool,
    name: String,
    version: String,
}

#[derive(Debug, Default)]
struct Importer {
    dependencies: StrMap,
    dev_dependencies: StrMap,
    /// Set in the separate environment document of pnpm 11+.
    is_env: bool,
}

#[derive(Debug, Default)]
struct Snapshot {
    dependencies: StrMap,
    optional_dependencies: StrMap,
}

#[derive(Debug, Default)]
struct LockFile {
    lockfile_version: Option<f64>,
    dependencies: BTreeSet<String>,
    packages: BTreeMap<String, PackageInfo>,
    importers: Vec<Importer>,
    snapshots: BTreeMap<String, Snapshot>,
}

impl LockFile {
    fn decode(doc: &Yaml) -> Result<LockFile, Error> {
        if !matches!(doc, Yaml::Hash(_) | Yaml::Null | Yaml::BadValue) {
            return Err(yaml_err("lockfile must be a mapping"));
        }
        // A float (v5) or a string (v6+); anything else is unsupported.
        let lockfile_version = match field(doc, "lockfileVersion") {
            Yaml::Real(s) | Yaml::String(s) => s.parse::<f64>().ok(),
            _ => None,
        };
        let dependencies = mapping(field(doc, "dependencies"), "dependencies")?
            .unwrap_or_default()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        // `devDependencies` is decoded for validation only.
        mapping(field(doc, "devDependencies"), "devDependencies")?;

        let mut packages = BTreeMap::new();
        for (key, v) in mapping(field(doc, "packages"), "packages")?.unwrap_or_default() {
            expect_mapping(v, "a package")?;
            if let Yaml::Hash(_) = field(v, "resolution") {
                scalar(
                    field(field(v, "resolution"), "tarball"),
                    "resolution.tarball",
                )?;
            } else if !matches!(field(v, "resolution"), Yaml::Null | Yaml::BadValue) {
                return Err(yaml_err("resolution must be a mapping"));
            }
            str_map(field(v, "devDependencies"), "devDependencies")?;
            packages.insert(
                key,
                PackageInfo {
                    dependencies: str_map(field(v, "dependencies"), "dependencies")?,
                    is_dev: bool_value(field(v, "dev"), "dev")?,
                    name: scalar(field(v, "name"), "name")?,
                    version: scalar(field(v, "version"), "version")?,
                },
            );
        }

        let mut importers = Vec::new();
        for (_, v) in mapping(field(doc, "importers"), "importers")?.unwrap_or_default() {
            expect_mapping(v, "an importer")?;
            let is_env = !matches!(field(v, "configDependencies"), Yaml::Null | Yaml::BadValue)
                || !matches!(
                    field(v, "packageManagerDependencies"),
                    Yaml::Null | Yaml::BadValue
                );
            mapping(field(v, "configDependencies"), "configDependencies")?;
            mapping(
                field(v, "packageManagerDependencies"),
                "packageManagerDependencies",
            )?;
            importers.push(Importer {
                dependencies: importer_deps(field(v, "dependencies"))?,
                dev_dependencies: importer_deps(field(v, "devDependencies"))?,
                is_env,
            });
        }

        let mut snapshots = BTreeMap::new();
        for (key, v) in mapping(field(doc, "snapshots"), "snapshots")?.unwrap_or_default() {
            expect_mapping(v, "a snapshot")?;
            snapshots.insert(
                key,
                Snapshot {
                    dependencies: str_map(field(v, "dependencies"), "dependencies")?,
                    optional_dependencies: str_map(
                        field(v, "optionalDependencies"),
                        "optionalDependencies",
                    )?,
                },
            );
        }

        Ok(LockFile {
            lockfile_version,
            dependencies,
            packages,
            importers,
            snapshots,
        })
    }

    /// The pnpm 11 environment document (config and package manager dependencies).
    fn is_env_lockfile(&self) -> bool {
        self.importers.iter().any(|i| i.is_env)
    }
}

fn expect_mapping(y: &Yaml, what: &str) -> Result<(), Error> {
    match y {
        Yaml::Hash(_) | Yaml::Null | Yaml::BadValue => Ok(()),
        _ => Err(yaml_err(format!("{what} must be a mapping"))),
    }
}

/// Importer dependencies map a name to `{specifier, version}`; only `version` is kept.
fn importer_deps(y: &Yaml) -> Result<StrMap, Error> {
    mapping(y, "importer dependencies")?
        .unwrap_or_default()
        .into_iter()
        .map(|(name, v)| {
            expect_mapping(v, "an importer dependency")?;
            Ok((name, scalar(field(v, "version"), "version")?))
        })
        .collect()
}

// ---- Parsing -------------------------------------------------------------------------------

impl Parser for PnpmParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = std::str::from_utf8(input)
            .map_err(|_| yaml_err("pnpm-lock.yaml is not valid UTF-8"))?;
        let docs = YamlLoader::load_from_str(text).map_err(|e| Error::Format {
            line: e.marker().line(),
            message: e.to_string(),
        })?;
        // pnpm 11+ stores an environment lockfile as a separate document; skip it.
        for doc in &docs {
            let lockfile = LockFile::decode(doc)?;
            if lockfile.is_env_lockfile() {
                continue;
            }
            return Ok(parse_lockfile(&lockfile));
        }
        Ok(ParseResult::default())
    }
}

fn parse_lockfile(lockfile: &LockFile) -> ParseResult {
    let Some(lock_ver) = lockfile
        .lockfile_version
        .filter(|v| v.is_nan() || *v >= 0.0)
    else {
        return ParseResult::default();
    };
    let (mut pkgs, mut deps) = if lock_ver >= 9.0 {
        parse_v9(lockfile)
    } else {
        parse_legacy(lock_ver, lockfile)
    };
    sort_packages(&mut pkgs);
    sort_dependencies(&mut deps);
    ParseResult {
        packages: pkgs,
        dependencies: deps,
    }
}

/// Lockfile v5 and v6: one entry per dependency path in `packages`.
/// See <https://github.com/pnpm/spec/blob/ad27a225f81d9215becadfa540ef05fa4ad6dd60/dependency-path.md>
fn parse_legacy(lock_ver: f64, lockfile: &LockFile) -> (Vec<Package>, Vec<Dependency>) {
    let mut pkgs = Vec::new();
    let mut deps = Vec::new();
    for (key, info) in &lockfile.packages {
        if info.is_dev {
            continue;
        }
        // Packages from a local directory or tarball carry `name` and `version` fields.
        let (name, version, reference) = if info.name.is_empty() {
            let (name, version, reference) = parse_pnpm_key(key, lock_ver);
            let version = parse_version(&version, lock_ver);
            (name, version, reference)
        } else {
            (info.name.clone(), info.version.clone(), String::new())
        };
        let id = pnpm_id(&name, &version);

        let mut depends_on: Vec<String> = info
            .dependencies
            .iter()
            .map(|(n, v)| pnpm_id(n, v))
            .collect();
        let relationship = if lockfile.dependencies.contains(&name) {
            Relationship::Direct
        } else {
            Relationship::Indirect
        };
        pkgs.push(Package {
            id: id.clone(),
            name,
            version,
            relationship,
            external_references: vcs_ref(&reference),
            ..Package::default()
        });
        if !depends_on.is_empty() {
            depends_on.sort();
            deps.push(Dependency { id, depends_on });
        }
    }
    (pkgs, deps)
}

/// Lockfile v9: `snapshots` hold each installed package instance, keyed with its peer
/// dependencies, e.g. `jest-config@30.0.3(@types/node@24.0.7)`.
fn parse_v9(lockfile: &LockFile) -> (Vec<Package>, Vec<Dependency>) {
    const V9: f64 = 9.0;

    // Direct dependencies by (name, version) from every importer (package.json).
    let mut direct_dev: HashSet<String> = HashSet::new();
    let mut direct_prod: HashSet<String> = HashSet::new();
    for importer in &lockfile.importers {
        for (n, v) in &importer.dev_dependencies {
            direct_dev.insert(pnpm_id(n, &trim_peer_deps(v, V9)));
        }
        for (n, v) in &importer.dependencies {
            direct_prod.insert(pnpm_id(n, &trim_peer_deps(v, V9)));
        }
    }

    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, snapshot) in &lockfile.snapshots {
        let (name, version, reference) = parse_pnpm_key(key, V9);
        let mut parsed_version = parse_version(&version, V9);

        // `packages` may hold a more exact version (git, local files, ...).
        let id = pnpm_id(&name, &version);
        if let Some(info) = lockfile.packages.get(&id).filter(|i| !i.version.is_empty()) {
            parsed_version = info.version.clone();
        }

        // Dev and indirect until shown otherwise.
        let mut dev = true;
        let mut relationship = Relationship::Indirect;
        if direct_dev.contains(&id) {
            relationship = Relationship::Direct;
        }
        if direct_prod.contains(&id) {
            relationship = Relationship::Direct;
            dev = false;
        }
        pkgs.insert(
            key.clone(),
            Package {
                id: key.clone(),
                name,
                version: parsed_version,
                relationship,
                dev,
                external_references: vcs_ref(&reference),
                ..Package::default()
            },
        );

        // Regular dependencies override optional ones with the same name.
        let mut all: BTreeMap<&str, &str> = BTreeMap::new();
        for (n, v) in snapshot
            .optional_dependencies
            .iter()
            .chain(&snapshot.dependencies)
        {
            all.insert(n, v);
        }
        // Only installed dependencies (present in `packages`) count.
        let depends_on: Vec<String> = all
            .into_iter()
            .filter(|(n, v)| {
                lockfile
                    .packages
                    .contains_key(&pnpm_id(n, &trim_peer_deps(v, V9)))
            })
            .map(|(n, v)| pnpm_id(n, v))
            .collect();
        if !depends_on.is_empty() {
            deps.insert(key.clone(), depends_on);
        }
    }

    // Everything a production package depends on is a production package too.
    let prod_roots: Vec<String> = pkgs
        .values()
        .filter(|p| !p.dev)
        .map(|p| p.id.clone())
        .collect();
    let mut visited = HashSet::new();
    for root in prod_roots {
        mark_prod(&root, &mut pkgs, &deps, &mut visited);
    }

    let deps = deps
        .into_iter()
        .map(|(id, depends_on)| Dependency { id, depends_on })
        .collect();
    (pkgs.into_values().collect(), deps)
}

/// Marks a package and everything it depends on as a production package.
fn mark_prod(
    id: &str,
    pkgs: &mut BTreeMap<String, Package>,
    deps: &BTreeMap<String, Vec<String>>,
    visited: &mut HashSet<String>,
) {
    // Iterative to cope with deep or cyclic graphs.
    let mut stack = vec![id.to_string()];
    while let Some(id) = stack.pop() {
        if visited.contains(&id) {
            continue;
        }
        let Some(pkg) = pkgs.get_mut(&id) else {
            continue;
        };
        pkg.dev = false;
        visited.insert(id.clone());
        if let Some(children) = deps.get(&id) {
            stack.extend(children.iter().rev().cloned());
        }
    }
}

/// Splits a pnpm key into name, version and (for non-default registries) a reference.
///
/// - v5: `registry.npmjs.org/@babel/generator/7.21.9`
/// - v6+: `@babel/generator@7.21.9`
/// - v9+: `@babel/generator@7.21.9(peer@1.0.0)`
fn parse_pnpm_key(key: &str, lock_ver: f64) -> (String, String, String) {
    let (path, non_default_registry) = trim_registry(key, lock_ver);
    let (scope, path) = separate_scope(&path);
    let (mut name, path) = separate_name(path, lock_ver);
    if !scope.is_empty() {
        name = format!("{scope}/{name}");
    }
    let version = trim_peer_deps(path, lock_ver);
    let reference = if non_default_registry {
        key.to_string()
    } else {
        String::new()
    };
    (name, version, reference)
}

/// Go's `strings.Cut`: the parts before and after the first `sep`, or (s, "").
fn cut<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str) {
    s.split_once(sep).unwrap_or((s, ""))
}

/// Removes the registry (or leading `/`) from keys before v9. Returns whether the registry
/// was not the default npm one.
fn trim_registry(key: &str, lock_ver: f64) -> (String, bool) {
    if lock_ver >= 9.0 {
        return (key.to_string(), false);
    }
    let (registry, rest) = cut(key, "/");
    let non_default = !registry.is_empty() && registry != "registry.npmjs.org";
    (rest.to_string(), non_default)
}

fn separate_scope(key: &str) -> (&str, &str) {
    if key.starts_with('@') {
        cut(key, "/")
    } else {
        ("", key)
    }
}

fn separate_name(key: &str, lock_ver: f64) -> (String, &str) {
    let sep = if lock_ver < 6.0 { "/" } else { "@" };
    let (name, version) = cut(key, sep);
    (name.to_string(), version)
}

/// Removes peer dependency suffixes: `7.21.5_@babel+core@7.21.8` (v5) or
/// `7.21.5(@babel/core@7.20.7)` (v6+) → `7.21.5`.
fn trim_peer_deps(version: &str, lock_ver: f64) -> String {
    let sep = if lock_ver < 6.0 { "_" } else { "(" };
    cut(version, sep).0.to_string()
}

/// Keeps only valid semantic versions; file paths and URLs give "".
fn parse_version(version: &str, lock_ver: f64) -> String {
    if lock_ver < 9.0 && (version.starts_with("file:") || version.starts_with("http")) {
        return String::new();
    }
    if semver::Version::parse(version).is_err() {
        return String::new();
    }
    version.to_string()
}

fn vcs_ref(reference: &str) -> Vec<ExternalRef> {
    if reference.is_empty() {
        Vec::new()
    } else {
        vec![ExternalRef::new(RefType::Vcs, reference)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pnpm_keys() {
        let cases = [
            ("/lodash/4.17.10", 5.4, ("lodash", "4.17.10", "")),
            (
                "registry.npmjs.org/@babel/generator/7.21.9",
                5.4,
                ("@babel/generator", "7.21.9", ""),
            ),
            (
                "private.npm.org/@babel/generator/7.21.9",
                5.4,
                (
                    "@babel/generator",
                    "7.21.9",
                    "private.npm.org/@babel/generator/7.21.9",
                ),
            ),
            (
                "/@babel/core/7.21.5_@babel+x@1.0.0",
                5.4,
                ("@babel/core", "7.21.5", ""),
            ),
            ("/asap@2.0.6", 6.0, ("asap", "2.0.6", "")),
            (
                "/@babel/core@7.21.5(@x/y@1.0.0)",
                6.0,
                ("@babel/core", "7.21.5", ""),
            ),
            (
                "debug@4.3.4(supports-color@8.1.1)",
                9.0,
                ("debug", "4.3.4", ""),
            ),
            ("@scope/pkg@1.0.0", 9.0, ("@scope/pkg", "1.0.0", "")),
            ("nokey", 6.0, ("", "", "nokey")),
        ];
        for (key, ver, (name, version, reference)) in cases {
            let got = parse_pnpm_key(key, ver);
            assert_eq!(
                (got.0.as_str(), got.1.as_str(), got.2.as_str()),
                (name, version, reference),
                "{key}"
            );
        }
    }

    #[test]
    fn versions_must_be_semver() {
        assert_eq!(parse_version("1.2.3", 6.0), "1.2.3");
        assert_eq!(parse_version("file:pkg", 6.0), "");
        assert_eq!(parse_version("https://x/y.tgz", 6.0), "");
        assert_eq!(parse_version("link:../a", 9.0), "");
    }

    #[test]
    fn unsupported_or_missing_version_gives_nothing() {
        let p = PnpmParser::new();
        assert!(
            p.parse(b"lockfileVersion: 5\npackages: {}\n")
                .unwrap()
                .packages
                .is_empty()
        );
        assert!(p.parse(b"").unwrap().packages.is_empty());
    }
}
