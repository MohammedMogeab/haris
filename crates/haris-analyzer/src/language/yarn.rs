//! Yarn: `yarn.lock` does not say which packages are direct or dev dependencies, so the
//! `package.json` next to it (and its workspaces) are used to mark them.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use haris_lockfile::nodejs::packagejson::{PackageJson, parse_package_json};
use haris_lockfile::nodejs::yarn::Patterns;
use haris_lockfile::{ParseResult, package_id};
use haris_types::{LangType, Package, Relationship, sort_packages};
use haris_version::npm;

use super::{find_files, glob, join, on_disk};

/// `npm:other-name@^1.0` aliases: (protocol, name, `@version` or empty, version).
static FRAGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([^\t\n\x0C\r ]+):(@?.*?)(@(.*?)|)$").expect("valid regex"));

/// Whether `version` satisfies the npm range `constraint` (pre-releases included).
fn match_version(version: &str, constraint: &str) -> Result<bool, String> {
    let v = npm::parse_version(version).map_err(|_| format!("npm version error ({version})"))?;
    let options = npm::Options {
        include_pre_release: true,
        include_build_metadata: false,
    };
    let c = npm::Constraints::parse_with(constraint, options)
        .map_err(|_| format!("npm constraint error ({constraint})"))?;
    Ok(c.check(&v))
}

fn read_package_json(root: &Path, rel: &str) -> Result<Option<PackageJson>, String> {
    match std::fs::read(on_disk(root, rel)) {
        Ok(data) => parse_package_json(&data)
            .map(Some)
            .map_err(|e| format!("unable to parse {rel:?}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// A `package.json` turned into a package of the result.
fn as_package(pj: &PackageJson, rel_path: &str, relationship: Relationship) -> Package {
    Package {
        id: if pj.id.is_empty() {
            rel_path.to_string()
        } else {
            pj.id.clone()
        },
        name: pj.name.clone(),
        version: pj.version.clone(),
        licenses: pj.licenses.clone(),
        relationship,
        ..Package::default()
    }
}

struct Walker<'a> {
    pkgs: BTreeMap<String, Package>,
    patterns: &'a Patterns,
}

impl Walker<'_> {
    fn walk_direct(
        &mut self,
        parent: &mut Package,
        direct: &[(String, String)],
        dev: bool,
    ) -> Result<(), String> {
        let mut seen: HashSet<String> = HashSet::new();
        let ids: Vec<String> = self.pkgs.keys().cloned().collect();
        for id in ids {
            let mut pkg = self.pkgs[&id].clone();
            let Some((_, constraint)) = direct.iter().find(|(n, _)| *n == pkg.name) else {
                continue;
            };
            let mut constraint = constraint.clone();
            if let Some(m) = FRAGMENT_RE.captures(&constraint.clone()) {
                pkg.name = m.get(2).map_or("", |g| g.as_str()).to_string();
                constraint = m.get(4).map_or("", |g| g.as_str()).to_string();
            }
            let pattern = package_id(LangType::Yarn, &pkg.name, &constraint);
            let pinned = self
                .patterns
                .get(&pkg.id)
                .is_some_and(|ps| ps.contains(&pattern));
            if !pinned && !match_version(&pkg.version, &constraint)? {
                continue;
            }
            if pkg.relationship == Relationship::Unknown || pkg.dev {
                pkg.dev = dev;
            }
            pkg.relationship = Relationship::Direct;
            self.pkgs.insert(pkg.id.clone(), pkg.clone());
            seen.insert(pkg.id.clone());
            parent.depends_on.push(pkg.id.clone());
            self.walk_indirect(&pkg, &mut seen);
        }
        Ok(())
    }

    fn walk_indirect(&mut self, pkg: &Package, seen: &mut HashSet<String>) {
        for id in &pkg.depends_on {
            if seen.contains(id) {
                continue;
            }
            let Some(mut dep) = self.pkgs.get(id).cloned() else {
                continue;
            };
            if dep.relationship == Relationship::Unknown || dep.dev {
                dep.dev = pkg.dev;
            }
            dep.relationship = Relationship::Indirect;
            self.pkgs.insert(dep.id.clone(), dep.clone());
            seen.insert(dep.id.clone());
            self.walk_indirect(&dep, seen);
        }
    }

    /// Dev dependencies first, then production (and optional) ones.
    fn resolve(&mut self, pj: &PackageJson, pkg: &mut Package) -> Result<(), String> {
        self.walk_direct(pkg, &pj.dev_dependencies, true)?;
        let mut prod = pj.dependencies.clone();
        for (name, c) in &pj.optional_dependencies {
            match prod.iter_mut().find(|(n, _)| n == name) {
                Some(entry) => entry.1 = c.clone(),
                None => prod.push((name.clone(), c.clone())),
            }
        }
        self.walk_direct(pkg, &prod, false)
    }
}

/// Marks direct, indirect and dev packages using the `package.json` in `dir` (relative to
/// `root`, `/`-separated) and its workspaces; the project and workspaces are added as
/// packages. Returns `Ok(None)` when there is no `package.json`; an error leaves the
/// lockfile's packages unchanged.
pub fn apply_package_json(
    root: &Path,
    dir: &str,
    result: &ParseResult,
    patterns: &Patterns,
) -> Result<Option<Vec<Package>>, String> {
    let rel = join(dir, "package.json");
    let Some(root_json) = read_package_json(root, &rel)? else {
        return Ok(None);
    };
    // Workspace package.json files, in walk order.
    let mut workspaces: Vec<(PackageJson, String)> = Vec::new();
    for ws in &root_json.workspaces {
        for m in glob(root, &join(dir, ws))? {
            for f in find_files(root, &m, "package.json") {
                if let Some(pj) = read_package_json(root, &f)? {
                    workspaces.push((pj, f));
                }
            }
        }
    }

    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    for p in &result.packages {
        let mut p = p.clone();
        p.depends_on = result
            .dependencies
            .iter()
            .find(|d| d.id == p.id)
            .map(|d| d.depends_on.clone())
            .unwrap_or_default();
        pkgs.insert(p.id.clone(), p);
    }
    let mut walker = Walker { pkgs, patterns };

    let mut root_pkg = as_package(&root_json, &rel, Relationship::Root);
    for (pj, path) in &workspaces {
        root_pkg
            .depends_on
            .push(as_package(pj, path, Relationship::Workspace).id);
    }
    walker.resolve(&root_json, &mut root_pkg)?;
    root_pkg.depends_on.sort();
    walker.pkgs.insert(root_pkg.id.clone(), root_pkg);
    for (pj, path) in &workspaces {
        let mut ws = as_package(pj, path, Relationship::Workspace);
        walker.resolve(pj, &mut ws)?;
        ws.depends_on.sort();
        walker.pkgs.insert(ws.id.clone(), ws);
    }
    let mut out: Vec<Package> = walker.pkgs.into_values().collect();
    sort_packages(&mut out);
    Ok(Some(out))
}
