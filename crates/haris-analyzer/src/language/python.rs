//! Python: `pyproject.toml` next to `poetry.lock` or `pylock.toml` marks direct
//! dependencies (and, for Poetry, which packages only development groups need).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use haris_lockfile::python::pyproject::{self, PyProject};
use haris_types::{Package, Relationship};

fn read_pyproject(dir: &Path) -> Result<Option<PyProject>, String> {
    match std::fs::read(dir.join("pyproject.toml")) {
        Ok(data) => pyproject::parse(&data).map(Some).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn walk(id: &str, by_id: &BTreeMap<String, &Package>, visited: &mut BTreeSet<String>) {
    if !visited.insert(id.to_string()) {
        return;
    }
    for dep in by_id
        .get(id)
        .map(|p| p.depends_on.clone())
        .unwrap_or_default()
    {
        walk(&dep, by_id, visited);
    }
}

/// Poetry: packages that production dependencies do not reach are dev packages; packages
/// named in `pyproject.toml` (main or any group) are direct. `Ok(None)` without a
/// `pyproject.toml`.
pub fn apply_poetry_pyproject(
    dir: &Path,
    packages: &[Package],
) -> Result<Option<Vec<Package>>, String> {
    let Some(project) = read_pyproject(dir)? else {
        return Ok(None);
    };
    let main = project.main_deps();
    let mut direct = main.clone();
    for g in project.poetry_groups.values() {
        direct.extend(g.iter().flatten().cloned());
    }
    let by_id: BTreeMap<String, &Package> = packages.iter().map(|p| (p.id.clone(), p)).collect();
    let mut prod = BTreeSet::new();
    for p in by_id.values() {
        if main.contains(&p.name) {
            walk(&p.id, &by_id, &mut prod);
        }
    }
    Ok(Some(
        packages
            .iter()
            .map(|p| {
                let mut p = p.clone();
                p.dev = !prod.contains(&p.id) || p.dev;
                p.relationship = if direct.contains(&p.name) {
                    Relationship::Direct
                } else {
                    Relationship::Indirect
                };
                p
            })
            .collect(),
    ))
}

/// pylock: packages named as main dependencies are direct (and the root project depends on
/// them); other non-root packages are indirect. `Ok(None)` without a `pyproject.toml`.
pub fn apply_pylock_pyproject(
    dir: &Path,
    packages: &[Package],
) -> Result<Option<Vec<Package>>, String> {
    let Some(project) = read_pyproject(dir)? else {
        return Ok(None);
    };
    let main = project.main_deps();
    let mut out: Vec<Package> = packages.to_vec();
    let mut root = None;
    let mut root_deps = Vec::new();
    for (i, p) in out.iter_mut().enumerate() {
        if p.relationship == Relationship::Root {
            root = Some(i);
            continue;
        }
        p.relationship = Relationship::Indirect;
        if main.contains(&p.name) {
            p.relationship = Relationship::Direct;
            root_deps.push(p.id.clone());
        }
    }
    if let Some(i) = root {
        out[i].depends_on = root_deps;
    }
    Ok(Some(out))
}
