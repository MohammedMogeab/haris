//! Lockfile + manifest steps compared with results recorded from the reference analyzers
//! (licences are not compared). Each project directory holds `analyzed.golden.json`.

use std::collections::BTreeMap;
use std::path::Path;

use haris_lockfile::Parser;
use haris_types::Package;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "ID")]
    id: String,
    name: String,
    version: String,
    relationship: String,
    dev: bool,
    depends_on: Vec<String>,
}

fn rows(packages: Vec<Package>) -> Vec<Row> {
    packages
        .into_iter()
        .map(|p| {
            let mut d = p.depends_on.clone();
            d.sort();
            Row {
                id: p.id,
                name: p.name,
                version: p.version,
                relationship: p.relationship.to_string(),
                dev: p.dev,
                depends_on: d,
            }
        })
        .collect()
}

/// Packages with their dependencies attached, as the reference analyzers report them.
fn with_deps(result: &haris_lockfile::ParseResult) -> Vec<Package> {
    result
        .packages
        .iter()
        .map(|p| {
            let mut p = p.clone();
            p.depends_on = result
                .dependencies
                .iter()
                .find(|d| d.id == p.id)
                .map(|d| d.depends_on.clone())
                .unwrap_or_default();
            p
        })
        .collect()
}

/// Runs `analyze` on the lockfile named `lock_name` at the top of each project of `suite`.
fn check(suite: &str, lock_name: &str, analyze: impl Fn(&Path, &[u8]) -> Option<Vec<Package>>) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata")
        .join(suite);
    let mut projects: Vec<_> = std::fs::read_dir(&base)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    projects.sort();
    let mut checked = 0;
    for project in projects {
        let Ok(data) = std::fs::read(project.join("analyzed.golden.json")) else {
            continue;
        };
        let want: BTreeMap<String, Vec<Row>> = serde_json::from_slice(&data).unwrap();
        let mut got: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        if let Ok(lock) = std::fs::read(project.join(lock_name))
            && let Some(packages) = analyze(&project, &lock)
        {
            got.insert(lock_name.to_string(), rows(packages));
        }
        assert_eq!(got, want, "{}", project.display());
        checked += 1;
    }
    assert!(checked > 0, "no {suite} projects");
}

#[test]
fn composer() {
    use haris_analyzer::language::composer::apply_composer_json;
    use haris_lockfile::php::composer::ComposerParser;
    check("composer", "composer.lock", |dir, lock| {
        let result = ComposerParser::new().parse(lock).ok()?;
        let packages = with_deps(&result);
        let mut out = match apply_composer_json(dir, &packages) {
            Ok(Some(p)) => p,
            _ => packages,
        };
        haris_types::sort_packages(&mut out);
        Some(out)
    });
}

/// A manifest step of an analyzer.
type Step = fn(&Path, &[Package]) -> Result<Option<Vec<Package>>, String>;

/// Applies a pyproject step, keeping the packages unchanged when it fails or finds none.
fn python_step(dir: &Path, packages: Vec<Package>, step: Step) -> Vec<Package> {
    match step(dir, &packages) {
        Ok(Some(p)) => p,
        _ => packages,
    }
}

#[test]
fn poetry() {
    use haris_analyzer::language::python::apply_poetry_pyproject;
    use haris_lockfile::python::poetry::PoetryParser;
    check("poetry", "poetry.lock", |dir, lock| {
        let result = PoetryParser::new().parse(lock).ok()?;
        // The reference sorts before this step and not after it.
        Some(python_step(dir, with_deps(&result), apply_poetry_pyproject))
    });
}

#[test]
fn pylock() {
    use haris_analyzer::language::python::apply_pylock_pyproject;
    use haris_lockfile::python::pylock::PylockParser;
    check("pylock", "pylock.toml", |dir, lock| {
        let result = PylockParser::new().parse(lock).ok()?;
        let mut out = python_step(dir, with_deps(&result), apply_pylock_pyproject);
        haris_types::sort_packages(&mut out);
        Some(out)
    });
}

#[test]
fn cargo() {
    use haris_analyzer::language::cargo::apply_cargo_toml;
    use haris_lockfile::rust::cargo::CargoParser;
    check("cargo", "Cargo.lock", |dir, lock| {
        let result = CargoParser::new().parse(lock).ok()?;
        let packages = with_deps(&result);
        let mut out = match apply_cargo_toml(dir, ".", &packages) {
            Ok(Some(p)) => p,
            _ => packages,
        };
        haris_types::sort_packages(&mut out);
        Some(out)
    });
}
