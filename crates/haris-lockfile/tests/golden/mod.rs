//! Compares parser output with expected results stored next to each test file as
//! `<file>.golden.json`.

// Each test binary uses a different subset of these helpers.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use haris_lockfile::{ParseResult, Parser};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Golden {
    pub error: bool,
    pub packages: Vec<GoldenPackage>,
    pub dependencies: Vec<GoldenDependency>,
    #[serde(default)]
    pub patterns: Option<std::collections::BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct GoldenPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    pub dev: bool,
    pub licenses: Vec<String>,
    pub relationship: String,
    pub depends_on: Vec<String>,
    pub locations: Vec<[usize; 2]>,
    pub external_references: Vec<[String; 2]>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct GoldenDependency {
    pub id: String,
    pub depends_on: Vec<String>,
}

pub fn testdata_dir(eco: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata")
        .join(eco)
}

/// Every input file in `dir` that has a golden file, sorted by name.
pub fn cases(dir: &Path) -> Vec<(PathBuf, Golden)> {
    cases_with_suffix(dir, ".golden.json")
}

/// Every input file in `dir` with a `<file><suffix>` golden file, sorted by name.
pub fn cases_with_suffix(dir: &Path, suffix: &str) -> Vec<(PathBuf, Golden)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && !p.to_string_lossy().ends_with(".golden.json"))
        .filter_map(|p| {
            let golden = PathBuf::from(format!("{}{suffix}", p.display()));
            let text = std::fs::read_to_string(&golden).ok()?;
            let g: Golden = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("bad golden {}: {e}", golden.display()));
            Some((p, g))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!out.is_empty(), "no golden cases in {}", dir.display());
    out
}

pub fn to_golden_packages(res: &ParseResult) -> Vec<GoldenPackage> {
    res.packages
        .iter()
        .map(|p| GoldenPackage {
            id: p.id.clone(),
            name: p.name.clone(),
            version: p.version.clone(),
            dev: p.dev,
            licenses: p.licenses.clone(),
            relationship: p.relationship.to_string(),
            depends_on: p.depends_on.clone(),
            locations: p
                .locations
                .iter()
                .map(|l| [l.start_line, l.end_line])
                .collect(),
            external_references: p
                .external_references
                .iter()
                .map(|r| [r.ref_type.to_string(), r.url.clone()])
                .collect(),
        })
        .collect()
}

/// Dependency lists are compared as sets: the reference output does not fix their order.
pub fn normalize_deps(deps: &mut [GoldenDependency]) {
    for d in deps.iter_mut() {
        d.depends_on.sort();
    }
}

/// Runs `parser` on every case in `eco` and checks the result against its golden file.
pub fn check_all<P: Parser>(eco: &str, parser: &P) {
    for (path, golden) in cases(&testdata_dir(eco)) {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let data = std::fs::read(&path).unwrap();
        check_one(&name, parser.parse(&data), golden);
    }
}

pub fn check_one(name: &str, result: Result<ParseResult, haris_lockfile::Error>, golden: Golden) {
    check_one_with(name, result, golden, false);
}

/// Like [`check_one`]; with `unordered`, package and dependency order is ignored.
pub fn check_one_with(
    name: &str,
    result: Result<ParseResult, haris_lockfile::Error>,
    mut golden: Golden,
    unordered: bool,
) {
    let res = match result {
        Err(e) => {
            assert!(golden.error, "{name}: unexpected error: {e}");
            return;
        }
        Ok(r) => r,
    };
    assert!(
        !golden.error,
        "{name}: expected an error, got {} packages",
        res.packages.len()
    );
    let mut got_pkgs = to_golden_packages(&res);
    if unordered {
        let key = |p: &GoldenPackage| (p.name.clone(), p.version.clone(), p.id.clone());
        got_pkgs.sort_by_key(key);
        golden.packages.sort_by_key(key);
    }
    assert_eq!(got_pkgs, golden.packages, "{name}: packages");
    let mut got: Vec<GoldenDependency> = res
        .dependencies
        .iter()
        .map(|d| GoldenDependency {
            id: d.id.clone(),
            depends_on: d.depends_on.clone(),
        })
        .collect();
    normalize_deps(&mut got);
    normalize_deps(&mut golden.dependencies);
    if unordered {
        got.sort_by(|a, b| a.id.cmp(&b.id));
        golden.dependencies.sort_by(|a, b| a.id.cmp(&b.id));
    }
    assert_eq!(got, golden.dependencies, "{name}: dependencies");
}

/// Runs `parser` on every case in `eco` whose golden file has `suffix`.
pub fn check_all_with<P: Parser>(eco: &str, parser: &P, suffix: &str, unordered: bool) {
    let all = cases_with_suffix(&testdata_dir(eco), suffix);
    for (path, golden) in all {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let data = std::fs::read(&path).unwrap();
        check_one_with(&name, parser.parse(&data), golden, unordered);
    }
}
