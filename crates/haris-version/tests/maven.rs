//! Maven versions and ranges compared with recorded reference results.

use haris_version::maven::{Constraints, Version};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ConstraintRow {
    constraint: String,
    valid: bool,
    checks: Option<Vec<bool>>,
}

#[derive(Deserialize)]
struct Table {
    versions: Vec<String>,
    compare: Vec<Vec<i32>>,
    constraints: Vec<ConstraintRow>,
}

fn table() -> Table {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testdata/maven.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn compares_versions() {
    let t = table();
    let parsed: Vec<Version> = t.versions.iter().map(|v| Version::parse(v)).collect();
    let mut failures = Vec::new();
    for (i, a) in parsed.iter().enumerate() {
        for (j, b) in parsed.iter().enumerate() {
            if a.compare(b) != t.compare[i][j].cmp(&0) {
                failures.push(format!("{:?} vs {:?}", t.versions[i], t.versions[j]));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures: {:?}",
        failures.len(),
        &failures[..failures.len().min(10)]
    );
}

#[test]
fn checks_constraints() {
    let t = table();
    let mut failures = Vec::new();
    for c in t.constraints {
        let got = Constraints::parse(&c.constraint);
        assert_eq!(got.is_ok(), c.valid, "{:?}", c.constraint);
        let Ok(cs) = got else { continue };
        for (v, want) in t.versions.iter().zip(c.checks.unwrap_or_default()) {
            if cs.check(&Version::parse(v)) != want {
                failures.push(format!("{:?} on {v:?}", c.constraint));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures: {:?}",
        failures.len(),
        &failures[..failures.len().min(10)]
    );
}
