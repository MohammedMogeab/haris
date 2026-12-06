//! RubyGems versions and constraints compared with recorded reference results.

use haris_version::gem::{Constraints, Version};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "In")]
    input: String,
    valid: bool,
    str: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ConstraintRow {
    constraint: String,
    valid: bool,
    checks: Option<Vec<bool>>,
}

#[derive(Deserialize)]
struct Table {
    versions: Vec<Row>,
    valid: Vec<String>,
    compare: Vec<Vec<i32>>,
    constraints: Vec<ConstraintRow>,
}

fn table() -> Table {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testdata/gem.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn parses_versions() {
    for r in table().versions {
        let got = Version::parse(&r.input);
        assert_eq!(got.is_ok(), r.valid, "{:?}", r.input);
        if let Ok(v) = got {
            assert_eq!(v.to_string(), r.str, "{:?}", r.input);
        }
    }
}

#[test]
fn compares_versions() {
    let t = table();
    let parsed: Vec<Version> = t.valid.iter().map(|v| Version::parse(v).unwrap()).collect();
    for (i, a) in parsed.iter().enumerate() {
        for (j, b) in parsed.iter().enumerate() {
            assert_eq!(
                a.compare(b),
                t.compare[i][j].cmp(&0),
                "{:?} vs {:?}",
                t.valid[i],
                t.valid[j]
            );
        }
    }
}

#[test]
fn checks_constraints() {
    let t = table();
    for c in t.constraints {
        let got = Constraints::parse(&c.constraint);
        assert_eq!(got.is_ok(), c.valid, "{:?}", c.constraint);
        let Ok(cs) = got else { continue };
        for (v, want) in t.valid.iter().zip(c.checks.unwrap_or_default()) {
            let version = Version::parse(v).unwrap();
            assert_eq!(cs.check(&version), want, "{:?} on {v:?}", c.constraint);
        }
    }
}
