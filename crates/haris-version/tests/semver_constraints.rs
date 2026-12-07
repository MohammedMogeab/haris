//! Semver constraints compared with recorded reference results.

use haris_version::semver::{ConstraintOptions, Constraints, Version};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    constraint: String,
    valid: bool,
    checks: Vec<Option<Vec<bool>>>,
}

#[derive(Deserialize)]
struct Table {
    versions: Vec<String>,
    constraints: Vec<Row>,
}

#[test]
fn matches_reference() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/testdata/semver_constraints.json"
    );
    let t: Table = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut failures = Vec::new();
    for row in t.constraints {
        let mut i = 0;
        for pre in [false, true] {
            for zero in [false, true] {
                let options = ConstraintOptions {
                    zero_padding: zero,
                    include_pre_release: pre,
                };
                let got = Constraints::parse_with(&row.constraint, options);
                assert_eq!(got.is_ok(), row.valid, "{:?}", row.constraint);
                if let Ok(cs) = got {
                    let want = row.checks[i].clone().unwrap_or_default();
                    for (v, w) in t.versions.iter().zip(want) {
                        if cs.check(&Version::parse(v).unwrap()) != w {
                            failures
                                .push(format!("{:?} pre={pre} zero={zero} on {v}", row.constraint));
                        }
                    }
                }
                i += 1;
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
