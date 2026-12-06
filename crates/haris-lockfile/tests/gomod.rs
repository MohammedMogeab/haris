//! go.mod parsing compared with results recorded from the reference implementation.

use std::collections::BTreeMap;
use std::path::Path;

use haris_lockfile::golang::GoModParser;
use serde_json::{Value, json};

fn result(parser: &GoModParser, data: &[u8]) -> Value {
    let Ok((r, skip)) = parser.parse_go_mod(data) else {
        return json!({ "Error": true });
    };
    let packages: Vec<Value> = r
        .packages
        .iter()
        .map(|p| {
            let refs: Vec<String> = p
                .external_references
                .iter()
                .map(|e| format!("{} {}", e.ref_type.as_str(), e.url))
                .collect();
            json!({ "ID": p.id, "Name": p.name, "Version": p.version,
                    "Relationship": p.relationship.to_string(), "Refs": refs })
        })
        .collect();
    let deps: BTreeMap<_, _> = r
        .dependencies
        .iter()
        .map(|d| (d.id.clone(), d.depends_on.clone()))
        .collect();
    json!({ "Error": false, "SkipIndirect": skip, "Packages": packages, "Deps": deps })
}

fn check_all(parser: GoModParser, suffix: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/gomod");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "mod") {
            continue;
        }
        let stem = path.file_stem().unwrap().to_string_lossy();
        let golden = dir.join(format!("{stem}{suffix}.golden.json"));
        let want: Value = serde_json::from_slice(&std::fs::read(&golden).unwrap()).unwrap();
        let got = result(&parser, &std::fs::read(&path).unwrap());
        if want["Error"] == true {
            assert_eq!(got["Error"], true, "{stem}: should be rejected");
        } else {
            assert_eq!(got, want, "{stem}");
        }
        checked += 1;
    }
    assert!(checked >= 50, "only {checked} cases");
}

#[test]
fn matches_reference() {
    check_all(GoModParser::new(true, false), "");
}

#[test]
fn matches_reference_with_stdlib() {
    check_all(GoModParser::new(true, true), ".stdlib");
}
