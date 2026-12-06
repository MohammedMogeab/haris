//! Go semantic versions compared with results recorded from the reference implementation.

use haris_version::gosemver;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "In")]
    input: String,
    canonical: String,
    major: String,
    prerelease: String,
    build: String,
    valid: bool,
}

#[derive(Deserialize)]
struct Table {
    rows: Vec<Row>,
    compare: Vec<Vec<i32>>,
}

fn table() -> Table {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testdata/gosemver.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn parts() {
    for r in table().rows {
        let v = r.input.as_str();
        assert_eq!(gosemver::is_valid(v), r.valid, "valid {v}");
        assert_eq!(gosemver::canonical(v), r.canonical, "canonical {v}");
        assert_eq!(gosemver::major(v), r.major, "major {v}");
        assert_eq!(gosemver::prerelease(v), r.prerelease, "prerelease {v}");
        assert_eq!(gosemver::build(v), r.build, "build {v}");
    }
}

#[test]
fn compare() {
    let t = table();
    for (i, a) in t.rows.iter().enumerate() {
        for (j, b) in t.rows.iter().enumerate() {
            let want = t.compare[i][j].cmp(&0);
            let got = gosemver::compare(&a.input, &b.input);
            assert_eq!(got, want, "{} vs {}", a.input, b.input);
        }
    }
}
