//! RPM databases compared with output recorded from the reference analyzer.

use std::path::PathBuf;

use haris_analyzer::rpm::parse_database;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
struct Golden {
    #[serde(rename = "ID")]
    id: String,
    name: String,
    version: String,
    release: String,
    arch: String,
    src_name: String,
    src_version: String,
    src_release: String,
    maintainer: String,
    modularitylabel: String,
    epoch: i64,
    src_epoch: i64,
    licenses: Vec<String>,
    depends_on: Vec<String>,
}

fn check(name: &str) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let db = manifest.join("../haris-rpmdb/tests/testdata").join(name);
    let golden = manifest.join(format!("tests/testdata/rpm/{name}.golden.json"));
    let want: Vec<Golden> = serde_json::from_slice(&std::fs::read(golden).unwrap()).unwrap();
    let got: Vec<Golden> = parse_database(&db)
        .unwrap()
        .into_iter()
        .map(|p| Golden {
            id: p.id,
            name: p.name,
            version: p.version,
            release: p.release,
            arch: p.arch,
            src_name: p.src_name,
            src_version: p.src_version,
            src_release: p.src_release,
            maintainer: p.maintainer,
            modularitylabel: p.modularity_label,
            epoch: p.epoch,
            src_epoch: p.src_epoch,
            licenses: p.licenses,
            depends_on: p.depends_on,
        })
        .collect();
    assert_eq!(got, want, "{name}");
}

#[test]
fn sqlite() {
    check("rpmdb.sqlite");
}

#[test]
fn berkeley_db() {
    check("Packages");
}

#[test]
fn ndb() {
    check("Packages.db");
}
