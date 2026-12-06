//! Package lists compared with output recorded from the reference reader.

use std::path::PathBuf;

use serde_json::{Value, json};

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata")
        .join(name)
}

fn optional_list(v: &[String]) -> Value {
    if v.is_empty() { Value::Null } else { json!(v) }
}

fn check(name: &str) {
    let pkgs = haris_rpmdb::list_packages(&testdata(name)).unwrap();
    let got: Vec<Value> = pkgs
        .iter()
        .map(|p| {
            json!({
                "epoch": p.epoch, "name": p.name, "version": p.version,
                "release": p.release, "arch": p.arch, "source_rpm": p.source_rpm,
                "size": p.size, "license": p.license, "vendor": p.vendor,
                "modularity_label": p.modularity_label, "summary": p.summary,
                "sig_md5": p.sig_md5, "provides": optional_list(&p.provides),
                "requires": optional_list(&p.requires),
            })
        })
        .collect();
    let golden = std::fs::read(testdata(&format!("{name}.golden.json"))).unwrap();
    let want: Value = serde_json::from_slice(&golden).unwrap();
    assert_eq!(Value::Array(got), want, "{name}");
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

#[test]
fn not_a_database() {
    // JSON is neither SQLite nor NDB, and fails the BerkeleyDB metadata checks.
    assert!(haris_rpmdb::list_packages(&testdata("Packages.golden.json")).is_err());
}

#[test]
fn header_needs_tags() {
    assert!(haris_rpmdb::header::import(&[0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    assert!(haris_rpmdb::header::import(&[0, 0]).is_err());
}

#[test]
fn reads_databases_from_memory() {
    for name in ["rpmdb.sqlite", "Packages", "Packages.db"] {
        let path = testdata(name);
        let from_file = haris_rpmdb::list_packages(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            haris_rpmdb::list_packages_from_bytes(&bytes).unwrap(),
            from_file,
            "{name}"
        );
    }
}
