//! Checks the dpkg status parser against expected results stored as
//! `<file>.golden.json` next to each `*.status` fixture.

use std::path::Path;

use haris_analyzer::dpkg::parse_status;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Expected {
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
    epoch: i64,
    src_epoch: i64,
    depends_on: Vec<String>,
}

#[test]
fn dpkg_status_reference_files() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/dpkg");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "status") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let golden = std::fs::read_to_string(format!("{}.golden.json", path.display())).unwrap();
        let want: Vec<Expected> = serde_json::from_str(&golden).unwrap();
        let got: Vec<Expected> = parse_status(&std::fs::read(&path).unwrap())
            .unwrap()
            .into_iter()
            .map(|p| Expected {
                id: p.id,
                name: p.name,
                version: p.version,
                release: p.release,
                arch: p.arch,
                src_name: p.src_name,
                src_version: p.src_version,
                src_release: p.src_release,
                maintainer: p.maintainer,
                epoch: p.epoch,
                src_epoch: p.src_epoch,
                depends_on: p.depends_on,
            })
            .collect();
        assert_eq!(got, want, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 6);
}
