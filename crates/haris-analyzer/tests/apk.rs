//! Checks the apk database parser against expected results stored as
//! `<file>.golden.json` next to each `*.installed` fixture.

use std::path::Path;

use haris_analyzer::apk::parse_installed;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Expected {
    #[serde(rename = "ID")]
    id: String,
    name: String,
    version: String,
    arch: String,
    src_name: String,
    src_version: String,
    maintainer: String,
    depends_on: Vec<String>,
}

#[test]
fn apk_installed_reference_files() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/apk");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "installed") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let golden = std::fs::read_to_string(format!("{}.golden.json", path.display())).unwrap();
        let want: Vec<Expected> = serde_json::from_str(&golden).unwrap();
        let got: Vec<Expected> = parse_installed(&std::fs::read(&path).unwrap())
            .into_iter()
            .map(|p| Expected {
                id: p.id,
                name: p.name,
                version: p.version,
                arch: p.arch,
                src_name: p.src_name,
                src_version: p.src_version,
                maintainer: p.maintainer,
                depends_on: p.depends_on,
            })
            .collect();
        assert_eq!(got, want, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 3);
}
