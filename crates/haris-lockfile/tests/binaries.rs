//! Go and Rust binaries compared with results recorded from the reference parsers. The
//! fixtures are small synthetic ELF, PE and Mach-O files; real binaries were compared
//! separately (they are too large to keep here).

use std::collections::BTreeMap;
use std::path::Path;

use haris_lockfile::ParseResult;
use haris_lockfile::golang::binary::{BinaryError as GoError, GoBinaryParser};
use haris_lockfile::rust::binary::{BinaryError as RustError, RustBinaryParser};
use serde_json::{Value, json};

fn shape(r: Result<ParseResult, &str>) -> Value {
    match r {
        Err(e) => json!({ "Error": e }),
        Ok(r) => {
            let pkgs: Vec<Vec<String>> = r
                .packages
                .iter()
                .map(|p| {
                    vec![
                        p.id.clone(),
                        p.name.clone(),
                        p.version.clone(),
                        p.relationship.to_string(),
                    ]
                })
                .collect();
            let deps: BTreeMap<String, Vec<String>> = r
                .dependencies
                .iter()
                .map(|d| {
                    let mut v = d.depends_on.clone();
                    v.sort();
                    (d.id.clone(), v)
                })
                .collect();
            json!({ "Error": "", "Packages": if pkgs.is_empty() { Value::Null } else { json!(pkgs) }, "Deps": deps })
        }
    }
}

fn normalize(mut v: Value) -> Value {
    if v["Error"] != "" {
        return json!({ "Error": v["Error"] });
    }
    if v.get("Deps").is_none_or(Value::is_null) {
        v["Deps"] = json!({});
    }
    v
}

#[test]
fn matches_reference_results() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/binaries");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with(".golden.json") {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let golden: Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{name}.golden.json"))).unwrap(),
        )
        .unwrap();
        let go = GoBinaryParser::new()
            .parse_binary(&data)
            .map_err(|e| match e {
                GoError::UnrecognizedExe => "unrecognized",
                GoError::NotGo => "none",
                GoError::Malformed(_) => "other",
            });
        let rust = RustBinaryParser::new()
            .parse_binary(&data)
            .map_err(|e| match e {
                RustError::UnrecognizedExe => "unrecognized",
                RustError::NotAuditable => "none",
                RustError::Malformed(_) => "other",
            });
        assert_eq!(
            normalize(shape(go)),
            normalize(golden["go"].clone()),
            "{name}: go"
        );
        assert_eq!(
            normalize(shape(rust)),
            normalize(golden["rust"].clone()),
            "{name}: rust"
        );
        checked += 1;
    }
    assert!(checked >= 14, "only {checked} fixtures");
}
