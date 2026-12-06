//! Prints Go and Rust binary parse results as JSON lines, for paths read from stdin.

use std::collections::BTreeMap;
use std::io::BufRead;

use haris_lockfile::ParseResult;
use haris_lockfile::golang::binary::{BinaryError as GoError, GoBinaryParser};
use haris_lockfile::rust::binary::{BinaryError as RustError, RustBinaryParser};
use serde_json::{Value, json};

fn result(path: &str, kind: &str, r: Result<ParseResult, &'static str>) -> Value {
    match r {
        Err(e) => json!({ "File": path, "Kind": kind, "Error": e }),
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
            json!({ "File": path, "Kind": kind, "Error": "", "Packages": if pkgs.is_empty() { Value::Null } else { json!(pkgs) }, "Deps": deps })
        }
    }
}

fn main() {
    for path in std::io::stdin().lock().lines() {
        let path = path.expect("readable stdin");
        let Ok(data) = std::fs::read(&path) else {
            println!("{}", json!({ "File": path, "Kind": "go", "Error": "open" }));
            println!(
                "{}",
                json!({ "File": path, "Kind": "rust", "Error": "open" })
            );
            continue;
        };
        let go = GoBinaryParser::new()
            .parse_binary(&data)
            .map_err(|e| match e {
                GoError::UnrecognizedExe => "unrecognized",
                GoError::NotGo => "none",
                GoError::Malformed(_) => "other",
            });
        println!("{}", result(&path, "go", go));
        let rust = RustBinaryParser::new()
            .parse_binary(&data)
            .map_err(|e| match e {
                RustError::UnrecognizedExe => "unrecognized",
                RustError::NotAuditable => "none",
                RustError::Malformed(_) => "other",
            });
        println!("{}", result(&path, "rust", rust));
    }
}
