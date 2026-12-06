//! Prints go.mod parse results as JSON lines, one per path read from stdin:
//! `cargo run --example gomod_dump < paths.txt`. Set `MIN_VERSION=1` to report `stdlib`.

use std::collections::BTreeMap;
use std::io::BufRead;

use haris_lockfile::golang::GoModParser;
use serde_json::json;

fn main() {
    let parser = GoModParser::new(true, std::env::var("MIN_VERSION").as_deref() == Ok("1"));
    for path in std::io::stdin().lock().lines() {
        let path = path.expect("readable stdin");
        let result = std::fs::read(&path)
            .ok()
            .and_then(|data| parser.parse_go_mod(&data).ok());
        let Some((r, skip)) = result else {
            println!("{}", json!({ "File": path, "Error": true }));
            continue;
        };
        let packages: Vec<_> = r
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
        println!(
            "{}",
            json!({ "File": path, "Error": false, "SkipIndirect": skip,
                    "Packages": packages, "Deps": deps })
        );
    }
}
