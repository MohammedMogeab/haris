//! Prints the packages in an RPM database as JSON: `cargo run --example dump -- <path>`.

use serde_json::{Value, json};

fn main() {
    let path = std::env::args().nth(1).expect("usage: dump <rpmdb>");
    let Ok(pkgs) = haris_rpmdb::list_packages(path.as_ref()) else {
        println!(r#"{{"error":true}}"#);
        return;
    };
    let out: Vec<Value> = pkgs
        .iter()
        .map(|p| {
            json!({
                "epoch": p.epoch, "name": p.name, "version": p.version,
                "release": p.release, "arch": p.arch, "source_rpm": p.source_rpm,
                "size": p.size, "license": p.license, "vendor": p.vendor,
                "modularity_label": p.modularity_label, "summary": p.summary,
                "sig_md5": p.sig_md5,
                "provides": if p.provides.is_empty() { Value::Null } else { json!(p.provides) },
                "requires": if p.requires.is_empty() { Value::Null } else { json!(p.requires) },
            })
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
