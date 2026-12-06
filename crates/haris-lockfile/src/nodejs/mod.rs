//! Node.js ecosystem parsers.

use std::collections::HashMap;

use haris_types::{Package, sort_packages};

pub mod bun;
pub mod npm;
pub mod packagejson;
pub mod pnpm;
pub mod yarn;

/// Merges packages with the same name and version: the result is a dev package only if
/// every copy is, and it keeps every location. The first copy's other fields win.
pub(crate) fn unique_packages(pkgs: Vec<Package>) -> Vec<Package> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Package> = Vec::new();
    for pkg in pkgs {
        let key = format!("{}@{}", pkg.name, pkg.version);
        match index.get(&key) {
            None => {
                index.insert(key, out.len());
                out.push(pkg);
            }
            Some(&i) => {
                let saved = &mut out[i];
                if !pkg.dev {
                    saved.dev = false;
                }
                if !pkg.locations.is_empty() {
                    saved.locations.extend(pkg.locations);
                    saved.locations.sort_by_key(|l| l.start_line);
                }
            }
        }
    }
    sort_packages(&mut out);
    out
}
