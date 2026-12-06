//! Composer: packages required by `composer.json` (in `require` or `require-dev`) are
//! direct dependencies; the other `composer.lock` packages are indirect.

use std::path::Path;

use haris_lockfile::json::{self, Node, Value};
use haris_types::{Package, Relationship};

/// The names of a `name → constraint` map; values must be strings (Go `encoding/json`).
fn names(root: &Node, key: &str) -> Result<Vec<String>, String> {
    match root.get_folded(key).map(|n| &n.value) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(members)) => members
            .iter()
            .map(|(k, v)| match v.value {
                Value::String(_) | Value::Null => Ok(k.clone()),
                _ => Err(format!("json decode error: {key} values must be strings")),
            })
            .collect(),
        Some(_) => Err(format!("json decode error: {key} must be an object")),
    }
}

/// Marks direct and indirect packages using the `composer.json` in `dir`. Returns
/// `Ok(None)` when there is no `composer.json`.
pub fn apply_composer_json(
    dir: &Path,
    packages: &[Package],
) -> Result<Option<Vec<Package>>, String> {
    let data = match std::fs::read(dir.join("composer.json")) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let root = json::parse_lenient(&data).map_err(|e| format!("json decode error: {e}"))?;
    if !matches!(root.value, Value::Object(_) | Value::Null) {
        return Err("json decode error: composer.json must be an object".into());
    }
    let require = names(&root, "require")?;
    let require_dev = names(&root, "require-dev")?;
    Ok(Some(
        packages
            .iter()
            .map(|p| {
                let mut p = p.clone();
                p.relationship = if require.contains(&p.name) || require_dev.contains(&p.name) {
                    Relationship::Direct
                } else {
                    Relationship::Indirect
                };
                p
            })
            .collect(),
    ))
}
