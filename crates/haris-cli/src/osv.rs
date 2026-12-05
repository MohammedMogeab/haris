//! Loads advisories in the OSV format (<https://ossf.github.io/osv-schema/>).
//!
//! Accepts a single advisory, a JSON array of advisories, or a directory of such files.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// One advisory, reduced to what matching and reporting need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    /// Severity label when the source provides one (e.g. GitHub's `database_specific`).
    pub severity: Option<String>,
    pub affected: Vec<Affected>,
}

/// The affected versions of one package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affected {
    pub ecosystem: String,
    pub name: String,
    /// Alternative constraints, e.g. `">=1.0.0, <1.2.3"` or `"=2.0.1"`.
    pub vulnerable: Vec<String>,
    /// Versions that fix the advisory, from `fixed` events.
    pub fixed: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OsvFile {
    Many(Vec<OsvRecord>),
    One(Box<OsvRecord>),
}

#[derive(Debug, Deserialize)]
struct OsvRecord {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    range_type: String,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

/// An error reading advisories.
#[derive(Debug)]
pub struct LoadError {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for LoadError {}

/// Loads advisories from a file or a directory (searched recursively for `.json` files).
/// Withdrawn advisories are dropped.
pub fn load(path: &Path) -> Result<Vec<Advisory>, LoadError> {
    let err = |p: &Path, m: String| LoadError {
        path: p.display().to_string(),
        message: m,
    };
    let mut files = Vec::new();
    let meta = std::fs::metadata(path).map_err(|e| err(path, e.to_string()))?;
    if meta.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).map_err(|e| err(&dir, e.to_string()))? {
                let p = entry.map_err(|e| err(&dir, e.to_string()))?.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "json") {
                    files.push(p);
                }
            }
        }
        files.sort();
    } else {
        files.push(path.to_path_buf());
    }

    let mut out = Vec::new();
    for file in files {
        let bytes = std::fs::read(&file).map_err(|e| err(&file, e.to_string()))?;
        out.extend(parse(&bytes).map_err(|m| err(&file, m))?);
    }
    Ok(out)
}

/// Parses one OSV document (a single advisory or an array). Withdrawn advisories are dropped.
pub fn parse(bytes: &[u8]) -> Result<Vec<Advisory>, String> {
    let parsed: OsvFile =
        serde_json::from_slice(bytes).map_err(|e| format!("not an OSV advisory: {e}"))?;
    let records = match parsed {
        OsvFile::Many(v) => v,
        OsvFile::One(r) => vec![*r],
    };
    Ok(records
        .into_iter()
        .filter(|r| r.withdrawn.is_none())
        .map(convert)
        .collect())
}

fn convert(r: OsvRecord) -> Advisory {
    let severity = r
        .database_specific
        .as_ref()
        .and_then(|d| d.get("severity"))
        .and_then(|s| s.as_str())
        .map(str::to_uppercase);
    let affected = r
        .affected
        .into_iter()
        .filter_map(|a| {
            let pkg = a.package?;
            let mut vulnerable = Vec::new();
            let mut fixed = Vec::new();
            for range in a.ranges.iter().filter(|r| r.range_type != "GIT") {
                range_constraints(&range.events, &mut vulnerable, &mut fixed);
            }
            vulnerable.extend(a.versions.iter().map(|v| format!("={v}")));
            fixed.sort();
            fixed.dedup();
            Some(Affected {
                ecosystem: pkg.ecosystem,
                name: pkg.name,
                vulnerable,
                fixed,
            })
        })
        .collect();
    Advisory {
        id: r.id,
        aliases: r.aliases,
        summary: r.summary,
        severity,
        affected,
    }
}

/// Turns OSV events into constraints: each `introduced` opens a range that the next
/// `fixed` (exclusive) or `last_affected` (inclusive) closes; an open range has no
/// upper bound. `introduced: "0"` means "from the first version".
fn range_constraints(events: &[OsvEvent], vulnerable: &mut Vec<String>, fixed: &mut Vec<String>) {
    let lower = |intro: &Option<String>| match intro.as_deref() {
        None | Some("0") => None,
        Some(v) => Some(format!(">={v}")),
    };
    let join = |lo: Option<String>, hi: String| match lo {
        Some(lo) => format!("{lo}, {hi}"),
        None => hi,
    };
    let mut open: Option<Option<String>> = None;
    for e in events {
        if let Some(v) = &e.introduced {
            if let Some(prev) = open.take() {
                vulnerable.push(lower(&prev).unwrap_or_else(|| ">=0".into()));
            }
            open = Some(Some(v.clone()));
        } else if let Some(v) = &e.fixed {
            fixed.push(v.clone());
            let lo = open.take().and_then(|i| lower(&i));
            vulnerable.push(join(lo, format!("<{v}")));
        } else if let Some(v) = &e.last_affected {
            let lo = open.take().and_then(|i| lower(&i));
            vulnerable.push(join(lo, format!("<={v}")));
        }
    }
    if let Some(intro) = open {
        vulnerable.push(lower(&intro).unwrap_or_else(|| ">=0".into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(list: &[(&str, &str)]) -> Vec<OsvEvent> {
        list.iter()
            .map(|(k, v)| OsvEvent {
                introduced: (*k == "introduced").then(|| v.to_string()),
                fixed: (*k == "fixed").then(|| v.to_string()),
                last_affected: (*k == "last_affected").then(|| v.to_string()),
            })
            .collect()
    }

    fn ranges(list: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        let (mut v, mut f) = (Vec::new(), Vec::new());
        range_constraints(&events(list), &mut v, &mut f);
        (v, f)
    }

    #[test]
    fn events_to_constraints() {
        assert_eq!(
            ranges(&[("introduced", "0"), ("fixed", "2.0.0")]).0,
            ["<2.0.0"]
        );
        assert_eq!(
            ranges(&[
                ("introduced", "1.0.0"),
                ("fixed", "1.2.3"),
                ("introduced", "2.0.0")
            ])
            .0,
            [">=1.0.0, <1.2.3", ">=2.0.0"]
        );
        assert_eq!(
            ranges(&[("introduced", "1.0.0"), ("last_affected", "1.4.0")]).0,
            [">=1.0.0, <=1.4.0"]
        );
        assert_eq!(ranges(&[("introduced", "0")]).0, [">=0"]);
        assert_eq!(
            ranges(&[("introduced", "0"), ("fixed", "2.0.0")]).1,
            ["2.0.0"]
        );
    }

    #[test]
    fn loads_single_and_array_and_skips_withdrawn() {
        let dir = std::env::temp_dir().join(format!("haris-osv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("one.json"),
            r#"{"id":"A-1","summary":"s","database_specific":{"severity":"high"},
                "affected":[{"package":{"ecosystem":"npm","name":"ms"},
                  "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]},
                            {"type":"GIT","events":[{"introduced":"abc"}]}],
                  "versions":["1.0.0"]}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("many.json"),
            r#"[{"id":"B-1","withdrawn":"2024-01-01T00:00:00Z","affected":[]},{"id":"B-2"}]"#,
        )
        .unwrap();
        let mut ids: Vec<Advisory> = load(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        ids.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(
            ids.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            ["A-1", "B-2"]
        );
        let a = &ids[0];
        assert_eq!(a.severity.as_deref(), Some("HIGH"));
        assert_eq!(a.affected[0].vulnerable, ["<2.0.0", "=1.0.0"]);
        assert_eq!(a.affected[0].fixed, ["2.0.0"]);
    }
}
