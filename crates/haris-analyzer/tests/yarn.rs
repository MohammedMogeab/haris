//! The yarn.lock + package.json step compared with results recorded from the reference
//! analyzer (licences are not compared).

use std::collections::BTreeMap;
use std::path::Path;

use haris_analyzer::language::yarn::apply_package_json;
use haris_lockfile::nodejs::yarn::YarnParser;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "ID")]
    id: String,
    name: String,
    version: String,
    relationship: String,
    dev: bool,
    depends_on: Vec<String>,
}

fn yarn_locks(root: &Path, rel: &str, out: &mut Vec<String>) {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        let r = if rel.is_empty() {
            n.clone()
        } else {
            format!("{rel}/{n}")
        };
        if root.join(&r).is_dir() {
            if n != "node_modules" && n != ".yarn" {
                yarn_locks(root, &r, out);
            }
        } else if n == "yarn.lock" {
            out.push(r);
        }
    }
}

#[test]
fn matches_reference_analyzer() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/yarn");
    let mut projects: Vec<_> = std::fs::read_dir(&base)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    projects.sort();
    for project in projects {
        let golden = project.join("analyzed.golden.json");
        let Ok(data) = std::fs::read(&golden) else {
            continue;
        };
        let want: BTreeMap<String, Vec<Row>> = serde_json::from_slice(&data).unwrap();
        let mut locks = Vec::new();
        yarn_locks(&project, "", &mut locks);
        let mut got: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        for lock in locks {
            let data = std::fs::read(project.join(&lock)).unwrap();
            let Ok((result, patterns)) = YarnParser::new().parse_with_patterns(&data) else {
                continue;
            };
            if result.packages.is_empty() {
                continue;
            }
            let dir = lock.rsplit_once('/').map_or(".", |(d, _)| d);
            let packages = match apply_package_json(&project, dir, &result, &patterns) {
                Ok(Some(p)) => p,
                _ => result
                    .packages
                    .iter()
                    .map(|p| {
                        let mut p = p.clone();
                        p.depends_on = result
                            .dependencies
                            .iter()
                            .find(|d| d.id == p.id)
                            .map(|d| d.depends_on.clone())
                            .unwrap_or_default();
                        p
                    })
                    .collect(),
            };
            let rows = packages
                .into_iter()
                .map(|p| {
                    let mut d = p.depends_on.clone();
                    d.sort();
                    Row {
                        id: p.id,
                        name: p.name,
                        version: p.version,
                        relationship: p.relationship.to_string(),
                        dev: p.dev,
                        depends_on: d,
                    }
                })
                .collect();
            got.insert(lock, rows);
        }
        assert_eq!(got, want, "{}", project.display());
    }
}
