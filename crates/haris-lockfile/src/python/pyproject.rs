//! `pyproject.toml`: the dependencies a Python project declares (PEP 621 `[project]` or
//! Poetry's `[tool.poetry]`), by normalized name.

use std::collections::{BTreeMap, BTreeSet};

use toml::Value;

use super::normalize_pkg_name;
use crate::Error;

/// Declared dependencies; `None` when the table is absent.
pub type Deps = Option<BTreeSet<String>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PyProject {
    pub project_dependencies: Deps,
    /// `[project.optional-dependencies]`; `None` when absent.
    pub optional_dependencies: Option<BTreeMap<String, Deps>>,
    pub poetry_dependencies: Deps,
    /// `[tool.poetry.group.<name>.dependencies]`.
    pub poetry_groups: BTreeMap<String, Deps>,
}

fn err(m: impl Into<String>) -> Error {
    Error::Format {
        line: 0,
        message: format!("toml decode error: {}", m.into()),
    }
}

/// A dependency table (Poetry v1: names as keys) or list (v2: requirement strings).
fn deps(value: Option<&Value>) -> Result<Deps, Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    let mut set = BTreeSet::new();
    match value {
        Value::Table(t) => {
            for name in t.keys() {
                set.insert(normalize_pkg_name(name, true));
            }
        }
        Value::Array(items) => {
            for item in items {
                let Value::String(dep) = item else {
                    return Err(err("dependencies must be a string"));
                };
                let dep: String = dep
                    .chars()
                    .map(|c| {
                        if matches!(c, '>' | '<' | '=' | '(' | '[') {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
                if let Some(first) = dep.split_whitespace().next() {
                    set.insert(normalize_pkg_name(first, true));
                }
            }
        }
        _ => return Err(err("dependencies must be a map")),
    }
    Ok(Some(set))
}

fn table<'a>(value: Option<&'a Value>, what: &str) -> Result<Option<&'a toml::Table>, Error> {
    match value {
        None => Ok(None),
        Some(Value::Table(t)) => Ok(Some(t)),
        Some(_) => Err(err(format!("{what} must be a table"))),
    }
}

/// Parses `pyproject.toml`.
pub fn parse(input: &[u8]) -> Result<PyProject, Error> {
    let text = std::str::from_utf8(input).map_err(|_| err("not valid UTF-8"))?;
    let root: toml::Table = toml::from_str(text).map_err(|e| err(e.to_string()))?;
    let mut out = PyProject::default();
    if let Some(project) = table(root.get("project"), "project")? {
        out.project_dependencies = deps(project.get("dependencies"))?;
        if let Some(optional) = table(
            project.get("optional-dependencies"),
            "optional-dependencies",
        )? {
            let mut groups = BTreeMap::new();
            for (name, v) in optional {
                groups.insert(name.clone(), deps(Some(v))?);
            }
            out.optional_dependencies = Some(groups);
        }
    }
    if let Some(tool) = table(root.get("tool"), "tool")?
        && let Some(poetry) = table(tool.get("poetry"), "poetry")?
    {
        out.poetry_dependencies = deps(poetry.get("dependencies"))?;
        if let Some(groups) = table(poetry.get("group"), "group")? {
            for (name, g) in groups {
                let Value::Table(g) = g else {
                    return Err(err("group must be a table"));
                };
                out.poetry_groups
                    .insert(name.clone(), deps(g.get("dependencies"))?);
            }
        }
    }
    Ok(out)
}

impl PyProject {
    /// Production dependencies: `[project]` ones (with optional groups) when declared,
    /// else Poetry's.
    pub fn main_deps(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if self.project_dependencies.is_some() || self.optional_dependencies.is_some() {
            out.extend(self.project_dependencies.iter().flatten().cloned());
            for d in self.optional_dependencies.iter().flat_map(|m| m.values()) {
                out.extend(d.iter().flatten().cloned());
            }
        } else {
            out.extend(self.poetry_dependencies.iter().flatten().cloned());
        }
        out
    }
}
