//! C/C++: `conan.lock`, version 1 (a `graph_lock` of nodes) or 2 (a `requires` list).

use std::collections::HashMap;

use haris_types::{Dependency, LangType, Location, Package, Relationship};

use crate::decode::str_field;
use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct ConanParser;

impl ConanParser {
    pub fn new() -> Self {
        ConanParser
    }
}

fn object(node: &Node, what: &str) -> Result<(), Error> {
    match node.value {
        Value::Object(_) | Value::Null => Ok(()),
        _ => Err(Error::format(node, format!("{what} must be an object"))),
    }
}

/// A list of strings (`null` items read as "").
fn strings(node: Option<&Node>, what: &str) -> Result<Vec<(String, Location)>, Error> {
    match node.map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(Vec::new()),
        Some((_, Value::Array(items))) => items
            .iter()
            .map(|i| match &i.value {
                Value::String(s) => Ok((s.clone(), i.location())),
                Value::Null => Ok((String::new(), i.location())),
                _ => Err(Error::format(i, format!("{what} must contain strings"))),
            })
            .collect(),
        Some((n, _)) => Err(Error::format(n, format!("\"{what}\" must be an array"))),
    }
}

/// `zlib/1.2.13@user/channel#rev` → (`zlib`, `1.2.13`).
fn parse_ref(text: &str) -> Option<(&str, &str)> {
    let base = text.split('@').next().unwrap_or("");
    let base = base.split('#').next().unwrap_or("");
    let parts: Vec<&str> = base.split('/').collect();
    match parts.as_slice() {
        [name, version] => Some((name, version)),
        _ => None,
    }
}

fn to_package(reference: &str, location: Location) -> Option<Package> {
    let (name, version) = parse_ref(reference)?;
    Some(Package {
        id: package_id(LangType::Conan, name, version),
        name: name.to_string(),
        version: version.to_string(),
        locations: vec![location],
        ..Package::default()
    })
}

impl Parser for ConanParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        object(&root, "conan.lock")?;
        let nodes = match root.get("graph_lock") {
            Some(g) => {
                object(g, "\"graph_lock\"")?;
                match g.get("nodes").map(|n| (n, &n.value)) {
                    None | Some((_, Value::Null)) => None,
                    Some((_, Value::Object(m))) => Some(m),
                    Some((n, _)) => return Err(Error::format(n, "\"nodes\" must be an object")),
                }
            }
            None => None,
        };
        // The requires list is decoded either way.
        let requires = strings(root.get("requires"), "requires")?;

        let Some(nodes) = nodes else {
            let packages = requires
                .into_iter()
                .filter_map(|(r, loc)| to_package(&r, loc))
                .collect();
            return Ok(ParseResult {
                packages,
                dependencies: Vec::new(),
            });
        };

        let mut decoded = Vec::new();
        for (key, node) in nodes {
            object(node, "node")?;
            let reference = str_field(node, "ref")?;
            let reqs: Vec<String> = strings(node.get("requires"), "requires")?
                .into_iter()
                .map(|(s, _)| s)
                .collect();
            decoded.push((key.as_str(), reference, reqs, node.location()));
        }
        let direct: Vec<String> = decoded
            .iter()
            .find(|(k, ..)| *k == "0")
            .map(|(_, _, reqs, _)| reqs.clone())
            .unwrap_or_default();
        let mut parsed: HashMap<&str, Package> = HashMap::new();
        for (key, reference, _, location) in &decoded {
            if reference.is_empty() {
                continue;
            }
            let Some(mut pkg) = to_package(reference, *location) else {
                continue;
            };
            pkg.relationship = if direct.iter().any(|d| d == key) {
                Relationship::Direct
            } else {
                Relationship::Indirect
            };
            parsed.insert(key, pkg);
        }
        let mut packages = Vec::new();
        let mut deps = Vec::new();
        for (key, _, reqs, _) in &decoded {
            let Some(pkg) = parsed.get(key) else {
                continue;
            };
            let children: Vec<String> = reqs
                .iter()
                .filter_map(|r| parsed.get(r.as_str()).map(|c| c.id.clone()))
                .collect();
            if !children.is_empty() {
                deps.push(Dependency {
                    id: pkg.id.clone(),
                    depends_on: children,
                });
            }
            packages.push(pkg.clone());
        }
        Ok(ParseResult {
            packages,
            dependencies: deps,
        })
    }
}
