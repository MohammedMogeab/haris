//! Swift: `Package.resolved` (Swift Package Manager) and `Podfile.lock` (CocoaPods).

use std::collections::HashMap;

use haris_types::{Dependency, LangType, Package, sort_dependencies, sort_packages};
use yaml_rust2::Yaml;

use crate::decode::{int_field, str_field};
use crate::json::{self, Node, Value};
use crate::nodejs::unique_packages;
use crate::yaml::{field, load, scalar, yaml_err};
use crate::{Error, ParseResult, Parser, package_id};

/// Parses `Package.resolved`, versions 1 to 3.
#[derive(Debug, Default, Clone, Copy)]
pub struct SwiftParser;

impl SwiftParser {
    pub fn new() -> Self {
        SwiftParser
    }
}

fn array<'a>(node: Option<&'a Node>, what: &str) -> Result<&'a [Node], Error> {
    match node.map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(&[]),
        Some((_, Value::Array(a))) => Ok(a),
        Some((n, _)) => Err(Error::format(n, format!("\"{what}\" must be an array"))),
    }
}

fn object(node: &Node, what: &str) -> Result<(), Error> {
    match node.value {
        Value::Object(_) | Value::Null => Ok(()),
        _ => Err(Error::format(node, format!("{what} must be an object"))),
    }
}

impl Parser for SwiftParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        object(&root, "Package.resolved")?;
        let version = int_field(&root, "version")?;
        let object_pins = match root.get("object") {
            Some(o) => {
                object(o, "\"object\"")?;
                array(o.get("pins"), "pins")?
            }
            None => &[],
        };
        let top_pins = array(root.get("pins"), "pins")?;
        // Both lists are decoded (and type-checked); the file version picks one.
        let mut decoded = Vec::new();
        for pin in object_pins.iter().chain(top_pins) {
            object(pin, "pin")?;
            let state = match pin.get("state") {
                Some(s) => {
                    object(s, "\"state\"")?;
                    (
                        str_field(s, "version")?,
                        str_field(s, "branch")?,
                        str_field(s, "revision")?,
                    )
                }
                None => Default::default(),
            };
            decoded.push((
                pin,
                str_field(pin, "package")?,
                str_field(pin, "repositoryURL")?,
                str_field(pin, "location")?,
                state,
            ));
        }
        let use_top = version > 1;
        let mut pkgs = Vec::new();
        for (i, (pin, _, url, location, (ver, branch, _))) in decoded.into_iter().enumerate() {
            let from_top = i >= object_pins.len();
            if from_top != use_top {
                continue;
            }
            let name = if use_top { location } else { url };
            let name = name.strip_prefix("https://").unwrap_or(&name);
            let name = name.trim_end_matches('/');
            let name = name.strip_suffix(".git").unwrap_or(name).to_string();
            if ver.is_empty() && branch.is_empty() {
                continue;
            }
            let version = if ver.is_empty() { branch } else { ver };
            pkgs.push(Package {
                id: package_id(LangType::Swift, &name, &version),
                name,
                version,
                locations: vec![pin.location()],
                ..Package::default()
            });
        }
        sort_packages(&mut pkgs);
        Ok(ParseResult {
            packages: pkgs,
            dependencies: Vec::new(),
        })
    }
}

/// Parses `Podfile.lock`.
#[derive(Debug, Default, Clone, Copy)]
pub struct CocoaPodsParser;

impl CocoaPodsParser {
    pub fn new() -> Self {
        CocoaPodsParser
    }
}

fn pod_id(name: &str, version: &str) -> String {
    package_id(LangType::Cocoapods, name, version)
}

/// `Name (1.2.3)` → package. Other shapes are skipped.
fn parse_pod(dep: &str) -> Option<Package> {
    let parts: Vec<&str> = dep.split(" (").collect();
    let [name, rest] = parts.as_slice() else {
        return None;
    };
    let version = rest.trim().trim_matches(['(', ')']).to_string();
    Some(Package {
        id: pod_id(name, &version),
        name: name.to_string(),
        version,
        ..Package::default()
    })
}

impl Parser for CocoaPodsParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let docs = load(input, "Podfile.lock")?;
        let doc = docs
            .first()
            .ok_or_else(|| yaml_err("failed to decode cocoapods lock file: EOF"))?;
        if !matches!(doc, Yaml::Hash(_) | Yaml::Null) {
            return Err(yaml_err("Podfile.lock must be a mapping"));
        }
        let pods: &[Yaml] = match field(doc, "PODS") {
            Yaml::Null | Yaml::BadValue => &[],
            Yaml::Array(a) => a,
            _ => return Err(yaml_err("PODS must be a list")),
        };
        let mut parsed: HashMap<String, Package> = HashMap::new();
        let mut children: Vec<(String, Vec<String>)> = Vec::new();
        for pod in pods {
            match pod {
                Yaml::String(s) => {
                    if let Some(p) = parse_pod(s) {
                        parsed.insert(p.name.clone(), p);
                    }
                }
                Yaml::Hash(h) => {
                    // Only string keys make a map of pods.
                    if h.keys().any(|k| !matches!(k, Yaml::String(_))) {
                        continue;
                    }
                    for (k, v) in h {
                        let Some(p) = parse_pod(k.as_str().unwrap_or_default()) else {
                            continue;
                        };
                        let name = p.name.clone();
                        parsed.insert(name.clone(), p);
                        let Yaml::Array(list) = v else {
                            return Err(yaml_err("invalid value of cocoapods direct dependency"));
                        };
                        let mut names = Vec::new();
                        for child in list {
                            let Yaml::String(s) = child else {
                                return Err(yaml_err(format!(
                                    "must be a string: {}",
                                    scalar(child, "pod").unwrap_or_default()
                                )));
                            };
                            if let Some(first) = s.split_whitespace().next() {
                                names.push(first.to_string());
                            }
                        }
                        match children.iter_mut().find(|(n, _)| *n == name) {
                            Some((_, existing)) => existing.extend(names),
                            None if !names.is_empty() => children.push((name, names)),
                            None => {}
                        }
                    }
                }
                _ => {}
            }
        }
        let mut deps: Vec<Dependency> = children
            .into_iter()
            .map(|(name, names)| Dependency {
                id: parsed.get(&name).map(|p| p.id.clone()).unwrap_or_default(),
                depends_on: names
                    .iter()
                    .map(|c| pod_id(c, parsed.get(c).map_or("", |p| p.version.as_str())))
                    .collect(),
            })
            .collect();
        sort_dependencies(&mut deps);
        Ok(ParseResult {
            packages: unique_packages(parsed.into_values().collect()),
            dependencies: deps,
        })
    }
}
