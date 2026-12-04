// Derived from Trivy (https://github.com/aquasecurity/trivy),
// pkg/dependency/parser/php/composer/parse.go.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

//! Parser for `composer.lock`.

use std::collections::HashMap;

use haris_licensing::split_licenses;
use haris_types::{
    Dependency, LangType, Package, Relationship, sort_dependencies, sort_packages,
};

use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

/// Parses `composer.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ComposerParser;

impl ComposerParser {
    pub fn new() -> Self {
        ComposerParser
    }
}

/// The fields of one entry in `packages` or `packages-dev`.
struct PackageInfo<'a> {
    name: String,
    version: String,
    /// Required package names, in file order. Version constraints are not needed.
    require: Vec<String>,
    license: Option<&'a Node>,
    node: &'a Node,
}

impl Parser for ComposerParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        expect_object(&root)?;
        let prod = package_list(&root, "packages")?;
        let dev = package_list(&root, "packages-dev")?;

        // Keyed by package name. Production packages are parsed first so they take
        // precedence when the same package is in both "packages" and "packages-dev".
        let mut pkgs: HashMap<String, Package> = HashMap::new();
        // Keyed by package ID: names of the packages it requires.
        let mut found_deps: Vec<(String, Vec<String>)> = Vec::new();
        parse_packages(prod, false, &mut pkgs, &mut found_deps);
        parse_packages(dev, true, &mut pkgs, &mut found_deps);

        // Resolve required names to package IDs.
        let mut deps: Vec<Dependency> = found_deps
            .into_iter()
            .map(|(id, names)| {
                let mut depends_on: Vec<String> = names
                    .iter()
                    .filter_map(|name| pkgs.get(name).map(|p| p.id.clone()))
                    .collect();
                depends_on.sort();
                Dependency { id, depends_on }
            })
            .collect();

        let mut packages: Vec<Package> = pkgs.into_values().collect();
        sort_packages(&mut packages);
        sort_dependencies(&mut deps);
        Ok(ParseResult { packages, dependencies: deps })
    }
}

fn parse_packages(
    list: Vec<PackageInfo<'_>>,
    is_dev: bool,
    pkgs: &mut HashMap<String, Package>,
    found_deps: &mut Vec<(String, Vec<String>)>,
) {
    for info in list {
        // Skip a package already seen (production packages win over dev packages).
        if pkgs.contains_key(&info.name) {
            continue;
        }
        let pkg = Package {
            id: package_id(LangType::Composer, &info.name, &info.version),
            name: info.name.clone(),
            version: info.version,
            // composer.lock doesn't say which dependencies are direct or indirect.
            relationship: Relationship::Unknown,
            licenses: licenses(info.license),
            locations: vec![info.node.location()],
            dev: is_dev,
            ..Package::default()
        };

        // Skip platform packages (php, ext-*, lib-*, composer-plugin-api, ...).
        // Unlike regular packages, their names never contain a vendor prefix.
        // See https://getcomposer.org/doc/01-basic-usage.md#platform-packages
        let depends_on: Vec<String> =
            info.require.into_iter().filter(|name| name.contains('/')).collect();
        if !depends_on.is_empty() {
            found_deps.push((pkg.id.clone(), depends_on));
        }
        pkgs.insert(info.name, pkg);
    }
}

/// Licences from a string (possibly with separators) or an array of strings.
/// See https://getcomposer.org/doc/04-schema.md#license
fn licenses(node: Option<&Node>) -> Vec<String> {
    match node.map(|n| &n.value) {
        Some(Value::String(s)) => split_licenses(s),
        Some(Value::Array(items)) => {
            items.iter().filter_map(|n| n.as_str().map(str::to_string)).collect()
        }
        _ => Vec::new(),
    }
}

fn expect_object(node: &Node) -> Result<(), Error> {
    if node.as_object().is_some() {
        Ok(())
    } else {
        Err(Error::format(node, "expected a JSON object"))
    }
}

/// Reads an optional string field. A missing or `null` field is the empty string.
fn string_field(obj: &Node, key: &str) -> Result<String, Error> {
    match obj.get(key) {
        None => Ok(String::new()),
        Some(n) => match &n.value {
            Value::Null => Ok(String::new()),
            Value::String(s) => Ok(s.clone()),
            _ => Err(Error::format(n, format!("\"{key}\" must be a string"))),
        },
    }
}

fn package_list<'a>(root: &'a Node, key: &str) -> Result<Vec<PackageInfo<'a>>, Error> {
    let Some(list) = root.get(key) else {
        return Ok(Vec::new());
    };
    let items = match &list.value {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        _ => return Err(Error::format(list, format!("\"{key}\" must be an array"))),
    };
    items
        .iter()
        .map(|item| {
            expect_object(item)?;
            Ok(PackageInfo {
                name: string_field(item, "name")?,
                version: string_field(item, "version")?,
                require: require_names(item)?,
                license: item.get("license"),
                node: item,
            })
        })
        .collect()
}

fn require_names(item: &Node) -> Result<Vec<String>, Error> {
    let Some(req) = item.get("require") else {
        return Ok(Vec::new());
    };
    match &req.value {
        Value::Null => Ok(Vec::new()),
        Value::Object(members) => members
            .iter()
            .map(|(name, constraint)| match constraint.value {
                Value::String(_) | Value::Null => Ok(name.clone()),
                _ => Err(Error::format(constraint, "\"require\" values must be strings")),
            })
            .collect(),
        _ => Err(Error::format(req, "\"require\" must be an object")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> Result<ParseResult, Error> {
        ComposerParser::new().parse(src.as_bytes())
    }

    #[test]
    fn production_package_wins_over_dev_duplicate() {
        let res = parse(
            r#"{"packages":[{"name":"a/b","version":"1.0.0"}],
                "packages-dev":[{"name":"a/b","version":"2.0.0"}]}"#,
        )
        .unwrap();
        assert_eq!(res.packages.len(), 1);
        assert_eq!(res.packages[0].version, "1.0.0");
        assert!(!res.packages[0].dev);
    }

    #[test]
    fn unresolved_requirements_keep_an_empty_dependency() {
        // Trivy still emits the dependency entry when none of its requirements resolve.
        let res =
            parse(r#"{"packages":[{"name":"a/b","version":"1","require":{"x/y":"^1"}}]}"#)
                .unwrap();
        assert_eq!(
            res.dependencies,
            vec![Dependency { id: "a/b@1".into(), depends_on: vec![] }]
        );
    }

    #[test]
    fn license_string_is_split() {
        let res = parse(
            r#"{"packages":[{"name":"a/b","version":"1","license":"MIT or Apache-2.0"}]}"#,
        )
        .unwrap();
        assert_eq!(res.packages[0].licenses, ["MIT", "Apache-2.0"]);
    }

    #[test]
    fn missing_and_null_lists_are_empty() {
        assert!(parse("{}").unwrap().packages.is_empty());
        assert!(parse(r#"{"packages":null}"#).unwrap().packages.is_empty());
    }

    #[test]
    fn wrong_shapes_are_errors() {
        assert!(parse("[]").is_err());
        assert!(parse(r#"{"packages":{}}"#).is_err());
        assert!(parse(r#"{"packages":[{"name":1}]}"#).is_err());
        assert!(parse(r#"{"packages":[{"name":"a/b","require":[]}]}"#).is_err());
        assert!(parse("not json").is_err());
    }
}
