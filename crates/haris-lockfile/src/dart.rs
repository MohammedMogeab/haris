//! Dart: `pubspec.lock`.

use haris_types::{LangType, Package, Relationship};
use yaml_rust2::Yaml;

use crate::yaml::{field, load, mapping, scalar, yaml_err};
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct PubParser;

impl PubParser {
    pub fn new() -> Self {
        PubParser
    }
}

fn relationship(dep: &str) -> Relationship {
    match dep {
        "direct main" | "direct dev" => Relationship::Direct,
        "transitive" => Relationship::Indirect,
        _ => Relationship::Unknown,
    }
}

impl Parser for PubParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let docs = load(input, "pubspec.lock")?;
        // Decoding an empty stream is an error, as in the reference.
        let doc = docs
            .first()
            .ok_or_else(|| yaml_err("failed to decode pubspec.lock: EOF"))?;
        if !matches!(doc, Yaml::Hash(_) | Yaml::Null) {
            return Err(yaml_err("pubspec.lock must be a mapping"));
        }
        let mut pkgs = Vec::new();
        for (name, dep) in mapping(field(doc, "packages"), "packages")?.unwrap_or_default() {
            if !matches!(dep, Yaml::Hash(_) | Yaml::Null | Yaml::BadValue) {
                return Err(yaml_err("package must be a mapping"));
            }
            let version = scalar(field(dep, "version"), "version")?;
            let kind = scalar(field(dep, "dependency"), "dependency")?;
            scalar(field(dep, "source"), "source")?;
            pkgs.push(Package {
                id: package_id(LangType::Pub, &name, &version),
                name,
                version,
                relationship: relationship(&kind),
                ..Package::default()
            });
        }
        Ok(ParseResult {
            packages: pkgs,
            dependencies: Vec::new(),
        })
    }
}
