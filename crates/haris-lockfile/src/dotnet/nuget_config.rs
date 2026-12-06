//! `packages.config`: the older NuGet manifest, one `<package id version>` per package.

use haris_types::Package;

use super::{attr, children, expect_root, parse_xml};
use crate::nodejs::unique_packages;
use crate::{Error, ParseResult, Parser};

#[derive(Debug, Default, Clone, Copy)]
pub struct NugetConfigParser;

impl NugetConfigParser {
    pub fn new() -> Self {
        NugetConfigParser
    }
}

/// A boolean attribute as Go's `strconv.ParseBool` reads it; missing is `false`.
fn parse_bool(s: &str) -> Result<bool, Error> {
    match s.trim() {
        "" => Ok(false),
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        other => Err(Error::Format {
            line: 0,
            message: format!("invalid boolean {other:?}"),
        }),
    }
}

impl Parser for NugetConfigParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let doc = parse_xml(input)?;
        let root = expect_root(&doc, "packages")?;
        let mut pkgs = Vec::new();
        for node in children(&root, "package") {
            let dev = parse_bool(attr(&node, "developmentDependency"))?;
            let id = attr(&node, "id");
            if id.is_empty() || dev {
                continue;
            }
            pkgs.push(Package {
                name: id.to_string(),
                version: attr(&node, "version").to_string(),
                ..Package::default()
            });
        }
        Ok(ParseResult {
            packages: unique_packages(pkgs),
            dependencies: Vec::new(),
        })
    }
}
