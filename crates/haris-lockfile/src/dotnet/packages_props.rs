//! `Directory.Packages.props` and `*.packages.props`: central package versions,
//! `<PackageVersion Include="X" Version="1.0" />` or `<PackageReference ...>`.

use haris_types::{LangType, Package};

use super::{attr, children, expect_root, parse_xml};
use crate::nodejs::unique_packages;
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct PackagesPropsParser;

impl PackagesPropsParser {
    pub fn new() -> Self {
        PackagesPropsParser
    }
}

/// An MSBuild property reference, `$(Name)`, whose value is not known here.
fn is_variable(s: &str) -> bool {
    s.starts_with("$(") && s.ends_with(')')
}

impl Parser for PackagesPropsParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let doc = parse_xml(input)?;
        let root = expect_root(&doc, "Project")?;
        let mut pkgs = Vec::new();
        for group in children(&root, "ItemGroup") {
            let entries =
                children(&group, "PackageReference").chain(children(&group, "PackageVersion"));
            for node in entries {
                let include = attr(&node, "Include");
                let name = if include.is_empty() {
                    attr(&node, "Update")
                } else {
                    include
                }
                .trim();
                let version = attr(&node, "Version").trim();
                if name.is_empty()
                    || version.is_empty()
                    || is_variable(name)
                    || is_variable(version)
                {
                    continue;
                }
                pkgs.push(Package {
                    id: package_id(LangType::NuGet, name, version),
                    name: name.to_string(),
                    version: version.to_string(),
                    ..Package::default()
                });
            }
        }
        Ok(ParseResult {
            packages: unique_packages(pkgs),
            dependencies: Vec::new(),
        })
    }
}
