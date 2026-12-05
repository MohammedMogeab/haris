//! Parser for `Pipfile.lock`. Only the `default` (production) section is read.

use haris_types::{Location, Package};

use crate::decode::{expect_object, object_field, str_field};
use crate::json::{self, Value};
use crate::{Error, ParseResult, Parser};

/// Parses `Pipfile.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PipenvParser;

impl PipenvParser {
    pub fn new() -> Self {
        PipenvParser
    }
}

impl Parser for PipenvParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        expect_object(&root, "Pipfile.lock")?;
        let mut pkgs = Vec::new();
        for (name, dep) in object_field(&root, "default")?.unwrap_or_default() {
            expect_object(dep, "a dependency entry")?;
            // A `null` entry has no location.
            let location = match dep.value {
                Value::Null => Location::default(),
                _ => dep.location(),
            };
            pkgs.push(Package {
                name: name.clone(),
                // "==1.2.3" → "1.2.3"
                version: str_field(dep, "version")?
                    .trim_start_matches('=')
                    .to_string(),
                locations: vec![location],
                ..Package::default()
            });
        }
        pkgs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ParseResult {
            packages: pkgs,
            dependencies: Vec::new(),
        })
    }
}
