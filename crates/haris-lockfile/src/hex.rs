//! Elixir: `mix.lock`, one `"name": {:hex, :name, "version", ...}` entry per line.

use haris_types::{LangType, Location, Package};

use crate::nodejs::unique_packages;
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct MixLockParser;

impl MixLockParser {
    pub fn new() -> Self {
        MixLockParser
    }
}

impl Parser for MixLockParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = String::from_utf8_lossy(input);
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let mut pkgs = Vec::new();
        for (i, raw) in lines.iter().enumerate() {
            let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
            let Some((name, body)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim_matches('"');
            let fields: Vec<&str> = body
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|f| !f.is_empty())
                .collect();
            // Hex entries have at least 8 fields; git dependencies have fewer.
            if fields.len() < 8 {
                continue;
            }
            let version = fields[2].trim_matches('"');
            pkgs.push(Package {
                id: package_id(LangType::Hex, name, version),
                name: name.to_string(),
                version: version.to_string(),
                locations: vec![Location {
                    start_line: i + 1,
                    end_line: i + 1,
                }],
                ..Package::default()
            });
        }
        Ok(ParseResult {
            packages: unique_packages(pkgs),
            dependencies: Vec::new(),
        })
    }
}
