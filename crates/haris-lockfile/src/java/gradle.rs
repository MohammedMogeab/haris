//! `gradle.lockfile`: one `group:artifact:version=configuration,...` line per dependency.
//! A dependency used only by test configurations is a dev dependency.

use haris_types::{LangType, Location, Package, Relationship};

use crate::nodejs::unique_packages;
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct GradleLockParser;

impl GradleLockParser {
    pub fn new() -> Self {
        GradleLockParser
    }
}

impl Parser for GradleLockParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = String::from_utf8_lossy(input);
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let mut pkgs = Vec::new();
        for (i, raw) in lines.iter().enumerate() {
            let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
            if line.starts_with('#') {
                continue;
            }
            let dep: Vec<&str> = line.split(':').collect();
            // Skips the last line, which lists empty configurations.
            if dep.len() != 3 {
                continue;
            }
            let name = format!("{}:{}", dep[0], dep[1]);
            let (version, class_paths) = dep[2].split_once('=').unwrap_or((dep[2], ""));
            // Configuration names are not trimmed, as in the reference.
            let dev = class_paths.split(',').all(|c| c.starts_with("test"));
            pkgs.push(Package {
                id: package_id(LangType::Gradle, &name, version),
                name,
                version: version.to_string(),
                dev,
                relationship: Relationship::Unknown,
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
