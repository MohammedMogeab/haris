//! `Gemfile.lock` (Bundler).
//!
//! Gems are the four-space-indented `name (version)` lines of the `GEM`, `GIT` and `PATH`
//! sections; six-space lines under a gem are its dependencies. Gems listed under
//! `DEPENDENCIES` are direct dependencies.

use std::collections::HashMap;

use haris_types::{Dependency, LangType, Location, Package, Relationship, sort_packages};

use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct BundlerParser;

impl BundlerParser {
    pub fn new() -> Self {
        BundlerParser
    }
}

fn leading_spaces(line: &str) -> usize {
    line.chars().take_while(|&c| c == ' ').count()
}

fn id(name: &str, version: &str) -> String {
    package_id(LangType::Bundler, name, version)
}

impl Parser for BundlerParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = String::from_utf8_lossy(input);
        let mut all: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        // A trailing newline does not start another line.
        if all.last() == Some(&"") {
            all.pop();
        }
        let mut lines = all.into_iter();

        let mut pkgs: HashMap<String, Package> = HashMap::new();
        let mut deps: Vec<Dependency> = Vec::new();
        let mut depends_on: Vec<String> = Vec::new();
        let mut direct: Vec<String> = Vec::new();
        let mut pkg_id = String::new();
        let mut line_num = 1;
        while let Some(raw) = lines.next() {
            let mut line = raw;
            if leading_spaces(line) == 4 {
                if !depends_on.is_empty() {
                    deps.push(Dependency {
                        id: pkg_id.clone(),
                        depends_on: std::mem::take(&mut depends_on),
                    });
                }
                line = line.trim();
                let s: Vec<&str> = line.split_whitespace().collect();
                if s.len() != 2 {
                    continue;
                }
                let version = s[1].trim_matches(['(', ')']);
                // Drop the platform: 1.13.6-x86_64-linux → 1.13.6.
                let version = version.split('-').next().unwrap_or(version);
                let name = s[0];
                pkg_id = id(name, version);
                pkgs.insert(
                    name.to_string(),
                    Package {
                        id: pkg_id.clone(),
                        name: name.to_string(),
                        version: version.to_string(),
                        relationship: Relationship::Indirect,
                        locations: vec![Location {
                            start_line: line_num,
                            end_line: line_num,
                        }],
                        ..Package::default()
                    },
                );
            }
            if leading_spaces(line) == 6 {
                line = line.trim();
                if let Some(name) = line.split_whitespace().next() {
                    depends_on.push(name.to_string());
                }
            }
            line_num += 1;
            if line == "DEPENDENCIES" {
                // Two-space lines are direct dependencies; the first other line ends the
                // list and is consumed (and, like these lines, not counted).
                for l in lines.by_ref() {
                    if leading_spaces(l) != 2 {
                        break;
                    }
                    if let Some(name) = l.split_whitespace().next() {
                        direct.push(name.to_string());
                    }
                }
            }
        }
        if !depends_on.is_empty() {
            deps.push(Dependency {
                id: pkg_id,
                depends_on,
            });
        }
        for d in &direct {
            if let Some(p) = pkgs.get_mut(d) {
                p.relationship = Relationship::Direct;
            }
        }
        for dep in &mut deps {
            dep.depends_on = dep
                .depends_on
                .iter()
                .filter_map(|name| pkgs.get(name).map(|p| id(name, &p.version)))
                .collect();
        }
        let mut packages: Vec<Package> = pkgs.into_values().collect();
        sort_packages(&mut packages);
        Ok(ParseResult {
            packages,
            dependencies: deps,
        })
    }
}
