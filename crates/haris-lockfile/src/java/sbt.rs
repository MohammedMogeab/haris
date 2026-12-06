//! `build.sbt.lock` (sbt-dependency-lock). Only `compile` and `runtime` dependencies are
//! kept.

use haris_types::{LangType, Package, sort_packages};

use crate::decode::str_field;
use crate::json::{self, Value};
use crate::{Error, ParseResult, Parser, package_id};

#[derive(Debug, Default, Clone, Copy)]
pub struct SbtLockParser;

impl SbtLockParser {
    pub fn new() -> Self {
        SbtLockParser
    }
}

impl Parser for SbtLockParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let root = json::parse(input)?;
        if !matches!(root.value, Value::Object(_) | Value::Null) {
            return Err(Error::format(&root, "sbt lockfile must be an object"));
        }
        crate::decode::int_field(&root, "lockVersion")?;
        let deps = match root.get("dependencies").map(|n| (n, &n.value)) {
            None | Some((_, Value::Null)) => &[][..],
            Some((_, Value::Array(a))) => a.as_slice(),
            Some((n, _)) => return Err(Error::format(n, "\"dependencies\" must be an array")),
        };
        let mut pkgs = Vec::new();
        for dep in deps {
            if !matches!(dep.value, Value::Object(_) | Value::Null) {
                return Err(Error::format(dep, "dependency must be an object"));
            }
            let org = str_field(dep, "org")?;
            let name = str_field(dep, "name")?;
            let version = str_field(dep, "version")?;
            let configs: Vec<String> = match dep.get("configurations").map(|n| (n, &n.value)) {
                None | Some((_, Value::Null)) => Vec::new(),
                Some((_, Value::Array(a))) => a
                    .iter()
                    .map(|c| match &c.value {
                        Value::String(s) => Ok(s.clone()),
                        Value::Null => Ok(String::new()),
                        _ => Err(Error::format(c, "configuration must be a string")),
                    })
                    .collect::<Result<_, _>>()?,
                Some((n, _)) => {
                    return Err(Error::format(n, "\"configurations\" must be an array"));
                }
            };
            if !configs.iter().any(|c| c == "compile" || c == "runtime") {
                continue;
            }
            let full = format!("{org}:{name}");
            pkgs.push(Package {
                id: package_id(LangType::Sbt, &full, &version),
                name: full,
                version,
                locations: vec![dep.location()],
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
