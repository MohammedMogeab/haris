//! Installed gem specifications (`specifications/<gem>.gemspec`).
//!
//! The name, version and licences are read from the lines of the
//! `Gem::Specification.new do |s|` block.

use std::sync::LazyLock;

use regex::Regex;

use haris_types::Package;

use crate::{Error, ParseResult, Parser};

const SPEC_NEW: &str = "Gem::Specification.new";
/// Go's `\s` and `\S` (ASCII whitespace).
const WS: &str = r"[\t\n\x0C\r ]";
const NWS: &str = r"[^\t\n\x0C\r ]";

fn field_re(field: &str) -> Regex {
    Regex::new(&format!(r"\.{field}{WS}*={WS}*({NWS}+)")).expect("valid regex")
}

static NEW_VAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\|(.*)\|").expect("valid regex"));
static NAME_RE: LazyLock<Regex> = LazyLock::new(|| field_re("name"));
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| field_re("version"));
static LICENSE_RE: LazyLock<Regex> = LazyLock::new(|| field_re("license"));
static LICENSES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\.licenses{WS}*={WS}*\[(.+)\]")).expect("valid regex"));

#[derive(Debug, Default, Clone, Copy)]
pub struct GemspecParser;

impl GemspecParser {
    pub fn new() -> Self {
        GemspecParser
    }
}

fn find(re: &Regex, line: &str) -> String {
    re.captures(line)
        .map(|c| c[1].to_string())
        .unwrap_or_default()
}

/// Strips spaces, a `.freeze` call and quotes: `"rake".freeze` → `rake`.
fn trim(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_suffix(".freeze").unwrap_or(s);
    s.trim_matches(['\'', '"']).to_string()
}

fn parse_licenses(s: &str) -> String {
    s.split(',').map(trim).collect::<Vec<_>>().join(", ")
}

impl Parser for GemspecParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = String::from_utf8_lossy(input);
        let (mut new_var, mut name, mut version, mut license) =
            (String::new(), String::new(), String::new(), String::new());
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        for raw in lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
            if line.contains(SPEC_NEW) {
                new_var = find(&NEW_VAR_RE, line);
            }
            if new_var.is_empty() {
                continue;
            }
            if line.starts_with(&format!("{new_var}.name")) {
                name = trim(&find(&NAME_RE, line));
            } else if line.starts_with(&format!("{new_var}.version")) {
                version = trim(&find(&VERSION_RE, line));
            } else if line.starts_with(&format!("{new_var}.licenses")) {
                license = parse_licenses(&find(&LICENSES_RE, line));
            } else if line.starts_with(&format!("{new_var}.license")) {
                license = trim(&find(&LICENSE_RE, line));
            }
            if !name.is_empty() && !version.is_empty() && !license.is_empty() {
                break;
            }
        }
        if name.is_empty() || version.is_empty() {
            return Err(Error::Format {
                line: 0,
                message: "failed to parse gemspec".into(),
            });
        }
        Ok(ParseResult {
            packages: vec![Package {
                name,
                version,
                licenses: haris_licensing::split_licenses(&license),
                ..Package::default()
            }],
            dependencies: Vec::new(),
        })
    }
}
