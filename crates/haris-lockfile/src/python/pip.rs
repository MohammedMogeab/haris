//! Parser for pip `requirements.txt` files.
//!
//! Only pinned requirements give a version (`name==1.2.3`). With
//! [`PipParser::with_min_version`], `~=` and `>=` lower bounds are used too.

use haris_types::{Location, Package};
use haris_version::pep440;

use super::scan_lines;
use crate::{Error, ParseResult, Parser};

/// Parses `requirements.txt` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PipParser {
    use_min_version: bool,
}

impl PipParser {
    /// Only exact pins (`==`) are read.
    pub fn new() -> Self {
        PipParser::default()
    }

    /// Also reads the lower bound of `~=` and `>=` requirements as the version.
    pub fn with_min_version() -> Self {
        PipParser {
            use_min_version: true,
        }
    }

    fn split_line(&self, line: &str) -> Option<(String, String)> {
        let (name, specs) = split_name_and_specs(line);
        if name.is_empty() || specs.is_empty() {
            return None;
        }
        let operators: &[&str] = if self.use_min_version {
            &["~=", ">=", "=="]
        } else {
            &["=="]
        };
        // The first operator (in this order) found in any comma-separated specifier wins.
        operators.iter().find_map(|op| {
            specs
                .split(',')
                .find_map(|spec| spec.strip_prefix(op))
                .map(|ver| (name.to_string(), ver.to_string()))
        })
    }
}

impl Parser for PipParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = decode(input);
        let mut pkgs = Vec::new();
        for (i, raw) in scan_lines(&text).into_iter().enumerate() {
            let line_number = i + 1;
            let line = raw.replace([' ', '\\'], "");
            let line = r_strip_by_key(&line, "#");
            let line = r_strip_by_key(line, ";");
            let line = r_strip_by_key(line, "--");
            // A line with malformed extras is skipped, not the whole file.
            let Some(line) = remove_extras(line) else {
                continue;
            };
            let Some((name, mut version)) = self.split_line(&line) else {
                continue;
            };
            if self.use_min_version
                && let Some(prefix) = version.strip_suffix(".*")
            {
                version = format!("{prefix}.0");
            }
            if !name.chars().all(is_name_char) || pep440::Version::parse(&version).is_err() {
                continue;
            }
            pkgs.push(Package {
                name,
                version,
                locations: vec![Location {
                    start_line: line_number,
                    end_line: line_number,
                }],
                ..Package::default()
            });
        }
        Ok(ParseResult {
            packages: pkgs,
            dependencies: Vec::new(),
        })
    }
}

/// Decodes the file, honouring a UTF-8 or UTF-16 byte order mark (Windows tools often
/// write UTF-16LE with a BOM). Invalid sequences become U+FFFD.
fn decode(input: &[u8]) -> String {
    let utf16 = |bytes: &[u8], le: bool| {
        let units = bytes.chunks(2).map(|c| match (c, le) {
            ([a, b], true) => u16::from_le_bytes([*a, *b]),
            ([a, b], false) => u16::from_be_bytes([*a, *b]),
            _ => 0xFFFD,
        });
        char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect::<String>()
    };
    match input {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        _ => String::from_utf8_lossy(input).into_owned(),
    }
}

/// Cuts `line` at the first `key` and trims trailing whitespace.
fn r_strip_by_key<'a>(line: &'a str, key: &str) -> &'a str {
    match line.find(key) {
        Some(pos) => line[..pos].trim_end(),
        None => line,
    }
}

/// Removes an extras group: `pyjwt[crypto]==2.1.0` → `pyjwt==2.1.0`.
/// Unbalanced brackets give `None`, as pip rejects them.
fn remove_extras(line: &str) -> Option<String> {
    let (start, end) = (line.find('['), line.find(']'));
    match (start, end) {
        (None, None) => Some(line.to_string()),
        (Some(s), Some(e))
            if e >= s && line.matches('[').count() == 1 && line.matches(']').count() == 1 =>
        {
            Some(format!("{}{}", &line[..s], &line[e + 1..]))
        }
        _ => None,
    }
}

/// A character allowed in a PEP 508 package name (letters, digits, `.`, `_`, `-`).
fn is_name_char(c: char) -> bool {
    c.is_alphabetic() || c.is_numeric() || matches!(c, '.' | '_' | '-')
}

/// Splits at the first character that cannot be part of a package name:
/// `eventlet!=0.18.3,>=0.18.2` → (`eventlet`, `!=0.18.3,>=0.18.2`).
fn split_name_and_specs(line: &str) -> (&str, &str) {
    match line.char_indices().find(|(_, c)| !is_name_char(*c)) {
        Some((i, _)) => (&line[..i], &line[i..]),
        None => (line, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extras() {
        assert_eq!(
            remove_extras("pyjwt[crypto]==2.1.0").as_deref(),
            Some("pyjwt==2.1.0")
        );
        assert_eq!(remove_extras("a]b[").as_deref(), None);
        assert_eq!(remove_extras("a[[b]").as_deref(), None);
        assert_eq!(remove_extras("plain==1").as_deref(), Some("plain==1"));
    }

    #[test]
    fn decodes_byte_order_marks() {
        assert_eq!(decode(b"\xEF\xBB\xBFa==1"), "a==1");
        assert_eq!(decode(b"\xFF\xFEa\0=\0"), "a=");
        assert_eq!(decode(b"\xFE\xFF\0a\0="), "a=");
    }

    #[test]
    fn minimum_versions() {
        let p = PipParser::with_min_version();
        assert_eq!(p.split_line("a>=1.0,<2"), Some(("a".into(), "1.0".into())));
        assert_eq!(PipParser::new().split_line("a>=1.0"), None);
    }
}
