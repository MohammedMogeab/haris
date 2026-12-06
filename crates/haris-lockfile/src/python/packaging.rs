//! Installed Python packages: the `METADATA` (wheel) or `PKG-INFO` (egg) file of a
//! package, an email-style header block.

use haris_licensing::{LICENSE_FILE_PREFIX, split_licenses};
use haris_types::Package;

use crate::{Error, ParseResult, Parser};

#[derive(Debug, Default, Clone, Copy)]
pub struct PackagingParser;

impl PackagingParser {
    pub fn new() -> Self {
        PackagingParser
    }
}

/// Header field names are tokens.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn trim_space_tab(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// Reads the header block like Go's `textproto.Reader.ReadMIMEHeader`: lines until a
/// blank line, continuation lines folded with a single space. A malformed line ends the
/// block, keeping the fields read before it. Keys are returned lowercase.
pub fn read_mime_header(text: &str) -> Vec<(String, String)> {
    let mut raw: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if text.ends_with('\n') {
        raw.pop();
    }
    let mut fields = Vec::new();
    let mut i = 0;
    // A leading continuation line is malformed.
    if raw.first().is_some_and(|l| l.starts_with([' ', '\t'])) {
        return fields;
    }
    while i < raw.len() {
        let mut line = trim_space_tab(raw[i]).to_string();
        i += 1;
        while i < raw.len() && raw[i].starts_with([' ', '\t']) {
            line.push(' ');
            line.push_str(trim_space_tab(raw[i]));
            i += 1;
        }
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            break;
        };
        // An empty key, or one with characters other than token characters and spaces,
        // is malformed.
        if key.is_empty() || !key.bytes().all(|b| is_token_byte(b) || b == b' ') {
            break;
        }
        // Control characters (other than tab) and DEL are not allowed in values; bytes
        // above ASCII are.
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            break;
        }
        // Only leading blanks are trimmed from the value.
        let value = value.trim_start_matches([' ', '\t']);
        fields.push((key.to_ascii_lowercase(), value.to_string()));
    }
    fields
}

fn get<'a>(fields: &'a [(String, String)], key: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map_or("", |(_, v)| v.as_str())
}

impl Parser for PackagingParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        let text = String::from_utf8_lossy(input);
        let fields = read_mime_header(&text);
        let (name, version) = (get(&fields, "name"), get(&fields, "version"));
        if name.is_empty() || version.is_empty() {
            return Err(Error::Format {
                line: 0,
                message: "name or version is empty".into(),
            });
        }
        let expression = get(&fields, "license-expression");
        let mut license = if !expression.is_empty() {
            expression.to_string()
        } else {
            let classifiers: Vec<&str> = fields
                .iter()
                .filter(|(k, v)| k == "classifier" && v.starts_with("License :: "))
                .filter_map(|(_, v)| v.split(" :: ").last())
                .filter(|l| *l != "OSI Approved")
                .collect();
            let field = get(&fields, "license");
            if classifiers.is_empty() && !field.is_empty() {
                field.to_string()
            } else {
                classifiers.join(", ")
            }
        };
        let license_file = get(&fields, "license-file");
        if license.is_empty() && !license_file.is_empty() {
            license = format!("{LICENSE_FILE_PREFIX}{license_file}");
        }
        Ok(ParseResult {
            packages: vec![Package {
                name: name.to_string(),
                version: version.to_string(),
                licenses: split_licenses(&license),
                ..Package::default()
            }],
            dependencies: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_header_rules() {
        let f = read_mime_header("Name: a\nSummary: one\n  two \nBad Key: x\nVersion: 1\n");
        // Keys may contain spaces; folded lines are joined with one space.
        assert_eq!(f.len(), 4);
        assert_eq!(f[1], ("summary".to_string(), "one two".to_string()));
        assert!(read_mime_header(" leading\nName: a\n").is_empty());
        // An empty key, a non-token key or a control character ends the block.
        assert!(read_mime_header(":x\nName: a\n").is_empty());
        assert_eq!(read_mime_header("Name: a\nK(ey): x\nVersion: 1\n").len(), 1);
        assert_eq!(
            read_mime_header("Name: a\nX: b\u{1}c\nVersion: 1\n").len(),
            1
        );
        // Non-ASCII values are accepted.
        assert_eq!(
            read_mime_header("Name: a\nAuthor: J\u{e9}r\u{f4}me\n").len(),
            2
        );
    }
}
