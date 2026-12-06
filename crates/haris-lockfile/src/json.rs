//! A small JSON parser that records the line range of every value.
//!
//! Lockfile parsers report where each package appears in the file. `serde_json` does not
//! expose positions, so this module parses JSON into a tree of [`Node`]s that carry their
//! start and end lines.

use std::fmt;

use haris_types::Location;

/// Maximum nesting depth. Deeper input is rejected to protect the stack.
pub const MAX_DEPTH: usize = 256;

/// A JSON value with the lines it spans (1-based, inclusive).
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub value: Value,
    pub start_line: usize,
    pub end_line: usize,
}

/// A JSON value. Object members keep their file order.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The number exactly as written.
    Number(String),
    String(String),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    /// The node's line range as a package [`Location`].
    pub fn location(&self) -> Location {
        Location {
            start_line: self.start_line,
            end_line: self.end_line,
        }
    }

    /// The member `key` of an object, or `None` if this is not an object or has no such key.
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.value {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The member matching `key` case-insensitively, the last one if several do (Go
    /// `encoding/json` field matching).
    pub fn get_folded(&self, key: &str) -> Option<&Node> {
        match &self.value {
            Value::Object(members) => members
                .iter()
                .rev()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            Value::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Node]> {
        match &self.value {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Node)]> {
        match &self.value {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self.value, Value::Null)
    }
}

/// A JSON syntax error with the line it was found on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for Error {}

/// Parses a complete JSON document. Input must be valid UTF-8, contain exactly one value,
/// and have no duplicate object keys.
pub fn parse(input: &[u8]) -> Result<Node, Error> {
    let text = std::str::from_utf8(input).map_err(|e| {
        let line = 1 + input[..e.valid_up_to()]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        Error {
            line,
            message: "input is not valid UTF-8".into(),
        }
    })?;
    parse_text(text, false, false)
}

/// Converts JSON with comments (JSONC) to plain JSON of the same length: comments and
/// trailing commas become spaces, so offsets and line numbers are unchanged.
pub fn jsonc_to_json(src: &[u8]) -> Vec<u8> {
    #[derive(PartialEq)]
    enum State {
        Normal,
        Str,
        LineComment,
        BlockComment,
    }
    let preserved = |c: u8| matches!(c, b'\n' | b'\t' | b'\r');
    let mut dst = src.to_vec();
    let mut state = State::Normal;
    let mut escaped = false;
    let mut last = 0u8;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        match state {
            State::Str => {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    state = State::Normal;
                }
            }
            State::LineComment => {
                if b == b'\n' {
                    state = State::Normal;
                } else if !preserved(b) {
                    dst[i] = b' ';
                }
            }
            State::BlockComment => {
                if last == b'*' && b == b'/' {
                    state = State::Normal;
                    dst[i] = b' ';
                } else if !preserved(b) {
                    dst[i] = b' ';
                }
            }
            State::Normal => match b {
                b'"' => state = State::Str,
                b'/' => {
                    let Some(&next) = src.get(i + 1) else {
                        break;
                    };
                    if next == b'/' || next == b'*' {
                        state = if next == b'/' {
                            State::LineComment
                        } else {
                            State::BlockComment
                        };
                        dst[i] = b' ';
                        dst[i + 1] = b' ';
                        last = next;
                        i += 2;
                        continue;
                    }
                }
                b']' | b'}' => {
                    // Blank out commas before the closing bracket, skipping whitespace.
                    let mut j = i;
                    while j > 0 {
                        j -= 1;
                        match dst[j] {
                            b' ' | b'\t' | b'\n' | b'\r' => {}
                            b',' => dst[j] = b' ',
                            _ => break,
                        }
                    }
                }
                _ => {}
            },
        }
        last = b;
        i += 1;
    }
    dst
}

/// Parses the first JSON value with Go `encoding/json` decoder rules: invalid UTF-8 is
/// replaced, duplicate keys are kept (read with [`Node::get_folded`], the last wins), and
/// anything after the first value is ignored.
pub fn parse_lenient(input: &[u8]) -> Result<Node, Error> {
    let text = String::from_utf8_lossy(input);
    parse_text(&text, true, true)
}

fn parse_text(text: &str, allow_duplicates: bool, allow_trailing: bool) -> Result<Node, Error> {
    let mut p = Parser {
        s: text,
        b: text.as_bytes(),
        pos: 0,
        line: 1,
        depth: 0,
        allow_duplicates,
    };
    p.skip_ws();
    let node = p.value()?;
    p.skip_ws();
    if !allow_trailing && p.pos != p.b.len() {
        return Err(p.err("unexpected data after the top-level value"));
    }
    Ok(node)
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
    allow_duplicates: bool,
}

impl Parser<'_> {
    fn err(&self, message: impl Into<String>) -> Error {
        Error {
            line: self.line,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                _ => break,
            }
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), Error> {
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(format!("expected '{}'", c as char)))
        }
    }

    fn value(&mut self) -> Result<Node, Error> {
        let start_line = self.line;
        let value = match self.peek() {
            None => return Err(self.err("unexpected end of input")),
            Some(b'{') => self.object()?,
            Some(b'[') => self.array()?,
            Some(b'"') => Value::String(self.string()?),
            Some(b't') => self.literal("true", Value::Bool(true))?,
            Some(b'f') => self.literal("false", Value::Bool(false))?,
            Some(b'n') => self.literal("null", Value::Null)?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            Some(c) => return Err(self.err(format!("unexpected character '{}'", c as char))),
        };
        Ok(Node {
            value,
            start_line,
            end_line: self.line,
        })
    }

    fn enter(&mut self) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err(format!("nesting deeper than {MAX_DEPTH}")));
        }
        Ok(())
    }

    fn object(&mut self) -> Result<Value, Error> {
        self.enter()?;
        self.pos += 1; // '{'
        let mut members: Vec<(String, Node)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a string key"));
            }
            let key = self.string()?;
            if !self.allow_duplicates && members.iter().any(|(k, _)| *k == key) {
                return Err(self.err(format!("duplicate key \"{key}\"")));
            }
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let v = self.value()?;
            members.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
        self.depth -= 1;
        Ok(Value::Object(members))
    }

    fn array(&mut self) -> Result<Value, Error> {
        self.enter()?;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, Error> {
        if self.b[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(self.err("invalid number: no digits after '.'"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(self.err("invalid number: no digits in exponent"));
            }
        }
        Ok(Value::Number(self.s[start..self.pos].to_string()))
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let Some(chunk) = self.s.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\u escape"));
        };
        let v = u32::from_str_radix(chunk, 16).map_err(|_| self.err("invalid \\u escape"))?;
        self.pos += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        let mut chunk_start = self.pos;
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("unterminated string"));
            };
            match c {
                b'"' => {
                    out.push_str(&self.s[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.s[chunk_start..self.pos]);
                    self.pos += 1;
                    let Some(e) = self.peek() else {
                        return Err(self.err("unterminated escape"));
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&hi)
                                && self.b[self.pos..].starts_with(b"\\u")
                            {
                                let save = self.pos;
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                                } else {
                                    self.pos = save;
                                    None
                                }
                            } else {
                                char::from_u32(hi)
                            };
                            // Lone surrogates become U+FFFD, as Go's decoder does.
                            out.push(ch.unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(self.err("invalid escape sequence")),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => self.pos += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_object_line_ranges() {
        let src = b"{\n  \"packages\": [\n    {\n      \"name\": \"a\"\n    },\n    {\"name\": \"b\"}\n  ]\n}\n";
        let root = parse(src).unwrap();
        assert_eq!((root.start_line, root.end_line), (1, 8));
        let pkgs = root.get("packages").unwrap().as_array().unwrap();
        assert_eq!(
            pkgs[0].location(),
            Location {
                start_line: 3,
                end_line: 5
            }
        );
        assert_eq!(
            pkgs[1].location(),
            Location {
                start_line: 6,
                end_line: 6
            }
        );
        assert_eq!(pkgs[1].get("name").unwrap().as_str(), Some("b"));
    }

    #[test]
    fn decodes_escapes() {
        let root = parse(br#""a\"b\\c\/d\n\u00e9\ud83d\ude00\ud800x""#).unwrap();
        assert_eq!(root.as_str(), Some("a\"b\\c/d\n\u{e9}\u{1F600}\u{FFFD}x"));
    }

    #[test]
    fn keeps_numbers_as_written() {
        let root = parse(b"[0, -1.5, 2e10, 3E-2]").unwrap();
        let nums: Vec<_> = root
            .as_array()
            .unwrap()
            .iter()
            .map(|n| match &n.value {
                Value::Number(s) => s.as_str(),
                _ => panic!("not a number"),
            })
            .collect();
        assert_eq!(nums, ["0", "-1.5", "2e10", "3E-2"]);
    }

    #[test]
    fn parses_literals() {
        let root = parse(b"[true, false, null]").unwrap();
        let items = root.as_array().unwrap();
        assert_eq!(items[0].as_bool(), Some(true));
        assert_eq!(items[1].as_bool(), Some(false));
        assert!(items[2].is_null());
    }

    #[test]
    fn rejects_invalid_input() {
        let bad: &[&[u8]] = &[
            b"",
            b"{",
            b"[1,]",
            b"{\"a\":1,}",
            b"01",
            b"1.",
            b"1e",
            b"tru",
            b"\"abc",
            b"\"\x01\"",
            b"\"\\x\"",
            b"{\"a\":1} 2",
            b"{\"a\":1,\"a\":2}",
            b"\xff",
        ];
        for input in bad {
            assert!(
                parse(input).is_err(),
                "should reject {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn error_reports_line() {
        let err = parse(b"{\n\n  \"a\": x\n}").unwrap_err();
        assert_eq!(err.line, 3);
    }

    #[test]
    fn rejects_excessive_nesting() {
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert!(parse(deep.as_bytes()).is_err());
        let ok = "[".repeat(100) + &"]".repeat(100);
        assert!(parse(ok.as_bytes()).is_ok());
    }
}
