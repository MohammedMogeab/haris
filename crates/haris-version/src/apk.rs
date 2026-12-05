//! Alpine Linux package versions (apk-tools rules): `1.2.3`, `1.0b`, `0.1.0_alpha2`,
//! `2.2.39-r1`.
//!
//! The comparison walks both versions token by token: numbers, a trailing letter,
//! `_suffix` (pre-release `alpha`, `beta`, `pre`, `rc` sort before the release; post-release
//! `cvs`, `svn`, `git`, `hg`, `p` after it) and `-rN` revisions.

use std::cmp::Ordering;
use std::fmt;

/// The version is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidVersion(pub String);

impl fmt::Display for InvalidVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid apk version: {}", self.0)
    }
}

impl std::error::Error for InvalidVersion {}

/// An Alpine package version. Comparison also works on versions that are not valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version(String);

impl Version {
    /// Parses a version, rejecting invalid ones.
    pub fn parse(ver: &str) -> Result<Version, InvalidVersion> {
        if is_valid(ver) {
            Ok(Version(ver.to_string()))
        } else {
            Err(InvalidVersion(ver.to_string()))
        }
    }

    /// Wraps a string without validation; comparison still works.
    pub fn new_unchecked(ver: &str) -> Version {
        Version(ver.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn compare(&self, other: &Version) -> Ordering {
        compare(&self.0, &other.0)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Token kinds, in the order apk-tools ranks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Invalid = -1,
    DigitOrZero = 0,
    Digit,
    Letter,
    Suffix,
    SuffixNo,
    RevisionNo,
    End,
}

const PRE_SUFFIXES: [&str; 4] = ["alpha", "beta", "pre", "rc"];
const POST_SUFFIXES: [&str; 5] = ["cvs", "svn", "git", "hg", "p"];

/// A reader over the version's bytes with one-character push-back, which only works
/// right after a successful read; peeking or discarding cancels it.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    last_size: usize,
}

impl<'a> Reader<'a> {
    fn new(s: &'a str) -> Self {
        Reader {
            b: s.as_bytes(),
            pos: 0,
            last_size: 0,
        }
    }

    /// The next character and its size; `('\0', 0)` at the end.
    fn read(&mut self) -> (char, usize) {
        let rest = &self.b[self.pos..];
        if rest.is_empty() {
            self.last_size = 0;
            return ('\0', 0);
        }
        let len = utf8_len(rest[0]).min(rest.len());
        let (c, n) = match std::str::from_utf8(&rest[..len]) {
            Ok(s) => (s.chars().next().unwrap_or('\u{FFFD}'), len),
            Err(_) => ('\u{FFFD}', 1),
        };
        self.pos += n;
        self.last_size = n;
        (c, n)
    }

    fn unread(&mut self) {
        if self.last_size > 0 {
            self.pos -= self.last_size;
            self.last_size = 0;
        }
    }

    fn at_end(&mut self) -> bool {
        self.last_size = 0;
        self.pos >= self.b.len()
    }

    /// Consumes `s` if the input continues with it.
    fn eat(&mut self, s: &str) -> bool {
        self.last_size = 0;
        if self.b[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1,
    }
}

fn is_digit(c: char) -> bool {
    c.is_numeric()
}

/// Decides which kind of token follows, consuming its separator.
fn next_token(r: &mut Reader<'_>, current: Token) -> Token {
    let (c, size) = r.read();
    let mut n = if size == 0 {
        Token::End
    } else {
        Token::Invalid
    };
    if matches!(current, Token::Digit | Token::DigitOrZero) && c.is_lowercase() {
        n = Token::Letter;
    } else if current == Token::Letter && is_digit(c) {
        n = Token::Digit;
    } else if current == Token::Suffix && is_digit(c) {
        n = Token::SuffixNo;
    } else {
        match c {
            '.' => n = Token::DigitOrZero,
            '_' => n = Token::Suffix,
            // `-r1`: the character after `-` is consumed too.
            '-' => {
                n = if r.read().1 == 0 {
                    Token::Invalid
                } else {
                    Token::RevisionNo
                }
            }
            _ => {}
        }
    }
    if matches!(
        n,
        Token::End | Token::Letter | Token::Digit | Token::SuffixNo
    ) {
        r.unread();
    }
    if n < current {
        return match (n, current) {
            (Token::DigitOrZero, Token::Digit)
            | (Token::Suffix, Token::SuffixNo)
            | (Token::Digit, Token::Letter) => n,
            _ => Token::Invalid,
        };
    }
    n
}

/// Reads one token of kind `kind`; returns its value and the kind of the next token.
fn get_token(r: &mut Reader<'_>, kind: Token) -> (i64, Token) {
    let (c, _) = r.read();
    let mut value: i64 = 0;
    let mut next_kind = Token::Invalid;
    let read_number = |r: &mut Reader<'_>, mut c: char, value: &mut i64| {
        while is_digit(c) {
            *value = value
                .wrapping_mul(10)
                .wrapping_add(i64::from(u32::from(c)) - i64::from(u32::from('0')));
            let (next, size) = r.read();
            if size == 0 {
                break;
            }
            c = next;
        }
        r.unread();
    };
    match kind {
        Token::DigitOrZero if c == '0' => {
            // Leading zeros: each one lowers the value.
            loop {
                value -= 1;
                let (next, size) = r.read();
                if size == 0 {
                    break;
                }
                if next != '0' {
                    r.unread();
                    break;
                }
            }
            next_kind = Token::Digit;
        }
        Token::DigitOrZero | Token::Digit | Token::SuffixNo | Token::RevisionNo => {
            read_number(r, c, &mut value);
        }
        Token::Letter => value = i64::from(u32::from(c)),
        Token::Suffix => {
            r.unread();
            if let Some(i) = PRE_SUFFIXES.iter().position(|s| r.eat(s)) {
                value = i as i64 - PRE_SUFFIXES.len() as i64;
            } else if let Some(i) = POST_SUFFIXES.iter().position(|s| r.eat(s)) {
                value = i as i64;
            } else {
                return (-1, Token::Invalid);
            }
        }
        _ => return (-1, Token::Invalid),
    }
    let kind = if r.at_end() {
        Token::End
    } else if next_kind != Token::Invalid {
        next_kind
    } else {
        next_token(r, kind)
    };
    (value, kind)
}

/// True if the whole string is a valid apk version.
pub fn is_valid(ver: &str) -> bool {
    let mut r = Reader::new(ver);
    let mut t = Token::Digit;
    while t != Token::End && t != Token::Invalid {
        t = get_token(&mut r, t).1;
    }
    t == Token::End
}

/// Compares two versions token by token.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (mut ra, mut rb) = (Reader::new(a), Reader::new(b));
    let (mut at, mut bt) = (Token::Digit, Token::Digit);
    let (mut av, mut bv) = (0, 0);
    while at == bt && at != Token::End && at != Token::Invalid && av == bv {
        (av, at) = get_token(&mut ra, at);
        (bv, bt) = get_token(&mut rb, bt);
    }
    if av != bv {
        return av.cmp(&bv);
    }
    if at == bt {
        return Ordering::Equal;
    }
    // Equal so far: the longer version is greater, unless it continues with a
    // pre-release suffix.
    if at == Token::Suffix && get_token(&mut ra, at).0 < 0 {
        return Ordering::Less;
    }
    if bt == Token::Suffix && get_token(&mut rb, bt).0 < 0 {
        return Ordering::Greater;
    }
    bt.cmp(&at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity() {
        for ok in [
            "1.2.3",
            "1.2.3_alpha1",
            "1.2.3-r1",
            "0.1.0_alpha_pre2",
            "1.0b",
        ] {
            assert!(is_valid(ok), "{ok}");
        }
        for bad in ["1.0bc", "1.0!"] {
            assert!(!is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn compare_multiple_times() {
        assert_eq!(compare("1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(compare("1.2.3", "1.2.3_pre1"), Ordering::Greater);
        assert_eq!(compare("1.2.3", "1.2.3-r1"), Ordering::Less);
    }
}
