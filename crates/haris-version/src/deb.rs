//! Debian and Ubuntu package versions: `[epoch:]upstream_version[-debian_revision]`.
//!
//! Ordering follows deb-version(5): `~` sorts before everything (even the end of the
//! string), letters before other characters, and digit runs compare as numbers.

use std::cmp::Ordering;
use std::fmt;

/// The version is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A parsed Debian package version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Version {
    epoch: i64,
    upstream: String,
    revision: String,
}

impl Version {
    pub fn parse(ver: &str) -> Result<Version, Error> {
        let ver = ver.trim();
        let (epoch, rest) = match ver.split_once(':') {
            None => (0, ver),
            Some((e, rest)) => {
                let epoch: i64 = e
                    .parse()
                    .map_err(|_| Error(format!("epoch parse error: {e:?}")))?;
                if epoch < 0 {
                    return Err(Error("epoch is negative".into()));
                }
                (epoch, rest)
            }
        };
        let (upstream, revision) = match rest.rfind('-') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, ""),
        };
        verify_upstream(upstream)?;
        verify_revision(revision)?;
        Ok(Version {
            epoch,
            upstream: upstream.to_string(),
            revision: revision.to_string(),
        })
    }

    /// Builds a version from its parts without validation.
    pub fn from_parts(epoch: i64, upstream: &str, revision: &str) -> Version {
        Version {
            epoch,
            upstream: upstream.to_string(),
            revision: revision.to_string(),
        }
    }

    pub fn is_valid(ver: &str) -> bool {
        Version::parse(ver).is_ok()
    }

    pub fn epoch(&self) -> i64 {
        self.epoch
    }

    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn compare(&self, other: &Version) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_part(&self.upstream, &other.upstream))
            .then_with(|| compare_part(&self.revision, &other.revision))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare(other)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch > 0 {
            write!(f, "{}:", self.epoch)?;
        }
        f.write_str(&self.upstream)?;
        if !self.revision.is_empty() {
            write!(f, "-{}", self.revision)?;
        }
        Ok(())
    }
}

/// A Unicode letter or decimal digit, as the validation rules use.
fn is_alnum(c: char) -> bool {
    c.is_alphabetic() || c.is_numeric()
}

fn verify_upstream(s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error("upstream_version is empty".into()));
    }
    if !s.as_bytes()[0].is_ascii_digit() {
        return Err(Error("upstream_version must start with digit".into()));
    }
    if !s.chars().all(|c| is_alnum(c) || ".-+~:_".contains(c)) {
        return Err(Error("upstream_version includes invalid character".into()));
    }
    Ok(())
}

fn verify_revision(s: &str) -> Result<(), Error> {
    if !s.chars().all(|c| is_alnum(c) || "+.~_".contains(c)) {
        return Err(Error("debian_revision includes invalid character".into()));
    }
    Ok(())
}

/// Splits into digit runs (as numbers; too large ones count as 0) and non-digit runs.
fn extract(s: &str) -> (Vec<i64>, Vec<&str>) {
    let mut numbers = Vec::new();
    let mut strings = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let digit = bytes[i].is_ascii_digit();
        while i < bytes.len() && bytes[i].is_ascii_digit() == digit {
            i += 1;
        }
        if digit {
            numbers.push(s[start..i].parse().unwrap_or(0));
        } else {
            strings.push(&s[start..i]);
        }
    }
    (numbers, strings)
}

/// Compares an upstream version or revision part by part.
fn compare_part(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (n1, mut s1) = extract(a);
    let (n2, mut s2) = extract(b);
    // A leading digit run is preceded by an empty non-digit run.
    if a.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        s1.insert(0, "");
    }
    if b.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        s2.insert(0, "");
    }
    let len = n1.len().max(n2.len()).max(s1.len()).max(s2.len());
    for i in 0..len {
        let ord = compare_string(
            s1.get(i).copied().unwrap_or(""),
            s2.get(i).copied().unwrap_or(""),
        );
        if ord != Ordering::Equal {
            return ord;
        }
        let ord = n1
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&n2.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Compares non-digit runs byte by byte using [`order`]; a missing byte counts as 0.
fn compare_string(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).map_or(0, |&c| order(c));
        let y = b.get(i).map_or(0, |&c| order(c));
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

/// Sort weight of a byte: `~` first, then letters, then everything else.
/// Bytes are read as Latin-1 characters.
fn order(b: u8) -> i32 {
    let c = char::from(b);
    if c.is_alphabetic() {
        i32::from(b)
    } else if b == b'~' {
        -1
    } else {
        i32::from(b) + 256
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(e: i64, up: &str, rev: &str) -> Version {
        Version::from_parts(e, up, rev)
    }

    #[test]
    fn less_than_from_strings() {
        let cases = [
            ("7.4.629-3", "7.4.629-5", true),
            ("7.4.622-1", "7.4.629-1", true),
            ("6.0-4.el6.x86_64", "6.0-5.el6.x86_64", true),
            ("6.0-4.el6.x86_64", "6.1-3.el6.x86_64", true),
            ("7.0-4.el6.x86_64", "6.1-3.el6.x86_64", false),
            ("2:7.4.052-1ubuntu3", "2:7.4.052-1ubuntu3.1", true),
            ("2:7.4.052-1ubuntu2", "2:7.4.052-1ubuntu3", true),
            ("2:7.4.052-1", "2:7.4.052-1ubuntu3", true),
            ("2:7.4.052", "2:7.4.052-1", true),
            ("1:7.4.052", "2:7.4.052", true),
            ("1:7.4.052", "7.4.052", false),
            ("2:7.4.052-1ubuntu3.2", "2:7.4.052-1ubuntu3.1", false),
        ];
        for (a, b, less) in cases {
            let (a_v, b_v) = (Version::parse(a).unwrap(), Version::parse(b).unwrap());
            assert_eq!(a_v < b_v, less, "{a} < {b}");
        }
    }

    #[test]
    fn parse_cases() {
        let ok = [
            ("1.2.3", v(0, "1.2.3", "")),
            ("1:1.2.3", v(1, "1.2.3", "")),
            ("6.0-4.el6.x86_64", v(0, "6.0", "4.el6.x86_64")),
            ("6.0-9ubuntu1.5", v(0, "6.0", "9ubuntu1.5")),
            ("2:7.4.052-1ubuntu3.1", v(2, "7.4.052", "1ubuntu3.1")),
        ];
        for (input, want) in ok {
            assert_eq!(Version::parse(input).unwrap(), want, "{input}");
        }
        for bad in [
            "A:1.2.3",
            "-1:1.2.3",
            "2:-1ubuntu3.1",
            "2:A7.4.052-1ubuntu3.1",
            "2:7.4.!052-1ubuntu3.1",
            "7.4.052-!1ubuntu3.1",
        ] {
            assert!(!Version::is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn compare_versions() {
        let eq = [
            (
                v(2, "7.4.052", "1ubuntu3"),
                v(2, "7.4.052", "1ubuntu3.1"),
                false,
            ),
            (
                v(2, "7.4.052", "1ubuntu2"),
                v(2, "7.4.052", "1ubuntu3"),
                false,
            ),
            (
                v(2, "7.4.052", "1ubuntu3"),
                v(2, "7.4.052", "1ubuntu3"),
                true,
            ),
            (v(2, "7.4.052", "1ubuntu1"), v(2, "7.4.052", "1"), false),
            (v(0, "7.4.052", ""), v(0, "7.4.052", ""), true),
            (
                v(0, "3.12", "1+deb9u1build0.16.4.1"),
                v(0, "3.12", "1+deb9u1build0.16.04.1"),
                true,
            ),
        ];
        for (a, b, want) in eq {
            assert_eq!(a.compare(&b) == Ordering::Equal, want, "{a} == {b}");
        }
        let gt = [
            (
                v(2, "7.4.052", "1ubuntu3"),
                v(2, "7.4.052", "1ubuntu3.1"),
                false,
            ),
            (
                v(2, "7.4.052", "1ubuntu2"),
                v(2, "7.4.052", "1ubuntu3"),
                false,
            ),
            (v(2, "7.4.052", "1ubuntu1"), v(2, "7.4.052", "1"), true),
            (v(2, "6.0", "9ubuntu1.4"), v(2, "6.0", "9ubuntu1.5"), false),
            (v(0, "7.4.052", ""), v(0, "7.4.052", "1ubuntu2"), false),
            (v(0, "7.4.052", ""), v(2, "7.4.052", ""), false),
        ];
        for (a, b, want) in gt {
            assert_eq!(a > b, want, "{a} > {b}");
        }
        let lt = [
            (
                v(2, "7.4.052", "1ubuntu3"),
                v(2, "7.4.052", "1ubuntu3.1"),
                true,
            ),
            (
                v(2, "7.4.052", "1ubuntu2"),
                v(2, "7.4.052", "1ubuntu3"),
                true,
            ),
            (v(2, "7.4.052", "1ubuntu1"), v(2, "7.4.052", "1"), false),
            (v(2, "6.0", "9ubuntu1.4"), v(2, "6.0", "9ubuntu1.5"), true),
            (v(0, "7.4.052", ""), v(0, "7.4.052", "1ubuntu2"), true),
            (v(0, "1.9.1", "2"), v(0, "1.16", "1+deb8u1"), true),
            (v(0, "1.9", "2"), v(0, "1.9.1", "1+deb8u1"), true),
            (v(0, "7.4.052", ""), v(2, "7.4.052", ""), true),
        ];
        for (a, b, want) in lt {
            assert_eq!(a < b, want, "{a} < {b}");
        }
    }

    #[test]
    fn display() {
        let cases = [
            (v(2, "7.4.052", "1ubuntu3"), "2:7.4.052-1ubuntu3"),
            (v(2, "7.4.052", "1"), "2:7.4.052-1"),
            (v(0, "7.4.052", "1"), "7.4.052-1"),
            (v(1, "7.4.052", ""), "1:7.4.052"),
            (v(0, "7.4.052", ""), "7.4.052"),
        ];
        for (ver, want) in cases {
            assert_eq!(ver.to_string(), want);
        }
    }

    #[test]
    fn part_comparison() {
        for (a, b) in [
            ("6.4.052", "7.4.052"),
            ("6.4.052", "6.5.052"),
            ("6.4.052", "6.4.053"),
            ("1ubuntu1", "1ubuntu3.1"),
            ("1", "1ubuntu1"),
            ("7.4.027", "7.4.052"),
        ] {
            assert_eq!(compare_part(a, b), Ordering::Less, "{a} < {b}");
        }
    }

    #[test]
    fn extract_runs() {
        assert_eq!(extract("1.2.3"), (vec![1, 2, 3], vec![".", "."]));
        assert_eq!(extract("12.+34.~45"), (vec![12, 34, 45], vec![".+", ".~"]));
        assert_eq!(extract(".+-:~123.45"), (vec![123, 45], vec![".+-:~", "."]));
    }

    #[test]
    fn order_weights() {
        assert_eq!(order(b'A'), 65);
        assert_eq!(order(b'~'), -1);
        assert_eq!(order(0x07), 263);
    }

    #[test]
    fn string_runs() {
        for (a, b) in [
            ("~~", "~~a"),
            ("~~a", "~"),
            ("~", ""),
            ("", "a"),
            ("a", "."),
        ] {
            assert_eq!(compare_string(a, b), Ordering::Less, "{a:?} < {b:?}");
        }
    }
}
