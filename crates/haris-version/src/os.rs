//! Version constraints for OS packages: `>=1.2.3-1, <2.0.0` checked with Debian, Alpine
//! or RPM ordering.
//!
//! Terms are separated by commas, or by spaces when there is no comma, and all must hold.
//! Operators: `=`, `==` (or none), `!=`, `>`, `<`, `>=`, `<=`.

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use crate::{apk, deb, rpm};

static TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(>=|<=|>|<|==|!=|=)?[\t\n\x0C\r ]*([0-9]+[0-9a-zA-Z.\-+~:_^]*)$")
        .expect("valid regex")
});

/// Which package format's version ordering to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// Debian and Ubuntu (dpkg).
    Deb,
    /// Alpine (apk).
    Apk,
    /// Red Hat family, SUSE, Amazon Linux (rpm).
    Rpm,
}

/// A version or constraint could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Compares two versions with the ordering of `scheme`.
pub fn compare(scheme: Scheme, a: &str, b: &str) -> Result<Ordering, Error> {
    match scheme {
        Scheme::Deb => {
            let x = deb::Version::parse(a).map_err(|e| Error(e.to_string()))?;
            let y = deb::Version::parse(b).map_err(|e| Error(e.to_string()))?;
            Ok(x.compare(&y))
        }
        Scheme::Apk => {
            let x = apk::Version::parse(a).map_err(|e| Error(e.to_string()))?;
            let y = apk::Version::parse(b).map_err(|e| Error(e.to_string()))?;
            Ok(x.compare(&y))
        }
        Scheme::Rpm => Ok(rpm::Version::parse(a).compare(&rpm::Version::parse(b))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Equal,
    NotEqual,
    GreaterThan,
    LessThan,
    GreaterThanEqual,
    LessThanEqual,
}

impl Op {
    fn holds(self, ord: Ordering) -> bool {
        match self {
            Op::Equal => ord.is_eq(),
            Op::NotEqual => ord.is_ne(),
            Op::GreaterThan => ord.is_gt(),
            Op::LessThan => ord.is_lt(),
            Op::GreaterThanEqual => ord.is_ge(),
            Op::LessThanEqual => ord.is_le(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Term {
    op: Op,
    version: String,
    original: String,
}

/// Terms that must all hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraints {
    terms: Vec<Term>,
    scheme: Scheme,
}

impl Constraints {
    pub fn parse(s: &str, scheme: Scheme) -> Result<Constraints, Error> {
        if s.is_empty() {
            return Err(Error("constraints string is empty".into()));
        }
        let parts: Vec<&str> = if s.contains(',') {
            s.split(',').collect()
        } else {
            s.split_whitespace().collect()
        };
        let terms = parts
            .into_iter()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let caps = TERM_RE
                    .captures(p)
                    .ok_or_else(|| Error(format!("invalid constraint '{p}'")))?;
                let op = match caps.get(1).map_or("", |m| m.as_str()) {
                    "!=" => Op::NotEqual,
                    ">" => Op::GreaterThan,
                    "<" => Op::LessThan,
                    ">=" => Op::GreaterThanEqual,
                    "<=" => Op::LessThanEqual,
                    _ => Op::Equal,
                };
                Ok(Term {
                    op,
                    version: caps[2].trim().to_string(),
                    original: p.to_string(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Constraints { terms, scheme })
    }

    /// True if `version` satisfies every term.
    pub fn check(&self, version: &str) -> Result<bool, Error> {
        if version.is_empty() {
            return Err(Error("version is empty".into()));
        }
        if self.terms.is_empty() {
            return Err(Error("no constraints specified".into()));
        }
        for t in &self.terms {
            if !t.op.holds(compare(self.scheme, version, &t.version)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl fmt::Display for Constraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<&str> = self.terms.iter().map(|t| t.original.as_str()).collect();
        f.write_str(&parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cases() {
        let cases = [
            ("", true),
            (">=1.2.3", false),
            ("1.2.3", false),
            (">=1.2.3, <2.0.0", false),
            (">=1.2.3 <2.0.0", false),
            (">1.0.0, <=2.0.0, ==1.5.0", false),
            (">>>1.2.3", true),
            ("  >=1.2.3  ,  <2.0.0  ", false),
            ("!=1.2.3", false),
            ("=1.2.3, ==1.2.4", false),
        ];
        for (s, want_err) in cases {
            assert_eq!(
                Constraints::parse(s, Scheme::Deb).is_err(),
                want_err,
                "{s:?}"
            );
        }
    }

    fn check(scheme: Scheme, c: &str, v: &str) -> Result<bool, Error> {
        Constraints::parse(c, scheme).unwrap().check(v)
    }

    #[test]
    fn debian_checks() {
        assert!(check(Scheme::Deb, ">=1.2.3", "").is_err());
        let cases = [
            ("1.2.3", "1.2.3", true),
            ("1.2.3", "1.2.4", false),
            (">1.2.3", "1.2.4", true),
            (">1.2.3", "1.2.3", false),
            (">1.2.3", "1.2.2", false),
            (">=1.2.3", "1.2.3", true),
            (">=1.2.3", "1.2.4", true),
            ("<2.0.0", "1.9.9", true),
            ("<2.0.0", "2.0.0", false),
            ("<=2.0.0", "2.0.0", true),
            ("<=2.0.0", "1.9.9", true),
            ("!=1.2.3", "1.2.4", true),
            ("!=1.2.3", "1.2.3", false),
            (">=1.0.0, <2.0.0", "0.9.0", false),
            (">=1.0.0, <2.0.0", "2.1.0", false),
            (">=1.0.0, <2.0.0", "1.5.0", true),
            (">=1.2.3, <2.0.0", "1.5.0", true),
            (">=1.2.3 <2.0.0", "1.5.0", true),
            (">=1.2.3-1", "1.2.3-2", true),
            (">=1:1.2.3", "1:1.2.4", true),
            (">=1:1.2.3-1", "1:1.2.3-2", true),
        ];
        for (c, v, want) in cases {
            assert_eq!(check(Scheme::Deb, c, v).unwrap(), want, "{v} {c}");
        }
    }

    #[test]
    fn display() {
        let cases = [
            (">=1.2.3", ">=1.2.3"),
            (">=1.2.3, <2.0.0", ">=1.2.3, <2.0.0"),
            ("  >=1.2.3  ,  <2.0.0  ", ">=1.2.3, <2.0.0"),
            (">=1.2.3 <2.0.0", ">=1.2.3, <2.0.0"),
        ];
        for (c, want) in cases {
            assert_eq!(
                Constraints::parse(c, Scheme::Deb).unwrap().to_string(),
                want
            );
        }
    }

    #[test]
    fn alpine_and_rpm_checks() {
        assert!(check(Scheme::Apk, ">=1.2.3-r0", "1.2.3-r1").unwrap());
        assert!(check(Scheme::Apk, "<1.2.3_pre1", "1.2.2").unwrap());
        assert!(check(Scheme::Apk, ">=1.2.3-r0, <2.0.0", "1.5.0-r2").unwrap());
        assert!(check(Scheme::Rpm, "<1.0^git1", "1.0").unwrap());
        assert!(!check(Scheme::Rpm, "<1.0^git1", "1.0^git2").unwrap());
        assert!(check(Scheme::Rpm, ">=1.0^git1, <1.0^git5", "1.0^git3").unwrap());
    }
}
