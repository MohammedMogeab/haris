//! RubyGems versions and constraints (`~> 2.1`, `>= 1.0, < 2.0`).
//!
//! A version is split into numeric segments and, from the first letter on, string
//! segments; `-` is read as `.pre.`, and letters are single segments (`1.0.beta` is
//! `1, 0, b, e, t, a`). Strings sort before numbers, so prereleases sort before releases.

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;

use crate::part::{Part, Parts, parse_uint};

const VERSION_PATTERN: &str = r"[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?";
/// Go's `\s`: ASCII whitespace only.
const WS: &str = r"[\t\n\x0C\r ]";
/// Operators; the empty operator means `=`.
const OPERATORS: &str = r"~>|>=|=>|<=|=<|==|!=|=|>|<|";

static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("^{WS}*({VERSION_PATTERN})?{WS}*$")).expect("valid regex")
});
static SEGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]+|[a-zA-Z]").expect("valid regex"));
static CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("({OPERATORS}){WS}*({VERSION_PATTERN})")).expect("valid regex")
});
static VALID_CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^{WS}*({WS}*({OPERATORS}){WS}*({VERSION_PATTERN}){WS}*,?)*{WS}*$"
    ))
    .expect("valid regex")
});

/// An invalid version or constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A RubyGems version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    version: String,
    numeric: Vec<Part>,
    strings: Vec<Part>,
}

fn split_segments(version: &str) -> (Vec<Part>, Vec<Part>) {
    let (mut numeric, mut strings) = (Vec::new(), Vec::new());
    let mut is_numeric = true;
    for seg in SEGMENT_RE.find_iter(version) {
        let part = match parse_uint(seg.as_str()) {
            Some(n) => Part::Uint(n),
            None => {
                is_numeric = false;
                Part::PreStr(seg.as_str().to_string())
            }
        };
        if is_numeric {
            numeric.push(part);
        } else {
            strings.push(part);
        }
    }
    (numeric, strings)
}

fn join(parts: &[Part]) -> String {
    Parts(parts.to_vec()).to_string()
}

impl Version {
    pub fn parse(version: &str) -> Result<Version, Error> {
        if !VERSION_RE.is_match(version) {
            return Err(Error("invalid gem version".into()));
        }
        let mut v = version.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0B');
        if v.is_empty() {
            v = "0";
        }
        let v = v.replace('-', ".pre.");
        let (numeric, strings) = split_segments(&v);
        Ok(Version {
            version: v,
            numeric,
            strings,
        })
    }

    fn canonical_segments(&self) -> Parts {
        let mut segs = Parts(self.numeric.clone()).normalize().0;
        segs.extend(Parts(self.strings.clone()).normalize().0);
        Parts(segs)
    }

    pub fn compare(&self, other: &Version) -> Ordering {
        if self.version == other.version {
            return Ordering::Equal;
        }
        let (a, b) = (self.canonical_segments(), other.canonical_segments());
        let zero = Part::Uint(0);
        let a = a.padding(b.0.len(), &zero);
        let b = b.padding(a.0.len(), &zero);
        a.compare(Some(&Part::Parts(b)))
    }

    /// The version without its prerelease part.
    fn release(&self) -> Version {
        Version {
            version: join(&self.numeric),
            numeric: self.numeric.clone(),
            strings: Vec::new(),
        }
    }

    /// The next version for `~>`: drops the last segment and increments the one before
    /// (`1.2.3` → `1.3`, `1` → `2`).
    fn bump(&self) -> Version {
        let last = self.numeric.len().max(2);
        let mut numeric = self.numeric.clone();
        numeric.truncate(last - 1);
        if let Some(Part::Uint(n)) = numeric.get_mut(last - 2) {
            *n += 1;
        }
        Version {
            version: join(&numeric),
            numeric,
            strings: Vec::new(),
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.version)
    }
}

#[derive(Debug, Clone)]
struct Constraint {
    op: String,
    version: Version,
}

impl Constraint {
    fn check(&self, v: &Version) -> bool {
        let c = &self.version;
        let ord = v.compare(c);
        match self.op.as_str() {
            "" | "=" | "==" => ord.is_eq(),
            "!=" => ord.is_ne(),
            ">" => ord.is_gt(),
            "<" => ord.is_lt(),
            ">=" | "=>" => ord.is_ge(),
            "<=" | "=<" => ord.is_le(),
            "~>" => ord.is_ge() && v.release().compare(&c.bump()).is_lt(),
            _ => false,
        }
    }
}

/// `||`-separated groups of comma- or space-separated constraints.
#[derive(Debug, Clone)]
pub struct Constraints(Vec<Vec<Constraint>>);

impl Constraints {
    pub fn parse(s: &str) -> Result<Constraints, Error> {
        let mut groups = Vec::new();
        for group in s.split("||") {
            if !VALID_CONSTRAINT_RE.is_match(group) {
                return Err(Error(format!("improper constraint: {group}")));
            }
            let mut singles: Vec<String> = CONSTRAINT_RE
                .find_iter(group)
                .map(|m| m.as_str().to_string())
                .collect();
            if singles.is_empty() {
                singles.push(group.trim().to_string());
            }
            let mut cs = Vec::new();
            for single in singles {
                let caps = CONSTRAINT_RE
                    .captures(&single)
                    .ok_or_else(|| Error(format!("improper constraint: {single}")))?;
                cs.push(Constraint {
                    op: caps[1].to_string(),
                    version: Version::parse(&caps[2])?,
                });
            }
            groups.push(cs);
        }
        Ok(Constraints(groups))
    }

    pub fn check(&self, v: &Version) -> bool {
        self.0.iter().any(|g| g.iter().all(|c| c.check(v)))
    }
}
