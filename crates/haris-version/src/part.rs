//! Version parts: the pieces a version string is split into and how they compare.

use std::cmp::Ordering;
use std::fmt;

/// One component of a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// A non-negative integer.
    Uint(u64),
    /// A string that sorts after numbers.
    Str(String),
    /// A string that sorts before numbers (e.g. `a < 1`).
    PreStr(String),
    /// A wildcard (`*`, `x`, `X`) when `true`.
    Any(bool),
    /// A missing part; matches anything when `any` is set.
    Empty { any: bool },
    /// Greater than everything except itself.
    Infinity,
    /// Less than everything except itself.
    NegativeInfinity,
    /// A list of parts.
    Parts(Parts),
}

/// A list of parts, e.g. a pre-release `beta.2` is `[Str("beta"), Uint(2)]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parts(pub Vec<Part>);

impl Part {
    /// Parses one part: an integer, a wildcard, or otherwise a string.
    pub fn new(s: &str) -> Part {
        if let Some(n) = parse_uint(s) {
            return Part::Uint(n);
        }
        if s == "*" || s == "x" || s == "X" {
            return Part::Any(true);
        }
        Part::Str(s.to_string())
    }

    /// Compares with `other`; `None` stands for a missing part.
    pub fn compare(&self, other: Option<&Part>) -> Ordering {
        match self {
            Part::Uint(s) => {
                let Some(o) = other else {
                    return Ordering::Greater;
                };
                match o {
                    Part::Uint(o) => s.cmp(o),
                    Part::Str(_) => Ordering::Less,
                    Part::PreStr(_) => Ordering::Greater,
                    Part::Any(_) => Ordering::Equal,
                    Part::Empty { any: true } => Ordering::Equal,
                    Part::Empty { any: false } => s.cmp(&0),
                    // Go panics on these combinations; they never occur in parsed versions.
                    Part::Infinity | Part::Parts(_) => Ordering::Less,
                    Part::NegativeInfinity => Ordering::Greater,
                }
            }
            Part::Str(s) | Part::PreStr(s) => {
                let is_pre = matches!(self, Part::PreStr(_));
                let Some(o) = other else {
                    return Ordering::Greater;
                };
                match o {
                    Part::Uint(_) if is_pre => Ordering::Less,
                    Part::Uint(_) => Ordering::Greater,
                    Part::Str(o) | Part::PreStr(o) => s.as_str().cmp(o.as_str()),
                    Part::Empty { any: false } if is_pre => Ordering::Less,
                    Part::Empty { any: false } => Ordering::Greater,
                    _ => Ordering::Equal,
                }
            }
            Part::Any(true) => Ordering::Equal,
            Part::Any(false) => Ordering::Less,
            Part::Empty { any: true } => Ordering::Equal,
            Part::Empty { any: false } => Part::Uint(0).compare(other),
            Part::Infinity => match other {
                Some(Part::Infinity) => Ordering::Equal,
                _ => Ordering::Greater,
            },
            Part::NegativeInfinity => match other {
                Some(Part::NegativeInfinity) => Ordering::Equal,
                _ => Ordering::Less,
            },
            Part::Parts(p) => p.compare(other),
        }
    }

    pub fn is_null(&self) -> bool {
        match self {
            Part::Uint(n) => *n == 0,
            Part::Str(s) | Part::PreStr(s) => s.is_empty(),
            Part::Parts(p) => p.is_null(),
            _ => false,
        }
    }

    pub fn is_any(&self) -> bool {
        match self {
            Part::Any(b) => *b,
            Part::Empty { any } => *any,
            Part::Parts(p) => p.is_any(),
            _ => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Part::Empty { .. })
    }
}

/// Go's `fmt.Sprint` of each part type.
impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Part::Uint(n) => write!(f, "{n}"),
            Part::Str(s) | Part::PreStr(s) => f.write_str(s),
            Part::Any(b) => write!(f, "{b}"),
            Part::Empty { any } => write!(f, "{{{any}}}"),
            Part::Infinity | Part::NegativeInfinity => f.write_str("{}"),
            Part::Parts(p) => write!(f, "{p}"),
        }
    }
}

/// `strconv.ParseUint(s, 10, 64)`: ASCII digits only, leading zeros allowed, no sign.
pub(crate) fn parse_uint(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl Parts {
    /// Splits on `.` and parses each piece with [`Part::new`]. An empty string has no parts.
    pub fn new(s: &str) -> Parts {
        if s.is_empty() {
            return Parts::default();
        }
        Parts(s.split('.').map(Part::new).collect())
    }

    /// Drops trailing null parts (zeros and empty strings).
    pub fn normalize(&self) -> Parts {
        let mut v = self.0.clone();
        while v.last().is_some_and(Part::is_null) {
            v.pop();
        }
        Parts(v)
    }

    /// Pads with `padding` up to `size` parts.
    pub fn padding(&self, size: usize, padding: &Part) -> Parts {
        let mut v = self.0.clone();
        while v.len() < size {
            v.push(padding.clone());
        }
        Parts(v)
    }

    pub fn compare(&self, other: Option<&Part>) -> Ordering {
        let Some(other) = other else {
            return Ordering::Greater;
        };
        if other.is_any() {
            return Ordering::Equal;
        }
        let o = match other {
            Part::Infinity => return Ordering::Less,
            Part::NegativeInfinity => return Ordering::Greater,
            Part::Parts(o) => o,
            _ => return Ordering::Less,
        };
        self.compare_parts(o)
    }

    /// Element-wise comparison; a missing element is smaller, a wildcard ends the
    /// comparison as equal.
    pub fn compare_parts(&self, o: &Parts) -> Ordering {
        if self == o {
            return Ordering::Equal;
        }
        for i in 0..self.0.len().max(o.0.len()) {
            let (Some(l), r) = (self.0.get(i), o.0.get(i)) else {
                return Ordering::Less;
            };
            let Some(r) = r else { return Ordering::Greater };
            if l.is_any() || r.is_any() {
                return Ordering::Equal;
            }
            let result = l.compare(Some(r));
            if result != Ordering::Equal {
                return result;
            }
        }
        Ordering::Equal
    }

    pub fn is_null(&self) -> bool {
        self.is_any() || self.0.is_empty()
    }

    pub fn is_any(&self) -> bool {
        self.0.iter().any(Part::is_any)
    }
}

impl fmt::Display for Parts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, p) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{p}")?;
        }
        Ok(())
    }
}

/// Compares pre-release parts: no pre-release sorts after any pre-release.
pub fn compare_prerelease(p1: &Parts, p2: &Parts) -> Ordering {
    if p1 == p2 || p1.is_any() || p2.is_any() {
        return Ordering::Equal;
    }
    if p1.is_null() {
        return Ordering::Greater;
    }
    if p2.is_null() {
        return Ordering::Less;
    }
    p1.compare_parts(p2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_part_classifies() {
        assert_eq!(Part::new("12"), Part::Uint(12));
        assert_eq!(Part::new("007"), Part::Uint(7));
        assert_eq!(Part::new("x"), Part::Any(true));
        assert_eq!(Part::new("*"), Part::Any(true));
        assert_eq!(Part::new("beta"), Part::Str("beta".into()));
        assert_eq!(Part::new("+1"), Part::Str("+1".into()));
        assert_eq!(
            Part::new("18446744073709551616"),
            Part::Str("18446744073709551616".into())
        );
    }

    #[test]
    fn numbers_sort_before_strings_after_prestrings() {
        let n = Part::Uint(1);
        assert_eq!(n.compare(Some(&Part::Str("a".into()))), Ordering::Less);
        assert_eq!(
            n.compare(Some(&Part::PreStr("a".into()))),
            Ordering::Greater
        );
        assert_eq!(Part::Str("a".into()).compare(Some(&n)), Ordering::Greater);
        assert_eq!(Part::PreStr("a".into()).compare(Some(&n)), Ordering::Less);
        assert_eq!(n.compare(None), Ordering::Greater);
    }

    #[test]
    fn wildcards_and_empty() {
        assert_eq!(
            Part::Uint(5).compare(Some(&Part::Any(true))),
            Ordering::Equal
        );
        assert_eq!(
            Part::Uint(5).compare(Some(&Part::Empty { any: false })),
            Ordering::Greater
        );
        assert_eq!(
            Part::Uint(0).compare(Some(&Part::Empty { any: false })),
            Ordering::Equal
        );
        assert_eq!(
            Part::Empty { any: true }.compare(Some(&Part::Uint(9))),
            Ordering::Equal
        );
    }

    #[test]
    fn infinities() {
        assert_eq!(
            Part::Infinity.compare(Some(&Part::Uint(u64::MAX))),
            Ordering::Greater
        );
        assert_eq!(
            Part::Infinity.compare(Some(&Part::Infinity)),
            Ordering::Equal
        );
        assert_eq!(
            Part::NegativeInfinity.compare(Some(&Part::Uint(0))),
            Ordering::Less
        );
    }

    #[test]
    fn parts_normalize_and_display() {
        let p = Parts::new("1.0.0");
        assert_eq!(p.normalize(), Parts(vec![Part::Uint(1)]));
        assert_eq!(Parts::new("beta.2").to_string(), "beta.2");
        assert_eq!(Parts::new("x").to_string(), "true");
        assert!(Parts::new("").is_null());
    }

    #[test]
    fn longer_parts_win_when_prefix_equal() {
        assert_eq!(
            Parts::new("alpha").compare_parts(&Parts::new("alpha.1")),
            Ordering::Less
        );
        assert_eq!(
            Parts::new("beta.11").compare_parts(&Parts::new("beta.2")),
            Ordering::Greater
        );
    }

    #[test]
    fn prerelease_absent_is_greater() {
        assert_eq!(
            compare_prerelease(&Parts::default(), &Parts::new("rc1")),
            Ordering::Greater
        );
        assert_eq!(
            compare_prerelease(&Parts::new("rc1"), &Parts::default()),
            Ordering::Less
        );
    }
}
