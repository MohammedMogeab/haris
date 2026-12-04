//! Generic semver-like versions and constraints.
//!
//! Used for Composer, Cargo, Go, NuGet, Pub, Hex, Conan, Swift and Julia.

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use crate::part::{Part, Parts, compare_prerelease, parse_uint};

/// The version pattern.
const VERSION_PATTERN: &str = concat!(
    r"v?([0-9]+(\.[0-9]+)*)",
    r"(-([0-9]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)|(-?([A-Za-z\-~]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)))?",
    r"(\+([0-9A-Za-z\-~]+(\.[0-9A-Za-z\-~]+)*))?",
);

/// Constraint operators, longest first.
const OPERATORS: &str = r"~>|>=|=>|<=|=<|==|!=|=|>|<|~|\^|";

/// Go's `\s`: ASCII whitespace only (Rust's `\s` is Unicode-aware).
const WS: &str = r"[\t\n\x0C\r ]";

static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("^{VERSION_PATTERN}$")).expect("valid regex"));
static CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("({OPERATORS}){WS}*({VERSION_PATTERN})")).expect("valid regex")
});
static VALID_CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^{WS}*({WS}*({OPERATORS}){WS}*({VERSION_PATTERN}){WS}*,?)*{WS}*$"
    ))
    .expect("valid regex")
});

/// An error parsing a version or constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    MalformedVersion(String),
    ImproperConstraint(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MalformedVersion(v) => write!(f, "malformed version: {v}"),
            Error::ImproperConstraint(c) => write!(f, "improper constraint: {c}"),
        }
    }
}

impl std::error::Error for Error {}

/// How build metadata (`+build`) affects constraint checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMetadataOrder {
    /// Ignored, as SemVer specifies.
    #[default]
    Ignore,
    /// Ordered like node-semver's `compareBuild`: none < `+build.1` < `+build.2`.
    NodeSemver,
}

/// A parsed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    segments: Vec<u64>,
    pre_release: Parts,
    build_metadata: String,
    original: String,
}

impl Version {
    pub fn parse(v: &str) -> Result<Version, Error> {
        let caps = VERSION_RE
            .captures(v)
            .ok_or_else(|| Error::MalformedVersion(v.to_string()))?;
        let segments = caps[1]
            .split('.')
            .map(|s| parse_uint(s).ok_or_else(|| Error::MalformedVersion(v.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        let pre = caps
            .get(7)
            .map(|m| m.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| caps.get(4).map(|m| m.as_str()))
            .unwrap_or("");
        Ok(Version {
            segments,
            pre_release: Parts::new(pre),
            build_metadata: caps.get(10).map_or("", |m| m.as_str()).to_string(),
            original: v.to_string(),
        })
    }

    /// The version as given, including any `v` prefix.
    pub fn original(&self) -> &str {
        &self.original
    }

    pub fn segments(&self) -> &[u64] {
        &self.segments
    }

    pub fn build_metadata(&self) -> &str {
        &self.build_metadata
    }

    fn compare_with(&self, other: &Version, order: BuildMetadataOrder) -> Ordering {
        // Quick equality check.
        if self.to_string() == other.to_string() {
            return Ordering::Equal;
        }
        let to_parts = |s: &[u64]| Parts(s.iter().map(|&n| Part::Uint(n)).collect());
        let zero = Part::Uint(0);
        let p1 = to_parts(&self.segments).normalize();
        let p2 = to_parts(&other.segments).normalize();
        let p1 = p1.padding(p2.0.len(), &zero);
        let p2 = p2.padding(p1.0.len(), &zero);
        let result = p1.compare_parts(&p2);
        if result != Ordering::Equal {
            return result;
        }
        let result = compare_prerelease(&self.pre_release, &other.pre_release);
        if result != Ordering::Equal {
            return result;
        }
        match order {
            BuildMetadataOrder::NodeSemver => {
                compare_build_metadata_node_semver(&self.build_metadata, &other.build_metadata)
            }
            BuildMetadataOrder::Ignore => Ordering::Equal,
        }
    }

    /// Maximum version of `~>` (like Ruby's `Gem::Version#bump`).
    pub fn pessimistic_bump(&self) -> Version {
        let mut v = self.clone();
        let size = v.segments.len();
        if size == 1 {
            v.segments[0] = v.segments[0].wrapping_add(1);
            v.build_metadata.clear();
            return v;
        }
        v.segments[size - 1] = 0;
        v.segments[size - 2] = v.segments[size - 2].wrapping_add(1);
        v.pre_release = Parts::default();
        v.build_metadata.clear();
        v
    }

    /// Maximum version of `~` (npm tilde ranges).
    pub fn tilde_bump(&self) -> Version {
        if self.segments.len() == 2 {
            let mut v = self.clone();
            v.segments[1] = v.segments[1].wrapping_add(1);
            v.build_metadata.clear();
            return v;
        }
        self.pessimistic_bump()
    }

    /// Maximum version of `^` (npm caret ranges).
    pub fn caret_bump(&self) -> Version {
        let mut v = self.clone();
        match v.segments.iter().position(|&s| s != 0) {
            Some(i) => {
                v.segments[i] = v.segments[i].wrapping_add(1);
                for s in &mut v.segments[i + 1..] {
                    *s = 0;
                }
            }
            None => {
                let last = v.segments.len() - 1;
                v.segments[last] = v.segments[last].wrapping_add(1);
            }
        }
        v.pre_release = Parts::default();
        v.build_metadata.clear();
        v
    }
}

impl Ord for Version {
    /// Compares versions, ignoring build metadata.
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare_with(other, BuildMetadataOrder::Ignore)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The normalised version: segments without leading zeros, pre-release and metadata.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.segments.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{s}")?;
        }
        if !self.pre_release.is_null() {
            write!(f, "-{}", self.pre_release)?;
        }
        if !self.build_metadata.is_empty() {
            write!(f, "+{}", self.build_metadata)?;
        }
        Ok(())
    }
}

/// node-semver's `compareBuild`: no metadata sorts first.
fn compare_build_metadata_node_semver(v: &str, other: &str) -> Ordering {
    if v == other {
        return Ordering::Equal;
    }
    if v.is_empty() {
        return Ordering::Less;
    }
    if other.is_empty() {
        return Ordering::Greater;
    }
    build_metadata_parts(v).compare_parts(&build_metadata_parts(other))
}

/// Numeric identifiers compare numerically; `x`/`X` are ordinary strings here, not wildcards.
fn build_metadata_parts(s: &str) -> Parts {
    Parts(
        s.split('.')
            .map(|id| parse_uint(id).map_or_else(|| Part::Str(id.to_string()), Part::Uint))
            .collect(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    NotEqual,
    GreaterThan,
    LessThan,
    GreaterThanEqual,
    LessThanEqual,
    Pessimistic,
    Tilde,
    Caret,
}

impl Operator {
    fn parse(s: &str) -> Option<Operator> {
        Some(match s {
            "" | "=" | "==" => Operator::Equal,
            "!=" => Operator::NotEqual,
            ">" => Operator::GreaterThan,
            "<" => Operator::LessThan,
            ">=" | "=>" => Operator::GreaterThanEqual,
            "<=" | "=<" => Operator::LessThanEqual,
            "~>" => Operator::Pessimistic,
            "~" => Operator::Tilde,
            "^" => Operator::Caret,
            _ => return None,
        })
    }
}

/// One `operator version` term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    version: Version,
    operator: Operator,
    original: String,
}

impl Constraint {
    fn parse(c: &str) -> Result<Constraint, Error> {
        let caps = CONSTRAINT_RE
            .captures(c)
            .ok_or_else(|| Error::ImproperConstraint(c.to_string()))?;
        let operator =
            Operator::parse(&caps[1]).ok_or_else(|| Error::ImproperConstraint(c.to_string()))?;
        Ok(Constraint {
            version: Version::parse(&caps[2])?,
            operator,
            original: c.to_string(),
        })
    }

    fn check(&self, v: &Version, order: BuildMetadataOrder) -> bool {
        let c = &self.version;
        let cmp = |a: &Version, b: &Version| a.compare_with(b, order);
        match self.operator {
            Operator::Equal => cmp(v, c).is_eq(),
            Operator::NotEqual => cmp(v, c).is_ne(),
            Operator::GreaterThan => cmp(v, c).is_gt(),
            Operator::LessThan => cmp(v, c).is_lt(),
            Operator::GreaterThanEqual => cmp(v, c).is_ge(),
            Operator::LessThanEqual => cmp(v, c).is_le(),
            Operator::Pessimistic => cmp(v, c).is_ge() && cmp(v, &c.pessimistic_bump()).is_lt(),
            Operator::Tilde => cmp(v, c).is_ge() && cmp(v, &c.tilde_bump()).is_lt(),
            Operator::Caret => cmp(v, c).is_ge() && cmp(v, &c.caret_bump()).is_lt(),
        }
    }
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.original)
    }
}

/// Constraints joined by `||` (any group) of terms joined by `,` or spaces (all terms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraints {
    groups: Vec<Vec<Constraint>>,
    order: BuildMetadataOrder,
}

impl Constraints {
    pub fn parse(s: &str) -> Result<Constraints, Error> {
        Constraints::parse_with(s, BuildMetadataOrder::Ignore)
    }

    pub fn parse_with(s: &str, order: BuildMetadataOrder) -> Result<Constraints, Error> {
        let groups = s
            .split("||")
            .map(|group| {
                if !VALID_CONSTRAINT_RE.is_match(group) {
                    return Err(Error::ImproperConstraint(group.to_string()));
                }
                let terms: Vec<&str> = CONSTRAINT_RE.find_iter(group).map(|m| m.as_str()).collect();
                if terms.is_empty() {
                    return Constraint::parse(group.trim()).map(|c| vec![c]);
                }
                terms.into_iter().map(Constraint::parse).collect()
            })
            .collect::<Result<_, _>>()?;
        Ok(Constraints { groups, order })
    }

    /// True if `v` satisfies every term of at least one group.
    pub fn check(&self, v: &Version) -> bool {
        self.groups
            .iter()
            .any(|g| g.iter().all(|c| c.check(v, self.order)))
    }
}

impl fmt::Display for Constraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, group) in self.groups.iter().enumerate() {
            if i > 0 {
                f.write_str("||")?;
            }
            for (j, c) in group.iter().enumerate() {
                if j > 0 {
                    f.write_str(",")?;
                }
                write!(f, "{c}")?;
            }
        }
        Ok(())
    }
}
