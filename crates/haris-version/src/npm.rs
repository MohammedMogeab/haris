//! npm version ranges (node-semver style): `^1.2.3`, `~1.2`, `>=1.0.0 <2.0.0`, `1.x`,
//! `*`, and `||` alternatives.
//!
//! Versions are strict semantic versions ([`crate::semver::Version`]).

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use crate::part::{Part, Parts, parse_uint};
use crate::semver::{InvalidSemVer, Version};

/// A version inside a range: `x`, `X`, `*` and missing parts are wildcards.
const RANGE_VERSION: &str = concat!(
    r"v?([0-9|x|X|\*]+)(\.[0-9|x|X|\*]+)?(\.[0-9|x|X|\*]+)?",
    r"(-([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?",
    r"(\+([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?",
);

/// Operators, longest first; a version must follow, so the order does not change matches.
const OPERATORS: &str = r">=|=>|<=|=<|==|=|>|<|~|\^|";

/// ASCII whitespace.
const WS: &str = r"[\t\n\x0C\r ]";

static CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("({OPERATORS}){WS}*({RANGE_VERSION})")).expect("valid regex")
});
static VALID_CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^{WS}*({WS}*({OPERATORS}){WS}*({RANGE_VERSION}){WS}*,?)*{WS}*$"
    ))
    .expect("valid regex")
});

/// Parses an npm package version (a strict semantic version).
pub fn parse_version(s: &str) -> Result<Version, InvalidSemVer> {
    Version::parse(s)
}

/// The range is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImproperConstraint(pub String);

impl fmt::Display for ImproperConstraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "improper constraint: {}", self.0)
    }
}

impl std::error::Error for ImproperConstraint {}

/// Options for checking ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Let pre-release versions match ranges that don't name a pre-release of the same
    /// release. npm excludes them by default.
    pub include_pre_release: bool,
    /// Order build metadata like node-semver's `compareBuild`:
    /// `1.2.3` < `1.2.3+build` < `1.2.3+build.1` < `1.2.3+build.10` < `1.2.3+build.alpha`.
    /// Ranges with wildcards still ignore it.
    pub include_build_metadata: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    GreaterThan,
    LessThan,
    GreaterThanEqual,
    LessThanEqual,
    Tilde,
    Caret,
}

impl Operator {
    fn parse(s: &str) -> Operator {
        match s {
            ">" => Operator::GreaterThan,
            "<" => Operator::LessThan,
            ">=" | "=>" => Operator::GreaterThanEqual,
            "<=" | "=<" => Operator::LessThanEqual,
            "~" => Operator::Tilde,
            "^" => Operator::Caret,
            _ => Operator::Equal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Constraint {
    version: Version,
    operator: Operator,
    original: String,
}

/// One or more ranges joined by `||`; each range is terms joined by spaces or commas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraints {
    groups: Vec<Vec<Constraint>>,
    options: Options,
}

impl Constraints {
    pub fn parse(s: &str) -> Result<Constraints, ImproperConstraint> {
        Constraints::parse_with(s, Options::default())
    }

    pub fn parse_with(s: &str, options: Options) -> Result<Constraints, ImproperConstraint> {
        let groups = s
            .split("||")
            .map(|group| {
                if !VALID_CONSTRAINT_RE.is_match(group) {
                    return Err(ImproperConstraint(group.to_string()));
                }
                let terms: Vec<&str> = CONSTRAINT_RE.find_iter(group).map(|m| m.as_str()).collect();
                if terms.is_empty() {
                    return new_constraint(group.trim()).map(|c| vec![c]);
                }
                terms.into_iter().map(new_constraint).collect()
            })
            .collect::<Result<_, _>>()?;
        Ok(Constraints { groups, options })
    }

    /// True if `v` satisfies every term of at least one range.
    pub fn check(&self, v: &Version) -> bool {
        self.groups
            .iter()
            .any(|g| g.iter().all(|c| c.check(v, self.options)))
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
                f.write_str(&c.original)?;
            }
        }
        Ok(())
    }
}

fn range_part(p: &str) -> Part {
    Part::new(if p.is_empty() { "*" } else { p })
}

fn new_constraint(c: &str) -> Result<Constraint, ImproperConstraint> {
    if c.is_empty() {
        // An empty range matches any version.
        let any = Part::Any(true);
        return Ok(Constraint {
            version: Version::new(any.clone(), any.clone(), any, Parts::new("*"), ""),
            operator: Operator::Equal,
            original: String::new(),
        });
    }
    let m = CONSTRAINT_RE
        .captures(c)
        .ok_or_else(|| ImproperConstraint(c.to_string()))?;
    let group = |i: usize| m.get(i).map_or("", |g| g.as_str());
    let version = Version::new(
        range_part(group(3)),
        range_part(group(4).trim_start_matches('.')),
        range_part(group(5).trim_start_matches('.')),
        Parts::new(group(6).strip_prefix('-').unwrap_or(group(6))),
        group(9).strip_prefix('+').unwrap_or(group(9)),
    );
    Ok(Constraint {
        version,
        operator: Operator::parse(group(1)),
        original: c.to_string(),
    })
}

/// Whether the version stands for a set of versions (a wildcard in the release or
/// pre-release). Build metadata never breaks a tie with such a version.
fn is_any(v: &Version) -> bool {
    v.is_any() || v.pre_release.is_any()
}

fn compare(v: &Version, c: &Version, opts: Options) -> Ordering {
    let result = v.compare(c);
    if result != Ordering::Equal || !opts.include_build_metadata || is_any(v) || is_any(c) {
        return result;
    }
    compare_metadata(&v.build_metadata, &c.build_metadata)
}

/// A version without metadata is the lowest; identifiers compare like pre-release ones,
/// with `x` and `X` taken literally.
fn compare_metadata(v: &str, c: &str) -> Ordering {
    if v == c {
        return Ordering::Equal;
    }
    if v.is_empty() {
        return Ordering::Less;
    }
    if c.is_empty() {
        return Ordering::Greater;
    }
    metadata_parts(v).compare_parts(&metadata_parts(c))
}

fn metadata_parts(s: &str) -> Parts {
    Parts(
        s.split('.')
            .map(|id| parse_uint(id).map_or_else(|| Part::Str(id.to_string()), Part::Uint))
            .collect(),
    )
}

/// Same X.Y.Z, ignoring pre-release and build metadata.
fn same_release(v: &Version, c: &Version) -> bool {
    v.release().compare(&c.release()) == Ordering::Equal
}

impl Constraint {
    fn check(&self, v: &Version, opts: Options) -> bool {
        let c = &self.version;
        // A pre-release only matches a range that names a pre-release (unless included).
        if !opts.include_pre_release && v.is_pre_release() && !c.is_pre_release() {
            return false;
        }
        if c.is_pre_release() && c.is_any() {
            return false;
        }
        let both_pre = !opts.include_pre_release && c.is_pre_release() && v.is_pre_release();
        let cmp = compare(v, c, opts);
        let bounded = |ok: bool| {
            if both_pre {
                same_release(v, c) && ok
            } else {
                ok
            }
        };
        match self.operator {
            Operator::Equal => cmp.is_eq(),
            Operator::GreaterThan => bounded(cmp.is_gt()),
            Operator::LessThan => bounded(cmp.is_lt()),
            Operator::GreaterThanEqual => bounded(cmp.is_ge()),
            Operator::LessThanEqual => bounded(cmp.is_le()),
            // ~1.2.3 → >=1.2.3 <1.3.0
            Operator::Tilde if both_pre => cmp.is_ge() && v.compare(&c.release()).is_lt(),
            Operator::Tilde => cmp.is_ge() && compare(v, &c.tilde_bump(), opts).is_lt(),
            // ^1.2.3 → >=1.2.3 <2.0.0
            Operator::Caret if both_pre => cmp.is_ge() && v.compare(&c.release()).is_lt(),
            Operator::Caret => cmp.is_ge() && compare(v, &c.caret_bump(), opts).is_lt(),
        }
    }
}
