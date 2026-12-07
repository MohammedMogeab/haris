//! Strict semantic versions (<https://semver.org>): exactly `MAJOR.MINOR.PATCH`, with an
//! optional pre-release and build metadata. No `v` prefix, no leading zeros.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use std::cmp::Ordering;

use crate::part::{Part, Parts, compare_prerelease};

// The pattern suggested by semver.org, with `\d` spelled as ASCII digits.
static SEMVER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?P<patch>0|[1-9][0-9]*)",
        r"(?:-(?P<prerelease>(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))",
        r"?(?:\+(?P<buildmetadata>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$",
    ))
    .expect("valid regex")
});

/// The version is not a valid semantic version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSemVer(pub String);

impl fmt::Display for InvalidSemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid semantic version: {}", self.0)
    }
}

impl std::error::Error for InvalidSemVer {}

/// A semantic version.
///
/// Parsed versions always have numeric major, minor and patch parts. Versions built for
/// range checks may hold wildcards there (`1.x` is major 1, minor and patch "any").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: Part,
    pub minor: Part,
    pub patch: Part,
    pub pre_release: Parts,
    pub build_metadata: String,
    original: String,
}

impl Version {
    pub fn parse(v: &str) -> Result<Version, InvalidSemVer> {
        let err = || InvalidSemVer(v.to_string());
        let caps = SEMVER_RE.captures(v).ok_or_else(err)?;
        let num = |name: &str| caps[name].parse::<u64>().map(Part::Uint).map_err(|_| err());
        Ok(Version {
            major: num("major")?,
            minor: num("minor")?,
            patch: num("patch")?,
            pre_release: Parts::new(caps.name("prerelease").map_or("", |m| m.as_str())),
            build_metadata: caps
                .name("buildmetadata")
                .map_or("", |m| m.as_str())
                .to_string(),
            original: v.to_string(),
        })
    }

    /// Builds a version from parts, e.g. for a range bound with wildcards.
    pub fn new(major: Part, minor: Part, patch: Part, pre_release: Parts, metadata: &str) -> Self {
        Version {
            major,
            minor,
            patch,
            pre_release,
            build_metadata: metadata.to_string(),
            original: String::new(),
        }
    }

    /// The version as given.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// True if major, minor or patch is a wildcard.
    pub fn is_any(&self) -> bool {
        self.major.is_any() || self.minor.is_any() || self.patch.is_any()
    }

    /// True if the version has a pre-release, e.g. `1.2.3-alpha`.
    pub fn is_pre_release(&self) -> bool {
        !self.pre_release.is_null()
    }

    /// The version without its pre-release: `1.2.3-alpha` → `1.2.3`.
    pub fn release(&self) -> Version {
        Version {
            pre_release: Parts::default(),
            ..self.clone()
        }
    }

    /// Compares by major, minor, patch, then pre-release. Build metadata is ignored.
    /// A wildcard part makes the versions equal from that part on.
    pub fn compare(&self, o: &Version) -> Ordering {
        for (a, b) in [
            (&self.major, &o.major),
            (&self.minor, &o.minor),
            (&self.patch, &o.patch),
        ] {
            let result = a.compare(Some(b));
            if result != Ordering::Equal || a.is_any() || b.is_any() {
                return result;
            }
        }
        compare_prerelease(&self.pre_release, &o.pre_release)
    }

    fn inc(&self, which: usize) -> Version {
        let mut v = self.clone();
        let bump = |p: &Part| Part::Uint(uint(p).wrapping_add(1));
        match which {
            0 => {
                v.major = bump(&v.major);
                v.minor = Part::Uint(0);
                v.patch = Part::Uint(0);
            }
            1 => {
                v.minor = bump(&v.minor);
                v.patch = Part::Uint(0);
            }
            _ => v.patch = bump(&v.patch),
        }
        v.pre_release = Parts::default();
        v.build_metadata.clear();
        v
    }

    /// The exclusive upper bound of a tilde range: `~1.2.3` → `1.3.0`, `~1` → `2.0.0`.
    /// See <https://docs.npmjs.com/cli/v6/using-npm/semver#tilde-ranges-123-12-1>
    pub fn tilde_bump(&self) -> Version {
        if open(&self.major) {
            return Version {
                major: Part::Uint(u64::MAX),
                ..self.clone()
            };
        }
        if open(&self.minor) {
            self.inc(0)
        } else {
            self.inc(1)
        }
    }

    /// The exclusive upper bound of a caret range: `^1.2.3` → `2.0.0`, `^0.2.3` → `0.3.0`,
    /// `^0.0.3` → `0.0.4`.
    /// See <https://docs.npmjs.com/cli/v6/using-npm/semver#caret-ranges-123-025-004>
    pub fn caret_bump(&self) -> Version {
        if open(&self.major) {
            return Version {
                major: Part::Uint(u64::MAX),
                ..self.clone()
            };
        }
        if uint(&self.major) != 0 || open(&self.minor) {
            return self.inc(0);
        }
        if uint(&self.minor) != 0 || open(&self.patch) {
            return self.inc(1);
        }
        self.inc(2)
    }
}

/// A wildcard or missing part.
fn open(p: &Part) -> bool {
    p.is_any() || p.is_empty()
}

/// The numeric value of a part; non-numeric parts count as 0.
fn uint(p: &Part) -> u64 {
    match p {
        Part::Uint(n) => *n,
        _ => 0,
    }
}

/// Go's `\s`: ASCII whitespace only.
const WS: &str = r"[\t\n\x0C\r ]";
/// A constraint version: `v` optional, wildcards allowed. The part class also accepts `|`,
/// as in the reference implementation.
const CV: &str = r"v?([0-9|xX*]+)(\.[0-9|xX*]+)?(\.[0-9|xX*]+)?(-([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?(\+([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?";
const OPS: &str = r"==|!=|>=|=>|<=|=<|=|>|<|~|\^|";

static CONSTRAINT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("({OPS}){WS}*({CV})")).expect("valid regex"));
static VALID_CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^{WS}*({WS}*({OPS}){WS}*({CV}){WS}*,?)*{WS}*$")).expect("valid regex")
});

/// An invalid constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImproperConstraint(pub String);

impl fmt::Display for ImproperConstraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "improper constraint: {}", self.0)
    }
}

impl std::error::Error for ImproperConstraint {}

/// Options for [`Constraints`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConstraintOptions {
    /// Missing parts are zero (`1.2` is `1.2.0`) instead of wildcards.
    pub zero_padding: bool,
    /// Pre-release versions can match constraints without a pre-release.
    pub include_pre_release: bool,
}

#[derive(Debug, Clone)]
struct Constraint {
    op: String,
    version: Version,
}

/// `||`-separated groups of comma- or space-separated semver constraints
/// (`>= 1.2, < 2`, `^1.2.3`, `~1.2`, `1.x`).
#[derive(Debug, Clone)]
pub struct Constraints {
    groups: Vec<Vec<Constraint>>,
    options: ConstraintOptions,
}

fn constraint_part(p: &str, options: ConstraintOptions) -> Part {
    if p.is_empty() {
        Part::Empty {
            any: !options.zero_padding,
        }
    } else {
        Part::new(p)
    }
}

impl Version {
    /// The lowest version a wildcard version stands for: wildcards become zero.
    fn min(&self) -> Version {
        let zero = |p: &Part| if p.is_any() { Part::Uint(0) } else { p.clone() };
        Version {
            major: zero(&self.major),
            minor: zero(&self.minor),
            patch: zero(&self.patch),
            pre_release: if self.pre_release.is_any() {
                Parts::default()
            } else {
                self.pre_release.clone()
            },
            build_metadata: String::new(),
            original: String::new(),
        }
    }
}

impl Constraints {
    pub fn parse(s: &str) -> Result<Constraints, ImproperConstraint> {
        Constraints::parse_with(s, ConstraintOptions::default())
    }

    pub fn parse_with(
        s: &str,
        options: ConstraintOptions,
    ) -> Result<Constraints, ImproperConstraint> {
        let mut groups = Vec::new();
        for group in s.split("||") {
            if !VALID_CONSTRAINT_RE.is_match(group) {
                return Err(ImproperConstraint(group.to_string()));
            }
            let mut singles: Vec<&str> =
                CONSTRAINT_RE.find_iter(group).map(|m| m.as_str()).collect();
            if singles.is_empty() {
                singles.push(group.trim());
            }
            let mut cs = Vec::new();
            for single in singles {
                if single.is_empty() {
                    cs.push(Constraint {
                        op: String::new(),
                        version: Version::new(
                            Part::Any(true),
                            Part::Any(true),
                            Part::Any(true),
                            Parts::new("*"),
                            "",
                        ),
                    });
                    continue;
                }
                let m = CONSTRAINT_RE
                    .captures(single)
                    .ok_or_else(|| ImproperConstraint(single.to_string()))?;
                let get = |i: usize| m.get(i).map_or("", |g| g.as_str());
                let mut v = Version::new(
                    constraint_part(get(3), options),
                    constraint_part(get(4).trim_start_matches('.'), options),
                    constraint_part(get(5).trim_start_matches('.'), options),
                    Parts::default(),
                    "",
                );
                v.original = single.to_string();
                let mut pre = Parts::new(get(6).strip_prefix('-').unwrap_or(get(6)));
                if pre.is_null() && v.is_any() {
                    pre.0.push(Part::Any(true));
                }
                v.pre_release = pre;
                cs.push(Constraint {
                    op: get(1).to_string(),
                    version: v,
                });
            }
            groups.push(cs);
        }
        Ok(Constraints { groups, options })
    }

    fn check_one(&self, v: &Version, c: &Constraint) -> bool {
        let cv = &c.version;
        if !self.options.include_pre_release && v.is_pre_release() && cv.pre_release.is_null() {
            return false;
        }
        if !cv.pre_release.is_null() && cv.is_any() {
            return false;
        }
        match c.op.as_str() {
            "" | "=" | "==" => v.compare(cv).is_eq(),
            "!=" => v.compare(cv).is_ne(),
            ">" => v.compare(cv).is_gt(),
            "<" => v.compare(&cv.min()).is_lt(),
            ">=" | "=>" => v.compare(cv).is_ge(),
            "<=" | "=<" => v.compare(cv).is_le(),
            "~" => v.compare(cv).is_ge() && v.compare(&cv.tilde_bump()).is_lt(),
            "^" => v.compare(cv).is_ge() && v.compare(&cv.caret_bump()).is_lt(),
            _ => false,
        }
    }

    pub fn check(&self, v: &Version) -> bool {
        self.groups
            .iter()
            .any(|g| g.iter().all(|c| self.check_one(v, c)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid() {
        for ok in [
            "0.0.0",
            "1.2.3",
            "1.2.3-alpha.1",
            "1.2.3+build.5",
            "10.20.30-rc.1+b2",
        ] {
            assert!(Version::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "1.2",
            "v1.2.3",
            "01.2.3",
            "1.2.3-01",
            "1.2.3-",
            "1.2.3+",
            "file:pkg",
            "1.2.3.4",
            "18446744073709551616.0.0",
            "١.2.3",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fields() {
        let v = Version::parse("4.3.4-beta.2+sha.1").unwrap();
        assert_eq!(
            (v.major.clone(), v.minor.clone(), v.patch.clone()),
            (Part::Uint(4), Part::Uint(3), Part::Uint(4))
        );
        assert_eq!(v.pre_release.to_string(), "beta.2");
        assert_eq!(v.build_metadata, "sha.1");
        assert_eq!(v.original(), "4.3.4-beta.2+sha.1");
    }
}
