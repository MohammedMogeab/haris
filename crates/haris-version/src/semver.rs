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
