//! Strict semantic versions (<https://semver.org>): exactly `MAJOR.MINOR.PATCH`, with an
//! optional pre-release and build metadata. No `v` prefix, no leading zeros.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use crate::part::Parts;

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

/// A parsed semantic version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Parts,
    pub build_metadata: String,
    original: String,
}

impl Version {
    pub fn parse(v: &str) -> Result<Version, InvalidSemVer> {
        let err = || InvalidSemVer(v.to_string());
        let caps = SEMVER_RE.captures(v).ok_or_else(err)?;
        let num = |name: &str| caps[name].parse::<u64>().map_err(|_| err());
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

    /// The version as given.
    pub fn original(&self) -> &str {
        &self.original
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
        assert_eq!((v.major, v.minor, v.patch), (4, 3, 4));
        assert_eq!(v.pre_release.to_string(), "beta.2");
        assert_eq!(v.build_metadata, "sha.1");
        assert_eq!(v.original(), "4.3.4-beta.2+sha.1");
    }
}
