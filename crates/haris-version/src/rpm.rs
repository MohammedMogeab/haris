//! RPM package versions (Red Hat, Alma, Rocky, Oracle, Amazon Linux, SUSE):
//! `[epoch:]version[-release]`, compared with rpmvercmp rules.
//!
//! Parsing never fails: an epoch that is not a number counts as 0.
//! See <https://github.com/rpm-software-management/rpm/blob/master/rpmio/rpmvercmp.cc>

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

/// Runs of letters, runs of digits, and the special `~` and `^` separators.
static SEGMENTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-zA-Z]+)|([0-9]+)|([~^])").expect("valid regex"));

/// A parsed RPM version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Version {
    epoch: i64,
    version: String,
    release: String,
}

impl Version {
    pub fn parse(ver: &str) -> Version {
        let (epoch, rest) = match ver.split_once(':') {
            None => (0, ver),
            Some((e, rest)) => (e.trim_start().parse().unwrap_or(0), rest),
        };
        let (version, release) = rest.split_once('-').unwrap_or((rest, ""));
        Version {
            epoch,
            version: version.to_string(),
            release: release.to_string(),
        }
    }

    /// Builds a version from its parts.
    pub fn from_parts(epoch: i64, version: &str, release: &str) -> Version {
        Version {
            epoch,
            version: version.to_string(),
            release: release.to_string(),
        }
    }

    pub fn epoch(&self) -> i64 {
        self.epoch
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn release(&self) -> &str {
        &self.release
    }

    pub fn compare(&self, other: &Version) -> Ordering {
        if self == other {
            return Ordering::Equal;
        }
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| rpmvercmp(&self.version, &other.version))
            .then_with(|| rpmvercmp(&self.release, &other.release))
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
        f.write_str(&self.version)?;
        if !self.release.is_empty() {
            write!(f, "-{}", self.release)?;
        }
        Ok(())
    }
}

/// Compares two version or release strings.
///
/// Segments are compared in order: `~` sorts before anything (`1.0~rc1 < 1.0`), `^` sorts
/// after the base version but before the next one (`1.0 < 1.0^git1 < 1.0.1`), numbers
/// sort after letters and compare numerically, letters compare as strings. Other
/// characters only separate segments.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let segs_a: Vec<&str> = SEGMENTS.find_iter(a).map(|m| m.as_str()).collect();
    let segs_b: Vec<&str> = SEGMENTS.find_iter(b).map(|m| m.as_str()).collect();
    let common = segs_a.len().min(segs_b.len());

    for (&x, &y) in segs_a.iter().zip(&segs_b) {
        let (fx, fy) = (x.as_bytes()[0], y.as_bytes()[0]);
        for special in [b'~', b'^'] {
            if fx == special || fy == special {
                if fx != special {
                    return Ordering::Greater;
                }
                if fy != special {
                    return Ordering::Less;
                }
            }
        }
        let (mut x, mut y) = (x, y);
        if fx.is_ascii_digit() {
            // Numbers are greater than letters.
            if !fy.is_ascii_digit() {
                return Ordering::Greater;
            }
            x = x.trim_start_matches('0');
            y = y.trim_start_matches('0');
            // The longer number (without leading zeros) is greater.
            match x.len().cmp(&y.len()) {
                Ordering::Equal => {}
                ord => return ord,
            }
        } else if fy.is_ascii_digit() {
            return Ordering::Less;
        }
        match x.cmp(y) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    // Same segments; only separators differed.
    if segs_a.len() == segs_b.len() {
        return Ordering::Equal;
    }
    // A tilde right after the common segments sorts first.
    if segs_a.get(common).is_some_and(|s| s.starts_with('~')) {
        return Ordering::Less;
    }
    if segs_b.get(common).is_some_and(|s| s.starts_with('~')) {
        return Ordering::Greater;
    }
    // Otherwise the one with more segments wins.
    segs_a.len().cmp(&segs_b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(e: i64, ver: &str, rel: &str) -> Version {
        Version::from_parts(e, ver, rel)
    }

    #[test]
    fn parse_cases() {
        let cases = [
            ("0", v(0, "0", "")),
            ("0:0", v(0, "0", "")),
            ("0:0-", v(0, "0", "")),
            ("0:0-0", v(0, "0", "0")),
            ("0:0.0-0.0", v(0, "0.0", "0.0")),
            ("1:0", v(1, "0", "")),
            ("5:1", v(5, "1", "")),
            ("0:0-0-0", v(0, "0", "0-0")),
            ("0:0-0-0-0", v(0, "0", "0-0-0")),
            ("0:0:0-0", v(0, "0:0", "0")),
            ("0:0:0:0-0", v(0, "0:0:0", "0")),
            ("0:0:0-0-0", v(0, "0:0", "0-0")),
            ("0:0-0:0-0", v(0, "0", "0:0-0")),
            ("  \t0:0-1", v(0, "0", "1")),
            ("0:0-1  \t", v(0, "0", "1  \t")),
            ("\t  0:0-1  \t", v(0, "0", "1  \t")),
            ("", v(0, "", "")),
            (" ", v(0, " ", "")),
            ("0:", v(0, "", "")),
            ("0:0 0-1", v(0, "0 0", "1")),
            ("-1:0-1", v(-1, "0", "1")),
            ("a:0-0", v(0, "0", "0")),
            ("A:1-2", v(0, "1", "2")),
            ("0:abc3-0", v(0, "abc3", "0")),
            ("1.2.3", v(0, "1.2.3", "")),
            ("1:1.2.3", v(1, "1.2.3", "")),
            ("A:1.2.3", v(0, "1.2.3", "")),
            ("-1:1.2.3", v(-1, "1.2.3", "")),
            ("6.0-4.el6.x86_64", v(0, "6.0", "4.el6.x86_64")),
            ("c105b9de-4e0fd3a3", v(0, "c105b9de", "4e0fd3a3")),
            (
                "4.999.9-0.5.beta.20091007git.el6",
                v(0, "4.999.9", "0.5.beta.20091007git.el6"),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(Version::parse(input), want, "{input:?}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(v(2, "7.4.052", "1.el6").to_string(), "2:7.4.052-1.el6");
        assert_eq!(v(2, "7.4.052", "1").to_string(), "2:7.4.052-1");
        assert_eq!(v(0, "7.4.052", "1").to_string(), "7.4.052-1");
    }
}
