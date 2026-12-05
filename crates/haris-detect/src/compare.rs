//! Decides whether an installed version is affected by an advisory.

use haris_version::generic::{BuildMetadataOrder, Constraints, Version};
use haris_version::npm;

/// The version ranges of one advisory for one package.
///
/// Each entry is a constraint string such as `">=1.0.0, <1.2.3"`. Entries are alternatives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Advisory {
    pub vulnerable_versions: Vec<String>,
    pub patched_versions: Vec<String>,
    pub unaffected_versions: Vec<String>,
}

/// Compares an installed version against an advisory's ranges.
pub trait Comparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool;
}

/// Shared decision logic, given a function that checks `version` against a constraint.
///
/// - If any vulnerable or patched entry is empty, the package is reported (fail safe).
/// - If vulnerable ranges exist, the version must match one of them.
/// - If patched or unaffected ranges exist, the version must match none of them.
/// - A version or constraint that cannot be parsed is reported as not vulnerable.
pub fn is_vulnerable<F>(version: &str, advisory: &Advisory, matches: F) -> bool
where
    F: Fn(&str, &str) -> Option<bool>,
{
    if advisory
        .vulnerable_versions
        .iter()
        .chain(&advisory.patched_versions)
        .any(String::is_empty)
    {
        return true;
    }

    let mut matched = false;
    if !advisory.vulnerable_versions.is_empty() {
        match matches(version, &advisory.vulnerable_versions.join(" || ")) {
            None | Some(false) => return false,
            Some(true) => matched = true,
        }
    }

    let secure: Vec<&str> = advisory
        .patched_versions
        .iter()
        .chain(&advisory.unaffected_versions)
        .map(String::as_str)
        .collect();
    if secure.is_empty() {
        // Matches the vulnerable ranges, and no fixed or unaffected ranges are known.
        return matched;
    }
    match matches(version, &secure.join(" || ")) {
        None => false,
        Some(in_secure_range) => !in_secure_range,
    }
}

/// Comparer for semver-like versions (Composer, Cargo, Go, NuGet, Pub, Hex, and others).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenericComparer {
    build_metadata_order: BuildMetadataOrder,
}

impl GenericComparer {
    pub fn new() -> Self {
        GenericComparer::default()
    }

    /// Makes build metadata significant when checking constraints.
    pub fn with_build_metadata(order: BuildMetadataOrder) -> Self {
        GenericComparer {
            build_metadata_order: order,
        }
    }

    fn matches(&self, version: &str, constraint: &str) -> Option<bool> {
        let v = Version::parse(version).ok()?;
        let c = Constraints::parse_with(constraint, self.build_metadata_order).ok()?;
        Some(c.check(&v))
    }
}

impl Comparer for GenericComparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool {
        is_vulnerable(version, advisory, |v, c| self.matches(v, c))
    }
}

/// Comparer for npm packages (npm, yarn, pnpm, bun). Pre-release versions are matched
/// against every range, not only ranges that name a pre-release.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NpmComparer {
    with_build_metadata: bool,
}

impl NpmComparer {
    pub fn new() -> Self {
        NpmComparer::default()
    }

    /// Orders build metadata like node-semver's `compareBuild` when checking ranges.
    pub fn with_build_metadata() -> Self {
        NpmComparer {
            with_build_metadata: true,
        }
    }

    fn matches(&self, version: &str, constraint: &str) -> Option<bool> {
        let v = npm::parse_version(version).ok()?;
        let options = npm::Options {
            include_pre_release: true,
            include_build_metadata: self.with_build_metadata,
        };
        let c = npm::Constraints::parse_with(constraint, options).ok()?;
        Some(c.check(&v))
    }
}

impl Comparer for NpmComparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool {
        is_vulnerable(version, advisory, |v, c| self.matches(v, c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(vulnerable: &[&str], patched: &[&str]) -> Advisory {
        Advisory {
            vulnerable_versions: vulnerable.iter().map(|s| s.to_string()).collect(),
            patched_versions: patched.iter().map(|s| s.to_string()).collect(),
            unaffected_versions: Vec::new(),
        }
    }

    #[test]
    fn generic_comparer_reference_cases() {
        let plain = GenericComparer::new();
        let node = GenericComparer::with_build_metadata(BuildMetadataOrder::NodeSemver);
        let cases: &[(&str, GenericComparer, &str, Advisory, bool)] = &[
            (
                "happy path",
                plain,
                "1.2.3",
                adv(&["<=1.0"], &[">=1.1"]),
                false,
            ),
            (
                "no patch",
                plain,
                "1.2.3",
                adv(&["<=99.999.99999"], &["<0.0.0"]),
                true,
            ),
            (
                "pre-release",
                plain,
                "1.2.2-alpha",
                adv(&["<=1.2.2"], &[">=1.2.2"]),
                true,
            ),
            (
                "multiple constraints",
                plain,
                "2.0.0",
                adv(
                    &[
                        ">=1.7.0 <1.7.16",
                        ">=1.8.0 <1.8.8",
                        ">=2.0.0 <2.0.8",
                        ">=3.0.0-beta.1 <3.0.0-beta.7",
                    ],
                    &[
                        ">=3.0.0-beta.7",
                        ">=2.0.8 <3.0.0-beta.1",
                        ">=1.8.8 <2.0.0",
                        ">=1.7.16 <1.8.0",
                    ],
                ),
                true,
            ),
            (
                "invalid version",
                plain,
                "1.2..4",
                adv(&["<1.0.0"], &[]),
                false,
            ),
            (
                "improper constraint",
                plain,
                "1.2.3",
                adv(&["*"], &[]),
                false,
            ),
            (
                "empty patched version",
                plain,
                "1.2.3",
                adv(&["<=99.999.99999"], &[""]),
                true,
            ),
            (
                "empty vulnerable & patched version",
                plain,
                "1.2.3",
                adv(&[""], &[""]),
                true,
            ),
            (
                "build metadata ignored by default",
                plain,
                "8.0.0+echo.1",
                adv(&["<8.0.0+echo.2"], &["8.0.0+echo.2"]),
                false,
            ),
            (
                "node-semver: build below the patched build",
                node,
                "8.0.0+echo.1",
                adv(&["<8.0.0+echo.2"], &["8.0.0+echo.2"]),
                true,
            ),
            (
                "node-semver: build numbers compare numerically",
                node,
                "8.0.0+echo.2",
                adv(&["<8.0.0+echo.10"], &["8.0.0+echo.10"]),
                true,
            ),
            (
                "node-semver: patched build does not cover the release",
                node,
                "8.0.0",
                adv(&["<8.0.5"], &["8.0.0+echo.1"]),
                true,
            ),
            (
                "node-semver: exact patched build is not vulnerable",
                node,
                "8.0.0+echo.1",
                adv(&["<8.0.5"], &["8.0.0+echo.1"]),
                false,
            ),
        ];
        for (name, comparer, version, advisory, want) in cases {
            assert_eq!(comparer.is_vulnerable(version, advisory), *want, "{name}");
        }
    }

    #[test]
    fn npm_comparer_reference_cases() {
        let plain = NpmComparer::new();
        let meta = NpmComparer::with_build_metadata();
        let cases: &[(&str, NpmComparer, &str, Advisory, bool)] = &[
            (
                "happy path",
                plain,
                "1.0.0",
                adv(&["<=1.0"], &[">=1.1"]),
                true,
            ),
            (
                "prerelease",
                plain,
                "1.45.1-lts.1",
                adv(&[">=1.4.4-lts.1, <2.0.0"], &["2.0.0"]),
                true,
            ),
            (
                "no patch",
                plain,
                "1.2.3",
                adv(&["<=99.999.99999"], &["<0.0.0"]),
                true,
            ),
            (
                "no patch with wildcard",
                plain,
                "1.2.3",
                adv(&["*"], &[]),
                true,
            ),
            (
                "pre-release",
                plain,
                "1.2.3-alpha",
                adv(&["<=1.2.2"], &[">=1.2.2"]),
                false,
            ),
            (
                "multiple constraints",
                plain,
                "2.0.0",
                adv(
                    &[
                        ">=1.7.0 <1.7.16",
                        ">=1.8.0 <1.8.8",
                        ">=2.0.0 <2.0.8",
                        ">=3.0.0-beta.1 <3.0.0-beta.7",
                    ],
                    &[
                        ">=3.0.0-beta.7",
                        ">=2.0.8 <3.0.0-beta.1",
                        ">=1.8.8 <2.0.0",
                        ">=1.7.16 <1.8.0",
                    ],
                ),
                true,
            ),
            (
                "x",
                plain,
                "2.0.1",
                adv(&["2.0.x", "2.1.x"], &[">=2.2.x"]),
                true,
            ),
            (
                "exact versions",
                plain,
                "2.1.0-M1",
                adv(&["2.1.0-M1", "2.1.0-M2"], &[">=2.1.0"]),
                true,
            ),
            (
                "caret",
                plain,
                "2.0.18",
                adv(&["<2.0.18", "<3.0.16"], &["^2.0.18", "^3.0.16"]),
                false,
            ),
            (
                "invalid version",
                plain,
                "1.2..4",
                adv(&["<1.0.0"], &[]),
                false,
            ),
            (
                "invalid constraint",
                plain,
                "1.2.4",
                adv(&["!1.0.0"], &[]),
                false,
            ),
            (
                "build metadata ignored by default",
                plain,
                "1.2.3+build.1",
                adv(&[">=1.2.3+build.1, <1.2.3+build.2"], &["1.2.3+build.2"]),
                false,
            ),
            (
                "metadata: patched build does not cover the release",
                meta,
                "1.2.3",
                adv(&["<1.2.4"], &["1.2.3+echo.1"]),
                true,
            ),
            (
                "metadata: exact patched build is not vulnerable",
                meta,
                "1.2.3+echo.1",
                adv(&["<1.2.4"], &["1.2.3+echo.1"]),
                false,
            ),
            (
                "metadata: build below the patched build",
                meta,
                "1.2.3+build.1",
                adv(&[">=1.2.3+build.1, <1.2.3+build.2"], &["1.2.3+build.2"]),
                true,
            ),
        ];
        for (name, comparer, version, advisory, want) in cases {
            assert_eq!(comparer.is_vulnerable(version, advisory), *want, "{name}");
        }
    }

    #[test]
    fn unaffected_versions_count_as_secure() {
        let a = Advisory {
            vulnerable_versions: vec!["<2.0.0".into()],
            patched_versions: vec![],
            unaffected_versions: vec!["=1.5.0".into()],
        };
        assert!(!GenericComparer::new().is_vulnerable("1.5.0", &a));
        assert!(GenericComparer::new().is_vulnerable("1.4.0", &a));
    }
}
