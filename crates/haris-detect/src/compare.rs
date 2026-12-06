//! Decides whether an installed version is affected by an advisory.

use haris_version::generic::{BuildMetadataOrder, Constraints, Version};
use haris_version::{gem, maven, npm, os, pep440};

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

/// Comparer for Python packages (PEP 440). Pre-releases are matched against every range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pep440Comparer {
    allow_local_specifier: bool,
}

impl Pep440Comparer {
    pub fn new() -> Self {
        Pep440Comparer::default()
    }

    /// Allows local labels in advisory ranges (`>= 4.2.8+sp1, < 4.2.8+sp999`) and
    /// compares local labels strictly.
    pub fn with_local_specifiers() -> Self {
        Pep440Comparer {
            allow_local_specifier: true,
        }
    }

    fn matches(&self, version: &str, constraint: &str) -> Option<bool> {
        let v = pep440::Version::parse(version).ok()?;
        let options = pep440::Options {
            include_pre_release: true,
            allow_local_specifier: self.allow_local_specifier,
        };
        let c = pep440::Specifiers::parse_with(constraint, options).ok()?;
        Some(c.check(&v))
    }
}

impl Comparer for Pep440Comparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool {
        is_vulnerable(version, advisory, |v, c| self.matches(v, c))
    }
}

/// Comparer for Maven (`>= 1.0, < 2.0` or ranges such as `[1.0,2.0)`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MavenComparer;

impl MavenComparer {
    pub fn new() -> Self {
        MavenComparer
    }

    fn matches(version: &str, constraint: &str) -> Option<bool> {
        let v = maven::Version::parse(version);
        let c = maven::Constraints::parse(constraint).ok()?;
        Some(c.check(&v))
    }
}

impl Comparer for MavenComparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool {
        is_vulnerable(version, advisory, Self::matches)
    }
}

/// Comparer for RubyGems (`~> 2.1`, `>= 1.0, < 2.0`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RubyGemsComparer;

impl RubyGemsComparer {
    pub fn new() -> Self {
        RubyGemsComparer
    }

    fn matches(version: &str, constraint: &str) -> Option<bool> {
        let v = gem::Version::parse(version).ok()?;
        let c = gem::Constraints::parse(constraint).ok()?;
        Some(c.check(&v))
    }
}

impl Comparer for RubyGemsComparer {
    fn is_vulnerable(&self, version: &str, advisory: &Advisory) -> bool {
        is_vulnerable(version, advisory, Self::matches)
    }
}

/// Comparer for OS packages (Debian/Ubuntu, Alpine, RPM-based distributions).
/// Constraint alternatives are separated by `||`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsComparer {
    scheme: os::Scheme,
}

impl OsComparer {
    pub fn new(scheme: os::Scheme) -> Self {
        OsComparer { scheme }
    }

    fn matches(&self, version: &str, constraint: &str) -> Option<bool> {
        let mut any = false;
        for alternative in constraint.split("||") {
            let c = os::Constraints::parse(alternative.trim(), self.scheme).ok()?;
            any |= c.check(version).ok()?;
        }
        Some(any)
    }
}

impl Comparer for OsComparer {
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
    fn maven_qualifiers() {
        let c = MavenComparer::new();
        let a = adv(&[">= 2.13.0, < 2.13.4.2"], &[]);
        assert!(c.is_vulnerable("2.13.4.1", &a));
        assert!(c.is_vulnerable("2.13.4", &a));
        assert!(!c.is_vulnerable("2.13.4.2", &a));
        // A release candidate sorts before its release.
        assert!(c.is_vulnerable("2.13.0", &a));
        assert!(!c.is_vulnerable("2.13.0-rc1", &a));
    }

    #[test]
    fn rubygems_pessimistic_and_prerelease() {
        let c = RubyGemsComparer::new();
        let a = adv(&[], &["~> 6.1.7, >= 6.1.7.1", ">= 7.0.4.1"]);
        assert!(c.is_vulnerable("6.1.7", &a));
        assert!(!c.is_vulnerable("6.1.7.1", &a));
        assert!(c.is_vulnerable("7.0.4", &a));
        assert!(!c.is_vulnerable("7.1.0", &a));
        // A prerelease sorts before its release.
        assert!(c.is_vulnerable("7.0.4.1.rc1", &a));
        assert!(!c.is_vulnerable("not a version", &a));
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
    fn pep440_comparer_reference_cases() {
        let plain = Pep440Comparer::new();
        let local = Pep440Comparer::with_local_specifiers();
        let cases: &[(&str, Pep440Comparer, &str, Advisory, bool)] = &[
            (
                "happy path",
                plain,
                "1.0.0",
                adv(&["<=1.0"], &[">=1.1"]),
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
                "1.2.3a1",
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
                        ">=3.0.0b1 <3.0.0b7",
                    ],
                    &[
                        ">=3.0.0b7",
                        ">=2.0.8 <3.0.0b1",
                        ">=1.8.8 <2.0.0",
                        ">=1.7.16 <1.8.0",
                    ],
                ),
                true,
            ),
            (
                "exact versions",
                plain,
                "2.1.0.post1",
                adv(&["2.1.0.post1", "2.0.0"], &[">=2.1.1"]),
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
                "invalid constraint",
                plain,
                "1.2.4",
                adv(&["!1.0.0"], &[]),
                false,
            ),
            (
                "local label ignored by default",
                plain,
                "4.2.8+sp1",
                adv(&["== 4.2.8"], &["== 4.2.9"]),
                true,
            ),
            (
                "local specifiers: patched local version",
                local,
                "4.2.8+sp999",
                adv(&[">= 4.2.8+sp1, < 4.2.8+sp999"], &["4.2.8+sp999"]),
                false,
            ),
            (
                "local specifiers: vulnerable local version",
                local,
                "4.2.8+sp1",
                adv(&[">= 4.2.8+sp1, < 4.2.8+sp999"], &["4.2.8+sp999"]),
                true,
            ),
        ];
        for (name, comparer, version, advisory, want) in cases {
            assert_eq!(comparer.is_vulnerable(version, advisory), *want, "{name}");
        }
    }

    #[test]
    fn os_comparer_cases() {
        let deb = OsComparer::new(os::Scheme::Deb);
        // Fixed in 1:9.2p1-2+deb12u3; an enumerated version list as Debian publishes.
        let a = adv(&["<1:9.2p1-2+deb12u3", "=1:10.0p1-1"], &[]);
        assert!(deb.is_vulnerable("1:9.2p1-2+deb12u2", &a));
        assert!(!deb.is_vulnerable("1:9.2p1-2+deb12u3", &a));
        assert!(deb.is_vulnerable("1:10.0p1-1", &a));
        // Not fixed yet: every version is affected.
        assert!(deb.is_vulnerable("2.36-9+deb12u4", &adv(&[">=0"], &[])));
        let apk = OsComparer::new(os::Scheme::Apk);
        let a = adv(&["<2.1.8-r0"], &[]);
        assert!(apk.is_vulnerable("2.1.7-r3", &a));
        assert!(!apk.is_vulnerable("2.1.8-r0", &a));
        // An unparsable installed version is not reported.
        assert!(!apk.is_vulnerable("not-a-version", &a));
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
