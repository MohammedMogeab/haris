use std::cmp::Ordering;

use haris_version::generic::{BuildMetadataOrder, Constraints, Version};

fn v(s: &str) -> Version {
    Version::parse(s).unwrap_or_else(|e| panic!("parse {s}: {e}"))
}

#[test]
fn parse() {
    let cases = [
        ("", true),
        ("1.2.3", false),
        ("1.0", false),
        ("1", false),
        ("1.2.beta", true),
        ("1.21.beta", true),
        ("foo", true),
        ("1.2-5", false),
        ("1.2-beta.5", false),
        ("\n1.2", true),
        ("1.2.0-x.Y.0+metadata", false),
        ("1.2.0-x.Y.0+metadata-width-hypen", false),
        ("1.2.3-rc1-with-hypen", false),
        ("1.2.3.4", false),
        ("1.2.0.4-x.Y.0+metadata", false),
        ("1.2.0.4-x.Y.0+metadata-width-hypen", false),
        ("1.2.0-X-1.2.0+metadata~dist", false),
        ("1.2.3.4-rc1-with-hypen", false),
        ("v1.2.3", false),
        ("foo1.2.3", true),
        ("1.7rc2", false),
        ("v1.7rc2", false),
        ("1.0-", false),
    ];
    for (input, want_err) in cases {
        assert_eq!(Version::parse(input).is_err(), want_err, "parse {input:?}");
    }
}

/// (v1, v2, Ordering of v1 vs v2). Shared by the compare, equal, and ordering tests.
const COMPARE: &[(&str, &str, Ordering)] = &[
    ("1.2.3", "1.4.5", Ordering::Less),
    ("1.2-beta", "1.2-beta", Ordering::Equal),
    ("1.2", "1.1.4", Ordering::Greater),
    ("1.2", "1.2-beta", Ordering::Greater),
    ("1.2+foo", "1.2+beta", Ordering::Equal),
    ("v1.2", "v1.2-beta", Ordering::Greater),
    ("v1.2+foo", "v1.2+beta", Ordering::Equal),
    ("v1.2.3.4", "v1.2.3.4", Ordering::Equal),
    ("v1.2.0.0", "v1.2", Ordering::Equal),
    ("v1.2.0.0.1", "v1.2", Ordering::Greater),
    ("v1.2", "v1.2.0.0", Ordering::Equal),
    ("v1.2", "v1.2.0.0.1", Ordering::Less),
    ("v1.2.0.0", "v1.2.0.0.1", Ordering::Less),
    ("v1.2.3.0", "v1.2.3.4", Ordering::Less),
    ("1.7rc2", "1.7rc1", Ordering::Greater),
    ("1.7rc2", "1.7", Ordering::Less),
    ("1.2.0", "1.2.0-X-1.2.0+metadata~dist", Ordering::Greater),
];

#[test]
fn compare_and_operators() {
    for &(a, b, want) in COMPARE {
        let (a_v, b_v) = (v(a), v(b));
        assert_eq!(a_v.cmp(&b_v), want, "{a} vs {b}");
        assert_eq!(
            a_v == b_v || a_v.cmp(&b_v).is_eq(),
            want.is_eq(),
            "equal {a} {b}"
        );
        assert_eq!(a_v > b_v, want.is_gt(), "gt {a} {b}");
        assert_eq!(a_v < b_v, want.is_lt(), "lt {a} {b}");
        assert_eq!(a_v >= b_v, want.is_ge(), "ge {a} {b}");
        assert_eq!(a_v <= b_v, want.is_le(), "le {a} {b}");
    }
}

#[test]
fn compare_prerelease() {
    let cases = [
        ("1.2-beta.2", "1.2-beta.2", Ordering::Equal),
        ("1.2-beta.1", "1.2-beta.2", Ordering::Less),
        ("1.2-beta.2", "1.2-beta.11", Ordering::Less),
        ("3.2-alpha.1", "3.2-alpha", Ordering::Greater),
        ("1.2-beta.2", "1.2-beta.1", Ordering::Greater),
        ("1.2-beta.11", "1.2-beta.2", Ordering::Greater),
        ("1.2-beta", "1.2-beta.3", Ordering::Less),
        ("1.2-alpha", "1.2-beta.3", Ordering::Less),
        ("1.2-beta", "1.2-alpha.3", Ordering::Greater),
        ("3.0-alpha.3", "3.0-rc.1", Ordering::Less),
        ("3.0-alpha3", "3.0-rc1", Ordering::Less),
        ("3.0-alpha.1", "3.0-alpha.beta", Ordering::Less),
        ("5.4-alpha", "5.4-alpha.beta", Ordering::Less),
        ("v1.2-beta.2", "v1.2-beta.2", Ordering::Equal),
        ("v1.2-beta.1", "v1.2-beta.2", Ordering::Less),
        ("v3.2-alpha.1", "v3.2-alpha", Ordering::Greater),
        ("v3.2-rc.1-1-g123", "v3.2-rc.2", Ordering::Greater),
    ];
    for (a, b, want) in cases {
        assert_eq!(v(a).cmp(&v(b)), want, "{a} vs {b}");
    }
}

#[test]
fn display() {
    let cases = [
        ("1.2.3", "1.2.3"),
        ("1.2-beta", "1.2-beta"),
        (
            "1.2.0-metadata-1.2.0+metadata~dist",
            "1.2.0-metadata-1.2.0+metadata~dist",
        ),
        ("17.03.0-ce", "17.3.0-ce"),
    ];
    for (input, want) in cases {
        assert_eq!(v(input).to_string(), want);
        assert_eq!(v(input).original(), input);
    }
}

#[test]
fn bumps() {
    let pessimistic = [
        ("1", "2"),
        ("1.2", "2.0"),
        ("1.2.3", "1.3.0"),
        ("1.2.3.4", "1.2.4.0"),
        ("2.1.0-a", "2.2.0"),
        ("3.2.1.0-a", "3.2.2.0"),
    ];
    for (input, want) in pessimistic {
        assert_eq!(v(input).pessimistic_bump().to_string(), want, "~> {input}");
    }
    let tilde = [
        ("1.2.3", "1.3.0"),
        ("1.2", "1.3"),
        ("1", "2"),
        ("0.2.3", "0.3.0"),
        ("0.2", "0.3"),
        ("0", "1"),
        ("1.2.3-beta.2", "1.3.0"),
        ("1.2.3.4", "1.2.4.0"),
        ("2.1.0-a", "2.2.0"),
        ("3.2.1.0-a", "3.2.2.0"),
    ];
    for (input, want) in tilde {
        assert_eq!(v(input).tilde_bump().to_string(), want, "~ {input}");
    }
    let caret = [
        ("1.2.3", "2.0.0"),
        ("0.2.3", "0.3.0"),
        ("0.0.3", "0.0.4"),
        ("1.2.3-beta.2", "2.0.0"),
        ("0.0.3-beta.2", "0.0.4"),
        ("0.0", "0.1"),
        ("1", "2"),
        ("0", "1"),
    ];
    for (input, want) in caret {
        assert_eq!(v(input).caret_bump().to_string(), want, "^ {input}");
    }
}

#[test]
fn new_constraints() {
    let cases = [
        ("> 1.0", false),
        ("= abc", true),
        ("> 1.0 || < foo", true),
        (">= 1.2.3, < 2.0 || => 3.0, < 4", false),
        (">= 1.1", false),
        (">40.50.60, < 50.70", false),
        ("2.0", false),
        ("2.3.5-20161202202307-sha.e8fc5e5", false),
        (">= bar", true),
        ("BAR >= 1.2.3", true),
    ];
    for (input, want_err) in cases {
        assert_eq!(
            Constraints::parse(input).is_err(),
            want_err,
            "constraint {input:?}"
        );
    }
}

fn check(constraint: &str, version: &str, order: BuildMetadataOrder) -> bool {
    Constraints::parse_with(constraint, order)
        .unwrap_or_else(|e| panic!("constraint {constraint}: {e}"))
        .check(&v(version))
}

#[test]
fn constraint_check() {
    let cases = [
        // Equal
        ("=2.0.0", "1.2.3", false),
        ("=2.0.0", "2.0.0", true),
        ("= 1.0", "1.1.5", false),
        ("= 1.0", "1.0.0", true),
        ("=4.1", "4.1.0-alpha.1", false),
        ("=4.1-alpha", "4.1.0-alpha", true),
        ("=2.0", "1.2.3", false),
        ("=2.0", "2.0.0", true),
        ("=2.0", "2.0.1", false),
        ("=0", "1.0.0", false),
        ("== 2.0.0", "1.2.3", false),
        ("==2.0.0", "2.0.0", true),
        ("== 4.1", "4.1.0-alpha.1", false),
        ("==4.1-alpha", "4.1.0-alpha", true),
        ("2", "1.0.0", false),
        ("2", "3.4.5", false),
        ("2", "2.1.1", false),
        ("2.1", "2.1.1", false),
        ("2.1", "2.2.1", false),
        ("4.1", "4.1.0", true),
        ("1.0", "1.0.0", true),
        // Not equal
        ("!=4.1.0", "4.1.0", false),
        ("!=4.1.0", "4.1.1", true),
        ("!=4.1", "5.1.0-alpha.1", true),
        ("!=4.1-alpha", "4.1.0", true),
        // Less than
        ("<0.0.5", "0.1.0", false),
        ("<1.0.0", "0.1.0", true),
        ("<0", "0.0.0-alpha", true),
        ("<0-z", "0.0.0-alpha", true),
        ("<0", "1.0.0-alpha", false),
        ("<1", "1.0.0-alpha", true),
        ("<11", "0.1.0", true),
        ("<11", "11.1.0", false),
        ("<1.1", "0.1.0", true),
        ("<1.1", "1.1.0", false),
        ("<1.1", "1.1.1", false),
        // Less than or equal
        ("<=0.2.3", "1.2.3", false),
        ("<=1.2.3", "1.2.3", true),
        ("<= 2.1.0-a", "2.0.0", true),
        ("<=11", "1.2.3", true),
        ("<=11", "12.2.3", false),
        ("<=11", "11.2.3", false),
        ("<=1.1", "1.2.3", false),
        ("<=1.1", "0.1.0", true),
        ("<=1.1", "1.1.0", true),
        ("<=1.1", "1.1.1", false),
        // Greater than
        (">5.0.0", "4.1.0", false),
        (">4.0.0", "4.1.0", true),
        ("> 2.0", "2.1.0-beta", true),
        (">0", "0.0.1-alpha", true),
        (">0.0", "0.0.1-alpha", true),
        (">0-0", "0.0.1-alpha", true),
        (">0.0-0", "0.0.1-alpha", true),
        (">0", "0.0.0-alpha", false),
        (">0-0", "0.0.0-alpha", true),
        (">0.0.0-0", "0.0.0-alpha", true),
        (">1.2.3-alpha.1", "1.2.3-alpha.2", true),
        (">1.2.3-alpha.1", "1.3.3-alpha.2", true),
        (">1.1", "4.1.0", true),
        (">1.1", "1.1.0", false),
        (">0", "0.0.0", false),
        (">0", "1.0.0", true),
        (">11", "11.1.0", true),
        (">11.1", "11.1.0", false),
        (">11.1", "11.1.1", true),
        (">11.1", "11.2.1", true),
        // Greater than or equal
        (">=11.1.3", "11.1.2", false),
        (">=11.1.2", "11.1.2", true),
        (">= 1.0, < 1.2", "1.1.5", true),
        (">= 2.1.0-a", "2.1.0-beta", true),
        (">= 2.1.0-a", "2.1.1-beta", true),
        (">= 2.0.0", "2.1.0-beta", true),
        (">= 2.1.0-a", "2.1.1", true),
        (">= 2.1.0-a", "2.1.0", true),
        (">=0", "0.0.1-alpha", true),
        (">=0.0", "0.0.1-alpha", true),
        (">=0-0", "0.0.1-alpha", true),
        (">=0.0-0", "0.0.1-alpha", true),
        (">=0", "0.0.0-alpha", false),
        (">=0-0", "0.0.0-alpha", true),
        (">=0.0.0-0", "0.0.0-alpha", true),
        (">=0.0.0-0", "1.2.3", true),
        (">=0.0.0-0", "3.4.5-beta.1", true),
        (">=11", "11.1.2", true),
        (">=11.1", "11.1.2", true),
        (">=11.1", "11.0.2", false),
        (">=1.1", "4.1.0", true),
        (">=1.1", "1.1.0", true),
        (">=1.1", "0.0.9", false),
        (">=0", "0.0.0", true),
        // Pessimistic
        ("~> 1.0", "2.0", false),
        ("~> 1.0", "1.1", true),
        ("~> 1.0", "1.2.3", true),
        ("~> 1.0.0", "1.2.3", false),
        ("~> 1.0.0", "1.0.7", true),
        ("~> 1.0.0", "1.1.0", false),
        ("~> 1.0.7", "1.0.4", false),
        ("~> 1.0.7", "1.0.7", true),
        ("~> 1.0.7", "1.0.8", true),
        ("~> 1.0.7", "1.0.7.5", true),
        ("~> 1.0.7", "1.0.6.99", false),
        ("~> 1.0.7", "1.0.8.0", true),
        ("~> 1.0.9.5", "1.0.9.5", true),
        ("~> 1.0.9.5", "1.0.9.4", false),
        ("~> 1.0.9.5", "1.0.9.6", true),
        ("~> 1.0.9.5", "1.0.9.5.0", true),
        ("~> 1.0.9.5", "1.0.9.5.1", true),
        ("~> 2.0", "2.1.0-beta", true),
        ("~> 2.1.0-a", "2.2.0", false),
        ("~> 2.1.0-a", "2.1.0", true),
        ("~> 2.1.0-a", "2.1.0-beta", true),
        ("~> 2.1.0-a", "2.2.0-alpha", true),
        // Tilde
        ("~1.2.3", "1.2.4", true),
        ("~1.2.3", "1.3.4", false),
        ("~1.2", "1.2.4", true),
        ("~1.2", "1.3.4", false),
        ("~1", "1.2.4", true),
        ("~1", "2.3.4", false),
        ("~0.2.3", "0.2.5", true),
        ("~0.2.3", "0.3.5", false),
        ("~1.2.3-beta.2", "1.2.3-beta.4", true),
        ("~1.2.3-beta.2", "1.2.4-beta.2", true),
        ("~1.2.3-beta.2", "1.3.4-beta.2", false),
        // Caret
        ("^1.2.3", "1.8.9", true),
        ("^1.2.3", "2.8.9", false),
        ("^1.2.3", "1.2.1", false),
        ("^1.1.0", "2.1.0", false),
        ("^1.2.0", "2.2.1", false),
        ("^1.2", "1.8.9", true),
        ("^1.2", "2.8.9", false),
        ("^1", "1.8.9", true),
        ("^1", "2.8.9", false),
        ("^0.2.3", "0.2.5", true),
        ("^0.2.3", "0.5.6", false),
        ("^0.2", "0.2.5", true),
        ("^0.2", "0.5.6", false),
        ("^0.0.3", "0.0.3", true),
        ("^0.0.3", "0.0.4", false),
        ("^0.0", "0.0.3", true),
        ("^0.0", "0.1.4", false),
        ("^0.0", "1.0.4", false),
        ("^0", "0.2.3", true),
        ("^0", "1.1.4", false),
        ("^1.2.0", "1.2.1-alpha.1", true),
        ("^1.2.0-alpha.0", "1.2.1-alpha.1", true),
        ("^1.2.0-alpha.0", "1.2.1-alpha.0", true),
        ("^1.2.0-alpha.2", "1.2.0-alpha.1", false),
        ("^0.2.3-beta.2", "0.2.3-beta.4", true),
        ("^0.2.3-beta.2", "0.2.4-beta.2", true),
        ("^0.2.3-beta.2", "0.3.4-beta.2", false),
        ("^0.2.3-beta.2", "0.2.3-beta.2", true),
        // More than 3 numbers
        ("< 1.0.0.1 || = 2.0.1.2.3", "2.0", false),
        ("< 1.0.0.1 || = 2.0.5.4.8", "2.0.5.4.8", true),
        ("> 1.0.0.0.1 < 1.0.0.1 || = 2.0.5.4.8", "1.0.0.0.9", true),
        // Leading zeroes
        (">1.2.3", "1.02.4", true),
        ("<1.3.09", "1.05.4", false),
        // Multiple constraints
        ("< 1.0 || = 2.0", "2.0", true),
        ("< 1.0 || = 2.0", "0.1", true),
        ("< 1.0 || = 2.0", "1.1", false),
        ("> 1.0, < 1.2", "1.1.5", true),
        ("> 1.0, < 1.2 || >3.0", "1.5", false),
        ("> 1.0 < 1.2 || >3.0", "1.5", false),
        ("> 1.0\t< 1.2 || >3.0", "1.1", true),
        ("> 1.0, < 1.2 || >3.0", "4.2", true),
        ("> 1.0 < 1.2 || >3.0, <4.0", "4.2", false),
        ("^0.2 || ^1", "1.8.0", true),
        ("^0.2, ^1", "1.8.0", false),
        // Build identifiers
        (">= 1.0.0, < 1.2.0+security-01", "1.0.0", true),
        (">= 1.0.0, < 1.2.0+security-01", "1.2.0", false),
        (">= 1.0.0, <= 1.2.0+security-01", "1.2.0", true),
        (">= 1.0.0, < 1.2.0+security-01", "1.3.0", false),
    ];
    for (constraint, version, want) in cases {
        assert_eq!(
            check(constraint, version, BuildMetadataOrder::Ignore),
            want,
            "{constraint:?} {version}"
        );
    }
}

#[test]
fn constraint_check_build_metadata_node_semver() {
    let cases = [
        ("= 1.2.3", "1.2.3+echo.1", false),
        ("= 1.2.3+echo.1", "1.2.3+echo.1", true),
        ("!= 1.2.3+echo.1", "1.2.3+echo.2", true),
        ("< 1.2.3+echo.1", "1.2.3", true),
        ("< 1.2.3+echo.2", "1.2.3+echo.1", true),
        ("<= 1.2.3+echo.1", "1.2.3+echo.1", true),
        ("> 1.2.3", "1.2.3+echo.1", true),
        (">= 1.2.3+echo.1", "1.2.3+echo.1", true),
        ("< 1.2.3-alpha+echo.2", "1.2.3-alpha+echo.1", true),
        (">= 1.2.3+echo.1, < 1.2.3+echo.3", "1.2.3+echo.2", true),
        (">= 1.2.3+echo.1, < 1.2.3+echo.3", "1.2.3+echo.3", false),
        ("~> 1.2.3+echo.2", "1.2.3+echo.1", false),
        ("~ 1.2.3+echo.2", "1.2.3+echo.1", false),
        ("^ 1.2.3+echo.2", "1.2.3+echo.1", false),
        ("~> 1+echo.1", "2.0.0", false),
        ("~ 1.2+echo.1", "1.3.0", false),
        ("< v0.22.0+echo.1", "v0.22.0", true),
        ("< v0.22.0+echo.2", "v0.22.0+echo.1", true),
        ("< v0.22.1", "v0.22.0+echo.2", true),
        ("< 1.2.3+echo.10", "1.2.3+echo.9", true),
        ("= 1.2.3+echo.1", "1.2.3+echo.01", true),
        ("< 1.2.3+alpha", "1.2.3+1", true),
        (
            "< 1.2.3+18446744073709551616",
            "1.2.3+18446744073709551615",
            true,
        ),
        ("< 1.2.3+echo.1", "1.2.3+echo", true),
        ("< 1.2.3+build.x", "1.2.3+build.7", true),
        ("< 1.2.3+echo.1", "1.2.3-alpha+echo.9", true),
        ("< 1.2.4", "1.2.3+echo.9", true),
    ];
    for (constraint, version, want) in cases {
        assert_eq!(
            check(constraint, version, BuildMetadataOrder::NodeSemver),
            want,
            "{constraint:?} {version}"
        );
    }
}

#[test]
fn build_metadata_order_is_opt_in() {
    assert!(check("= 1.2.3+echo.1", "1.2.3", BuildMetadataOrder::Ignore));
}
