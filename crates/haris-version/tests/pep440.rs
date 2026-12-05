//! Reference cases for PEP 440 versions and specifiers. Generated from the reference test
//! tables; do not edit by hand.

use std::cmp::Ordering;

use haris_version::pep440::{Options, Specifiers, Version};

/// Valid versions in strictly increasing order.
const ORDERED: &[&str] = &[
    "1.0.dev456",
    "1.0a1",
    "1.0a2.dev456",
    "1.0a12.dev456",
    "1.0a12",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0b2-346",
    "1.0c1.dev456",
    "1.0c1",
    "1.0rc2",
    "1.0c3",
    "1.0",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.1.dev1",
    "1.2+123abc",
    "1.2+123abc456",
    "1.2+abc",
    "1.2+abc123",
    "1.2+abc123def",
    "1.2+1234.abc",
    "1.2+123456",
    "1.2.r32+123456",
    "1.2.rev33+123456",
    "1!1.0.dev456",
    "1!1.0a1",
    "1!1.0a2.dev456",
    "1!1.0a12.dev456",
    "1!1.0a12",
    "1!1.0b1.dev456",
    "1!1.0b2",
    "1!1.0b2.post345.dev456",
    "1!1.0b2.post345",
    "1!1.0b2-346",
    "1!1.0c1.dev456",
    "1!1.0c1",
    "1!1.0rc2",
    "1!1.0c3",
    "1!1.0",
    "1!1.0.post456.dev34",
    "1!1.0.post456",
    "1!1.1.dev1",
    "1!1.2+123abc",
    "1!1.2+123abc456",
    "1!1.2+abc",
    "1!1.2+abc123",
    "1!1.2+abc123def",
    "1!1.2+1234.abc",
    "1!1.2+123456",
    "1!1.2.r32+123456",
    "1!1.2.rev33+123456",
];

const INVALID: &[&str] = &[
    "french toast",
    "1.0+a+",
    "1.0++",
    "1.0+_foobar",
    "1.0+foo&asd",
    "1.0+1+1",
];

/// (input, normalized form)
const NORMALIZED: &[(&str, &str)] = &[
    ("1.0dev", "1.0.dev0"),
    ("1.0.dev", "1.0.dev0"),
    ("1.0dev1", "1.0.dev1"),
    ("1.0-dev", "1.0.dev0"),
    ("1.0-dev1", "1.0.dev1"),
    ("1.0DEV", "1.0.dev0"),
    ("1.0.DEV", "1.0.dev0"),
    ("1.0DEV1", "1.0.dev1"),
    ("1.0DEV", "1.0.dev0"),
    ("1.0.DEV1", "1.0.dev1"),
    ("1.0-DEV", "1.0.dev0"),
    ("1.0-DEV1", "1.0.dev1"),
    ("1.0a", "1.0a0"),
    ("1.0.a", "1.0a0"),
    ("1.0.a1", "1.0a1"),
    ("1.0-a", "1.0a0"),
    ("1.0-a1", "1.0a1"),
    ("1.0alpha", "1.0a0"),
    ("1.0.alpha", "1.0a0"),
    ("1.0.alpha1", "1.0a1"),
    ("1.0-alpha", "1.0a0"),
    ("1.0-alpha1", "1.0a1"),
    ("1.0A", "1.0a0"),
    ("1.0.A", "1.0a0"),
    ("1.0.A1", "1.0a1"),
    ("1.0-A", "1.0a0"),
    ("1.0-A1", "1.0a1"),
    ("1.0ALPHA", "1.0a0"),
    ("1.0.ALPHA", "1.0a0"),
    ("1.0.ALPHA1", "1.0a1"),
    ("1.0-ALPHA", "1.0a0"),
    ("1.0-ALPHA1", "1.0a1"),
    ("1.0b", "1.0b0"),
    ("1.0.b", "1.0b0"),
    ("1.0.b1", "1.0b1"),
    ("1.0-b", "1.0b0"),
    ("1.0-b1", "1.0b1"),
    ("1.0beta", "1.0b0"),
    ("1.0.beta", "1.0b0"),
    ("1.0.beta1", "1.0b1"),
    ("1.0-beta", "1.0b0"),
    ("1.0-beta1", "1.0b1"),
    ("1.0B", "1.0b0"),
    ("1.0.B", "1.0b0"),
    ("1.0.B1", "1.0b1"),
    ("1.0-B", "1.0b0"),
    ("1.0-B1", "1.0b1"),
    ("1.0BETA", "1.0b0"),
    ("1.0.BETA", "1.0b0"),
    ("1.0.BETA1", "1.0b1"),
    ("1.0-BETA", "1.0b0"),
    ("1.0-BETA1", "1.0b1"),
    ("1.0c", "1.0rc0"),
    ("1.0.c", "1.0rc0"),
    ("1.0.c1", "1.0rc1"),
    ("1.0-c", "1.0rc0"),
    ("1.0-c1", "1.0rc1"),
    ("1.0rc", "1.0rc0"),
    ("1.0.rc", "1.0rc0"),
    ("1.0.rc1", "1.0rc1"),
    ("1.0-rc", "1.0rc0"),
    ("1.0-rc1", "1.0rc1"),
    ("1.0C", "1.0rc0"),
    ("1.0.C", "1.0rc0"),
    ("1.0.C1", "1.0rc1"),
    ("1.0-C", "1.0rc0"),
    ("1.0-C1", "1.0rc1"),
    ("1.0RC", "1.0rc0"),
    ("1.0.RC", "1.0rc0"),
    ("1.0.RC1", "1.0rc1"),
    ("1.0-RC", "1.0rc0"),
    ("1.0-RC1", "1.0rc1"),
    ("1.0post", "1.0.post0"),
    ("1.0.post", "1.0.post0"),
    ("1.0post1", "1.0.post1"),
    ("1.0post", "1.0.post0"),
    ("1.0-post", "1.0.post0"),
    ("1.0-post1", "1.0.post1"),
    ("1.0POST", "1.0.post0"),
    ("1.0.POST", "1.0.post0"),
    ("1.0POST1", "1.0.post1"),
    ("1.0POST", "1.0.post0"),
    ("1.0r", "1.0.post0"),
    ("1.0rev", "1.0.post0"),
    ("1.0.POST1", "1.0.post1"),
    ("1.0.r1", "1.0.post1"),
    ("1.0.rev1", "1.0.post1"),
    ("1.0-POST", "1.0.post0"),
    ("1.0-POST1", "1.0.post1"),
    ("1.0-5", "1.0.post5"),
    ("1.0-r5", "1.0.post5"),
    ("1.0-rev5", "1.0.post5"),
    ("1.0+AbC", "1.0+abc"),
    ("1.01", "1.1"),
    ("1.0a05", "1.0a5"),
    ("1.0b07", "1.0b7"),
    ("1.0c056", "1.0rc56"),
    ("1.0rc09", "1.0rc9"),
    ("1.0.post000", "1.0.post0"),
    ("1.1.dev09000", "1.1.dev9000"),
    ("00!1.2", "1.2"),
    ("0100!0.0", "100!0.0"),
    ("v1.0", "1.0"),
    ("   v1.0\t\n", "1.0"),
];

/// (specifier, is an error)
const PARSE: &[(&str, bool)] = &[
    ("~=2.0", false),
    ("==2.1.*", false),
    ("==2.1.0.3", false),
    ("!=2.2.*", false),
    ("!=2.2.0.5", false),
    ("<=5", false),
    (">=7.9a1", false),
    ("<1.0.dev1", false),
    (">2.0.post1", false),
    ("2.0", false),
    ("=>2.0", true),
    ("==", true),
    ("~=1.0+5", true),
    (">=1.0+deadbeef", true),
    ("<=1.0+abc123", true),
    (">1.0+watwat", true),
    ("<1.0+1.0", true),
    ("~=1.0.*", true),
    (">=1.0.*", true),
    ("<=1.0.*", true),
    (">1.0.*", true),
    ("<1.0.*", true),
    ("==1.0.*+5", true),
    ("!=1.0.*+deadbeef", true),
    ("==1.0+5.*", true),
    ("!=1.0+deadbeef.*", true),
    ("==1.0.*.5", true),
    ("~=1", true),
    ("==1.0.dev1.*", true),
    ("!=1.0.dev1.*", true),
];

/// (version, specifier, satisfied)
const CHECK: &[(&str, &str, bool)] = &[
    ("2.0", "==2", true),
    ("2.0", "==2.0", true),
    ("2.0", "==2.0.0", true),
    ("2.0+deadbeef", "==2", true),
    ("2.0+deadbeef", "==2.0", true),
    ("2.0+deadbeef", "==2.0.0", true),
    ("2.0+deadbeef", "==2+deadbeef", true),
    ("2.0+deadbeef", "==2.0+deadbeef", true),
    ("2.0+deadbeef", "==2.0.0+deadbeef", true),
    ("2.0+deadbeef.0", "==2.0.0+deadbeef.00", true),
    ("2.dev1", "==2.*", true),
    ("2a1", "==2.*", true),
    ("2a1.post1", "==2.*", true),
    ("2b1", "==2.*", true),
    ("2b1.dev1", "==2.*", true),
    ("2c1", "==2.*", true),
    ("2c1.post1.dev1", "==2.*", true),
    ("2rc1", "==2.*", true),
    ("2", "==2.*", true),
    ("2.0", "==2.*", true),
    ("2.0.0", "==2.*", true),
    ("2.0.post1", "==2.0.post1.*", true),
    ("2.0.post1.dev1", "==2.0.post1.*", true),
    ("2.1+local.version", "==2.1.*", true),
    ("2.1", "!=2", true),
    ("2.1", "!=2.0", true),
    ("2.0.1", "!=2", true),
    ("2.0.1", "!=2.0", true),
    ("2.0.1", "!=2.0.0", true),
    ("2.0", "!=2.0+deadbeef", true),
    ("2.0", "!=3.*", true),
    ("2.1", "!=2.0.*", true),
    ("2.0", ">=2", true),
    ("2.0", ">=2.0", true),
    ("2.0", ">=2.0.0", true),
    ("2.0.post1", ">=2", true),
    ("2.0.post1.dev1", ">=2", true),
    ("3", ">=2", true),
    ("2.0", "<=2", true),
    ("2.0", "<=2.0", true),
    ("2.0", "<=2.0.0", true),
    ("2.0.dev1", "<=2", true),
    ("2.0a1", "<=2", true),
    ("2.0a1.dev1", "<=2", true),
    ("2.0b1", "<=2", true),
    ("2.0b1.post1", "<=2", true),
    ("2.0c1", "<=2", true),
    ("2.0c1.post1.dev1", "<=2", true),
    ("2.0rc1", "<=2", true),
    ("1", "<=2", true),
    ("3", ">2", true),
    ("2.1", ">2.0", true),
    ("2.0.1", ">2", true),
    ("2.1.post1", ">2", true),
    ("2.1+local.version", ">2", true),
    ("1", "<2", true),
    ("2.0", "<2.1", true),
    ("2.0.dev0", "<2.1", true),
    ("1", "~=1.0", true),
    ("1.0.1", "~=1.0", true),
    ("1.1", "~=1.0", true),
    ("1.9999999", "~=1.0", true),
    ("2!1.0", "~=2!1.0", true),
    ("2!1.0", "==2!1.*", true),
    ("2!1.0", "==2!1.0", true),
    ("2!1.0", "!=1.0", true),
    ("1.0", "!=2!1.0", true),
    ("1.0", "<=2!0.1", true),
    ("2!1.0", ">=2.0", true),
    ("1.0", "<2!0.1", true),
    ("2!1.0", ">2.0", true),
    ("2.0.5", ">2.0dev", true),
    ("2.1", "==2", false),
    ("2.1", "==2.0", false),
    ("2.1", "==2.0.0", false),
    ("2.0", "==2.0+deadbeef", false),
    ("2.0", "==3.*", false),
    ("2.1", "==2.0.*", false),
    ("2.0", "!=2", false),
    ("2.0", "!=2.0", false),
    ("2.0", "!=2.0.0", false),
    ("2.0+deadbeef", "!=2", false),
    ("2.0+deadbeef", "!=2.0", false),
    ("2.0+deadbeef", "!=2.0.0", false),
    ("2.0+deadbeef", "!=2+deadbeef", false),
    ("2.0+deadbeef", "!=2.0+deadbeef", false),
    ("2.0+deadbeef", "!=2.0.0+deadbeef", false),
    ("2.0+deadbeef.0", "!=2.0.0+deadbeef.00", false),
    ("2.dev1", "!=2.*", false),
    ("2a1", "!=2.*", false),
    ("2a1.post1", "!=2.*", false),
    ("2b1", "!=2.*", false),
    ("2b1.dev1", "!=2.*", false),
    ("2c1", "!=2.*", false),
    ("2c1.post1.dev1", "!=2.*", false),
    ("2rc1", "!=2.*", false),
    ("2", "!=2.*", false),
    ("2.0", "!=2.*", false),
    ("2.0.0", "!=2.*", false),
    ("2.0.post1", "!=2.0.post1.*", false),
    ("2.0.post1.dev1", "!=2.0.post1.*", false),
    ("2.0.dev1", ">=2", false),
    ("2.0a1", ">=2", false),
    ("2.0a1.dev1", ">=2", false),
    ("2.0b1", ">=2", false),
    ("2.0b1.post1", ">=2", false),
    ("2.0c1", ">=2", false),
    ("2.0c1.post1.dev1", ">=2", false),
    ("2.0rc1", ">=2", false),
    ("1", ">=2", false),
    ("2.0.post1", "<=2", false),
    ("2.0.post1.dev1", "<=2", false),
    ("3", "<=2", false),
    ("1", ">2", false),
    ("2.0.dev1", ">2", false),
    ("2.0a1", ">2", false),
    ("2.0a1.post1", ">2", false),
    ("2.0b1", ">2", false),
    ("2.0b1.dev1", ">2", false),
    ("2.0c1", ">2", false),
    ("2.0c1.post1.dev1", ">2", false),
    ("2.0rc1", ">2", false),
    ("2.0", ">2", false),
    ("2.0.post1", ">2", false),
    ("2.0.post1.dev1", ">2", false),
    ("2.0+local.version", ">2", false),
    ("2.0.dev1", "<2", false),
    ("2.0a1", "<2", false),
    ("2.0a1.post1", "<2", false),
    ("2.0b1", "<2", false),
    ("2.0b2.dev1", "<2", false),
    ("2.0c1", "<2", false),
    ("2.0c1.post1.dev1", "<2", false),
    ("2.0rc1", "<2", false),
    ("2.0", "<2", false),
    ("2.post1", "<2", false),
    ("2.post1.dev1", "<2", false),
    ("3", "<2", false),
    ("2.0", "~=1.0", false),
    ("1.1.0", "~=1.0.0", false),
    ("1.1.post1", "~=1.0.0", false),
    ("1.0", "~=2!1.0", false),
    ("2!1.0", "~=1.0", false),
    ("2!1.0", "==1.0", false),
    ("1.0", "==2!1.0", false),
    ("2!1.0", "==1.*", false),
    ("1.0", "==2!1.*", false),
    ("2!1.0", "!=2!1.0", false),
    ("1.0.0+local", "==1.0.0", true),
    ("1.0.0+local", "!=1.0.0", false),
    ("1.0.0+local", "<=1.0.0", true),
    ("1.0.0+local", ">=1.0.0", true),
    ("1.0.0+local", "<1.0.0", false),
    ("1.0.0+local", ">1.0.0", false),
    ("1.0", ">= 1.0, != 1.3.4.*, < 2.0", true),
    ("1.0", "~= 0.9, >= 1.0, != 1.3.4.*, < 2.0", false),
    ("0.9", "~= 0.9, != 1.3.4.*, < 2.0", true),
    ("2.0", ">= 1.0, != 1.3.4.*, < 2.0", false),
    ("1.3.4", ">= 1.0, != 1.3.4.*, < 2.0", false),
    ("1.0", "~= 0.9, >= 1.0, != 1.3.4.*, < 2.0 || ==1.0", true),
    ("1.0", "~= 0.9, >= 1.0, != 1.3.4.*, < 2.0 || !=1.0", false),
    ("2.0", "2", true),
    ("2.0", "2.0", true),
    ("2.0", "2.0.0", true),
    ("2.1", "2", false),
    ("2.1", "2.0", false),
    ("2.1", "2.0.0", false),
    ("2.0", "2.0+deadbeef", false),
    ("2.0", "=2", true),
    ("2.0", "=2.0", true),
    ("2.0", "=2.0.0", true),
    ("2.1", "=2", false),
    ("2.1", "=2.0", false),
    ("2.1", "=2.0.0", false),
    ("2.0", "=2.0+deadbeef", false),
    ("2.0", "*", true),
    ("1.0", ">= 1.0 != 1.3.4.* < 2.0", true),
    ("1.0", "~= 0.9 >= 1.0 != 1.3.4.* < 2.0", false),
    ("0.9", "~= 0.9 != 1.3.4.* < 2.0", true),
    ("2.0", ">= 1.0 != 1.3.4.* < 2.0", false),
    ("1.3.4", ">= 1.0 != 1.3.4.* < 2.0", false),
];

/// (version, specifier, satisfied) with pre-releases included.
const CHECK_PRE_RELEASE: &[(&str, &str, bool)] = &[
    ("1.3.4", "< 2.0", true),
    ("2.0a1", "<2", true),
    ("2.1a1", "<2", false),
];

/// (name, version, specifier, satisfied) with local specifiers allowed.
const CHECK_LOCAL: &[(&str, &str, &str, bool)] = &[
    (
        "gte with matching local",
        "3.2.25+local.1",
        ">= 3.2.25+local.1",
        true,
    ),
    (
        "gte with higher local",
        "3.2.25+local.2",
        ">= 3.2.25+local.1",
        true,
    ),
    (
        "gte with lower local",
        "3.2.25+local.0",
        ">= 3.2.25+local.1",
        false,
    ),
    (
        "gte with higher release",
        "3.2.26+local.1",
        ">= 3.2.25+local.1",
        true,
    ),
    (
        "gte with lower release",
        "3.2.24+local.1",
        ">= 3.2.25+local.1",
        false,
    ),
    (
        "lte with matching local",
        "3.2.25+local.1",
        "<= 3.2.25+local.1",
        true,
    ),
    (
        "lte with higher local",
        "3.2.25+local.2",
        "<= 3.2.25+local.1",
        false,
    ),
    (
        "lte with lower local",
        "3.2.25+local.0",
        "<= 3.2.25+local.1",
        true,
    ),
    (
        "gt with matching local",
        "3.2.25+local.1",
        "> 3.2.25+local.1",
        false,
    ),
    (
        "gt with higher local",
        "3.2.25+local.2",
        "> 3.2.25+local.1",
        true,
    ),
    (
        "gt with lower local",
        "3.2.25+local.0",
        "> 3.2.25+local.1",
        false,
    ),
    (
        "lt with matching local",
        "3.2.25+local.1",
        "< 3.2.25+local.1",
        false,
    ),
    (
        "lt with higher local",
        "3.2.25+local.2",
        "< 3.2.25+local.1",
        false,
    ),
    (
        "lt with lower local",
        "3.2.25+local.0",
        "< 3.2.25+local.1",
        true,
    ),
    (
        "range with local in bounds",
        "3.2.25+local.1",
        ">= 3.2.25+local.1, < 4.0.0",
        true,
    ),
    (
        "range with local higher",
        "3.2.25+local.5",
        ">= 3.2.25+local.1, < 4.0.0",
        true,
    ),
    (
        "range with local lower",
        "3.2.25+local.0",
        ">= 3.2.25+local.1, < 4.0.0",
        false,
    ),
    (
        "range with release higher",
        "3.3.0+local.1",
        ">= 3.2.25+local.1, < 4.0.0",
        true,
    ),
    (
        "range with release too high",
        "4.0.0+local.1",
        ">= 3.2.25+local.1, < 4.0.0",
        false,
    ),
    (
        "compatible with local",
        "1.5.0+local.1",
        "~= 1.4+local.1",
        true,
    ),
    (
        "compatible with local lower",
        "1.3.0+local.1",
        "~= 1.4+local.1",
        false,
    ),
    (
        "no local version against local spec",
        "3.2.25",
        ">= 3.2.25+local.1",
        false,
    ),
    (
        "no local version higher release",
        "3.2.26",
        ">= 3.2.25+local.1",
        true,
    ),
    (
        "eq local vs no local in spec",
        "2.0.0+local",
        "== 2.0.0",
        false,
    ),
    (
        "eq no local vs local in spec",
        "2.0.0",
        "== 2.0.0+local",
        false,
    ),
    ("eq matching local", "2.0.0+local", "== 2.0.0+local", true),
    (
        "eq different local",
        "2.0.0+local.1",
        "== 2.0.0+local.2",
        false,
    ),
    ("eq no local both sides", "2.0.0", "== 2.0.0", true),
    (
        "ne local vs no local in spec",
        "2.0.0+local",
        "!= 2.0.0",
        true,
    ),
    (
        "ne no local vs local in spec",
        "2.0.0",
        "!= 2.0.0+local",
        true,
    ),
    ("ne matching local", "2.0.0+local", "!= 2.0.0+local", false),
    (
        "ne different local",
        "2.0.0+local.1",
        "!= 2.0.0+local.2",
        true,
    ),
];

/// (name, specifier, is an error) with local specifiers allowed.
const PARSE_LOCAL: &[(&str, &str, bool)] = &[
    ("gte with local", ">= 1.0+local", false),
    ("lte with local", "<= 1.0+local", false),
    ("gt with local", "> 1.0+local", false),
    ("lt with local", "< 1.0+local", false),
    ("compatible with local", "~= 1.0+local", false),
    ("eq with local", "== 1.0+local", false),
    ("ne with local", "!= 1.0+local", false),
];

fn v(s: &str) -> Version {
    Version::parse(s).unwrap_or_else(|e| panic!("parse {s}: {e}"))
}

#[test]
fn parses_valid_and_rejects_invalid() {
    for s in ORDERED {
        assert!(Version::parse(s).is_ok(), "{s}");
    }
    for s in INVALID {
        assert!(Version::parse(s).is_err(), "{s}");
    }
}

#[test]
fn normalizes() {
    for (input, want) in NORMALIZED {
        assert_eq!(v(input).to_string(), *want, "{input}");
    }
}

#[test]
fn orders_every_pair() {
    for (i, a) in ORDERED.iter().enumerate() {
        for (j, b) in ORDERED.iter().enumerate() {
            assert_eq!(v(a).compare(&v(b)), i.cmp(&j), "{a} vs {b}");
        }
    }
    assert_eq!(v("1.0").compare(&v("1.0.0")), Ordering::Equal);
}

#[test]
fn parses_specifiers() {
    for &(spec, want_err) in PARSE {
        assert_eq!(Specifiers::parse(spec).is_err(), want_err, "{spec:?}");
    }
    let local = Options {
        allow_local_specifier: true,
        ..Options::default()
    };
    for &(name, spec, want_err) in PARSE_LOCAL {
        assert_eq!(
            Specifiers::parse_with(spec, local).is_err(),
            want_err,
            "{name}"
        );
    }
}

fn check(version: &str, spec: &str, options: Options) -> bool {
    Specifiers::parse_with(spec, options)
        .unwrap_or_else(|e| panic!("specifier {spec:?}: {e}"))
        .check(&v(version))
}

#[test]
fn checks_specifiers() {
    for &(version, spec, want) in CHECK {
        assert_eq!(
            check(version, spec, Options::default()),
            want,
            "{version} {spec:?}"
        );
    }
}

#[test]
fn checks_specifiers_with_pre_releases() {
    let opts = Options {
        include_pre_release: true,
        ..Options::default()
    };
    for &(version, spec, want) in CHECK_PRE_RELEASE {
        assert_eq!(check(version, spec, opts), want, "{version} {spec:?}");
    }
}

#[test]
fn checks_local_specifiers() {
    let opts = Options {
        allow_local_specifier: true,
        ..Options::default()
    };
    for &(name, version, spec, want) in CHECK_LOCAL {
        assert_eq!(
            check(version, spec, opts),
            want,
            "{name}: {version} {spec:?}"
        );
    }
}
