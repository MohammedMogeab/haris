// Derived from Trivy (https://github.com/aquasecurity/trivy),
// pkg/dependency/parser/rust/cargo/parse_test.go and its testdata.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

use haris_lockfile::rust::cargo::CargoParser;
use haris_lockfile::{ParseResult, Parser};
use haris_types::{Dependency, Location, Package, sort_dependencies, sort_packages};

fn pkg(name: &str, version: &str, lines: (usize, usize)) -> Package {
    Package {
        id: format!("{name}@{version}"),
        name: name.into(),
        version: version.into(),
        locations: vec![Location { start_line: lines.0, end_line: lines.1 }],
        ..Package::default()
    }
}

fn dep(id: &str, depends_on: &[&str]) -> Dependency {
    Dependency { id: id.into(), depends_on: depends_on.iter().map(|s| s.to_string()).collect() }
}

fn parse(file: &str) -> Result<ParseResult, haris_lockfile::Error> {
    let path = format!("{}/tests/testdata/cargo/{file}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    CargoParser::new().parse(&data)
}

fn assert_parsed(file: &str, mut want_pkgs: Vec<Package>, mut want_deps: Vec<Dependency>) {
    let got = parse(file).expect("parse");
    sort_packages(&mut want_pkgs);
    sort_dependencies(&mut want_deps);
    assert_eq!(got.packages, want_pkgs, "packages in {file}");
    assert_eq!(got.dependencies, want_deps, "dependencies in {file}");
}

fn normal_deps() -> Vec<Dependency> {
    vec![
        dep("normal@0.1.0", &["libc@0.2.54"]),
        dep("typemap@0.3.3", &["unsafe-any@0.4.2"]),
        dep("url@1.7.2", &["idna@0.1.5", "matches@0.1.8", "percent-encoding@1.0.1"]),
    ]
}

#[test]
fn cargo_normal() {
    assert_parsed(
        "cargo_normal.lock",
        vec![
            pkg("normal", "0.1.0", (8, 13)),
            pkg("libc", "0.2.54", (3, 6)),
            pkg("typemap", "0.3.3", (20, 26)),
            pkg("url", "1.7.2", (43, 51)),
            pkg("unsafe-any", "0.4.2", (15, 18)),
            pkg("matches", "0.1.8", (33, 36)),
            pkg("idna", "0.1.5", (28, 31)),
            pkg("percent-encoding", "1.0.1", (38, 41)),
        ],
        normal_deps(),
    );
}

#[test]
fn cargo_mixed() {
    assert_parsed(
        "cargo_mixed.lock",
        vec![
            pkg("normal", "0.1.0", (17, 22)),
            pkg("libc", "0.2.54", (3, 6)),
            pkg("typemap", "0.3.3", (55, 61)),
            pkg("url", "1.7.2", (26, 34)),
            pkg("unsafe-any", "0.4.2", (9, 12)),
            pkg("matches", "0.1.8", (41, 44)),
            pkg("idna", "0.1.5", (36, 39)),
            pkg("percent-encoding", "1.0.1", (46, 49)),
        ],
        normal_deps(),
    );
}

#[test]
fn cargo_v3() {
    assert_parsed(
        "cargo_v3.lock",
        vec![
            pkg("aho-corasick", "0.7.20", (5, 12)),
            pkg("app", "0.1.0", (14, 21)),
            pkg("libc", "0.2.140", (23, 27)),
            pkg("memchr", "1.0.2", (29, 36)),
            pkg("memchr", "2.5.0", (38, 42)),
            pkg("regex", "1.7.3", (44, 53)),
            pkg("regex-syntax", "0.5.6", (55, 62)),
            pkg("regex-syntax", "0.6.29", (64, 68)),
            pkg("ucd-util", "0.1.10", (70, 74)),
        ],
        vec![
            dep("aho-corasick@0.7.20", &["memchr@2.5.0"]),
            dep("app@0.1.0", &["memchr@1.0.2", "regex-syntax@0.5.6", "regex@1.7.3"]),
            dep("memchr@1.0.2", &["libc@0.2.140"]),
            dep("regex@1.7.3", &["aho-corasick@0.7.20", "memchr@2.5.0", "regex-syntax@0.6.29"]),
            dep("regex-syntax@0.5.6", &["ucd-util@0.1.10"]),
        ],
    );
}

#[test]
fn cargo_invalid() {
    assert!(parse("cargo_invalid.lock").is_err());
}
