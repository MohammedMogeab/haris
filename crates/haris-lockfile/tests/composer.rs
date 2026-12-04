use haris_lockfile::Parser;
use haris_lockfile::php::composer::ComposerParser;
use haris_types::{Dependency, Location, Package};

fn pkg(name: &str, version: &str, licenses: &[&str], lines: (usize, usize), dev: bool) -> Package {
    Package {
        id: format!("{name}@{version}"),
        name: name.into(),
        version: version.into(),
        licenses: licenses.iter().map(|s| s.to_string()).collect(),
        locations: vec![Location {
            start_line: lines.0,
            end_line: lines.1,
        }],
        dev,
        ..Package::default()
    }
}

fn dep(id: &str, depends_on: &[&str]) -> Dependency {
    Dependency {
        id: id.into(),
        depends_on: depends_on.iter().map(|s| s.to_string()).collect(),
    }
}

fn parse(file: &str) -> haris_lockfile::ParseResult {
    let path = format!(
        "{}/tests/testdata/composer/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    ComposerParser::new().parse(&data).expect("parse")
}

#[test]
fn happy_path() {
    let got = parse("composer_happy.lock");

    let want_pkgs = vec![
        pkg("guzzlehttp/guzzle", "6.5.8", &["MIT"], (9, 123), false),
        pkg("guzzlehttp/promises", "1.5.2", &["MIT"], (124, 207), false),
        pkg("guzzlehttp/psr7", "1.9.0", &["MIT"], (208, 317), false),
        pkg("pear/log", "1.13.3", &["MIT"], (660, 719), true),
        pkg(
            "pear/pear_exception",
            "v1.0.2",
            &["BSD-2-Clause"],
            (720, 778),
            true,
        ),
        pkg("psr/http-message", "1.0.1", &["MIT"], (318, 370), false),
        pkg(
            "ralouphie/getallheaders",
            "3.0.3",
            &["MIT"],
            (371, 414),
            false,
        ),
        pkg(
            "symfony/polyfill-intl-idn",
            "v1.27.0",
            &["MIT"],
            (415, 501),
            false,
        ),
        pkg(
            "symfony/polyfill-intl-normalizer",
            "v1.27.0",
            &["MIT"],
            (502, 583),
            false,
        ),
        pkg(
            "symfony/polyfill-php72",
            "v1.27.0",
            &["MIT", "BSD-2-Clause"],
            (584, 657),
            false,
        ),
    ];
    let want_deps = vec![
        dep(
            "guzzlehttp/guzzle@6.5.8",
            &[
                "guzzlehttp/promises@1.5.2",
                "guzzlehttp/psr7@1.9.0",
                "symfony/polyfill-intl-idn@v1.27.0",
            ],
        ),
        dep(
            "guzzlehttp/psr7@1.9.0",
            &["psr/http-message@1.0.1", "ralouphie/getallheaders@3.0.3"],
        ),
        dep("pear/log@1.13.3", &["pear/pear_exception@v1.0.2"]),
        dep(
            "symfony/polyfill-intl-idn@v1.27.0",
            &[
                "symfony/polyfill-intl-normalizer@v1.27.0",
                "symfony/polyfill-php72@v1.27.0",
            ],
        ),
    ];

    assert_eq!(got.packages, want_pkgs);
    assert_eq!(got.dependencies, want_deps);
}

/// "extension/foo" starts with "ext" but is a regular package, not a PHP extension.
#[test]
fn package_name_starts_with_ext() {
    let got = parse("composer_ext_prefix.lock");

    assert_eq!(
        got.packages,
        vec![
            pkg("acme/app", "1.0.0", &["MIT"], (3, 12), false),
            pkg("extension/foo", "1.2.0", &["MIT"], (13, 17), false),
        ]
    );
    assert_eq!(
        got.dependencies,
        vec![dep("acme/app@1.0.0", &["extension/foo@1.2.0"])]
    );
}
