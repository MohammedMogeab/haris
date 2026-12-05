//! Lockfile in, affected packages out.

use haris_detect::compare::{Advisory, Comparer, NpmComparer};
use haris_lockfile::Parser;
use haris_lockfile::nodejs::npm::NpmParser;

#[test]
fn npm_lockfile_against_ms_redos_advisory() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../haris-lockfile/tests/testdata/npm/package-lock_v3.json"
    );
    let data = std::fs::read(path).expect("read fixture");
    let result = NpmParser::new().parse(&data).expect("parse");

    // CVE-2017-20162: ReDoS in `ms` before 2.0.0.
    let advisory = Advisory {
        vulnerable_versions: vec!["<2.0.0".into()],
        patched_versions: vec![">=2.0.0".into()],
        unaffected_versions: vec![],
    };
    let comparer = NpmComparer::new();
    let affected: Vec<(&str, &str, usize)> = result
        .packages
        .iter()
        .filter(|p| p.name == "ms" && comparer.is_vulnerable(&p.version, &advisory))
        .map(|p| {
            (
                p.id.as_str(),
                p.relationship.as_str(),
                p.locations[0].start_line,
            )
        })
        .collect();

    assert_eq!(
        affected,
        [("ms@1.0.0", "direct", 215), ("ms@0.7.2", "indirect", 96)]
    );
}
