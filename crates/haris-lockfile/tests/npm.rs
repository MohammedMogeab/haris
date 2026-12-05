mod golden;

use haris_lockfile::nodejs::npm::NpmParser;

#[test]
fn npm_reference_files() {
    golden::check_all("npm", &NpmParser::new());
}

#[test]
fn npm_edge_cases() {
    golden::check_all("npm/edge", &NpmParser::new());
}
