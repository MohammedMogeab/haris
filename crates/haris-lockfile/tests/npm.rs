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

#[test]
fn installed_package_json_reference_files() {
    golden::check_all(
        "node_pkg",
        &haris_lockfile::nodejs::packagejson::InstalledPackageParser::new(),
    );
}

#[test]
fn bun_reference_files() {
    golden::check_all("bun", &haris_lockfile::nodejs::bun::BunParser::new());
}
