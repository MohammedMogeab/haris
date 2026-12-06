mod golden;

use haris_lockfile::ruby::{bundler::BundlerParser, gemspec::GemspecParser};

#[test]
fn bundler_reference_files() {
    golden::check_all("bundler", &BundlerParser::new());
}

#[test]
fn gemspec_reference_files() {
    golden::check_all("gemspec", &GemspecParser::new());
}
