mod golden;

use haris_lockfile::dart::PubParser;
use haris_lockfile::hex::MixLockParser;
use haris_lockfile::swift::{CocoaPodsParser, SwiftParser};

#[test]
fn pub_reference_files() {
    // The reference lists packages in map order.
    golden::check_all_with("pub", &PubParser::new(), ".golden.json", true);
}

#[test]
fn swift_reference_files() {
    golden::check_all("swift_pm", &SwiftParser::new());
}

#[test]
fn cocoapods_reference_files() {
    golden::check_all("cocoapods", &CocoaPodsParser::new());
}

#[test]
fn mix_reference_files() {
    golden::check_all("mix", &MixLockParser::new());
}
