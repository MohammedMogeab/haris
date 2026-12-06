mod golden;

use haris_lockfile::java::{gradle::GradleLockParser, sbt::SbtLockParser};

#[test]
fn gradle_reference_files() {
    golden::check_all("gradle", &GradleLockParser::new());
}

#[test]
fn sbt_reference_files() {
    golden::check_all("sbt", &SbtLockParser::new());
}
