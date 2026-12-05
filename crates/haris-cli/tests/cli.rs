//! Runs the `haris` binary against the fixture project.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn haris(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(args)
        .output()
        .expect("run haris")
}

fn path_arg(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("haris-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn table_report_and_exit_code_1_when_vulnerable() {
    let project = fixtures().join("project");
    let advisories = fixtures().join("advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&project),
        "--advisories",
        &path_arg(&advisories),
    ]);
    let stdout = String::from_utf8(out.stdout).unwrap();

    assert_eq!(out.status.code(), Some(1), "stdout:\n{stdout}");
    assert!(stdout.starts_with(
        "Scanned 3 lockfiles and 50 packages. Found 4 vulnerable packages with 4 vulnerabilities."
    ));
    let expected_sections = [
        "api/Cargo.lock (cargo)",
        "shop/composer.lock (composer)",
        "web/package-lock.json (npm)",
    ];
    for section in expected_sections {
        assert!(stdout.contains(section), "missing {section}:\n{stdout}");
    }
    // The lockfile under node_modules is not scanned; withdrawn and non-matching
    // advisories are not reported.
    assert!(!stdout.contains("node_modules"));
    assert!(!stdout.contains("HARIS-TEST-0004"));
    assert!(!stdout.contains("HARIS-TEST-0005"));
    // Advisories that alias each other are reported once, with both IDs.
    assert!(
        stdout.contains("HARIS-TEST-0001, HARIS-TEST-0006"),
        "{stdout}"
    );
}

#[test]
fn json_report_lists_each_finding() {
    let project = fixtures().join("project");
    let advisories = fixtures().join("advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&project),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");

    let found: Vec<(String, String, String, u64)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["lockfile"].as_str().unwrap().to_string(),
                format!(
                    "{}@{}",
                    f["package"].as_str().unwrap(),
                    f["version"].as_str().unwrap()
                ),
                f["advisory"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect();
    let want = [
        ("api/Cargo.lock", "regex@1.7.3", "HARIS-TEST-0002", 44),
        (
            "shop/composer.lock",
            "guzzlehttp/psr7@1.9.0",
            "HARIS-TEST-0003",
            208,
        ),
        ("web/package-lock.json", "ms@0.7.2", "HARIS-TEST-0001", 96),
        ("web/package-lock.json", "ms@1.0.0", "HARIS-TEST-0001", 215),
    ];
    let want: Vec<(String, String, String, u64)> = want
        .iter()
        .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), *d))
        .collect();
    assert_eq!(found, want);
    assert_eq!(v["packages"], 50);
    assert_eq!(v["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn exit_code_0_when_nothing_is_affected() {
    let dir = temp_dir("clean");
    let advisories = dir.join("none.json");
    std::fs::write(&advisories, "[]").unwrap();
    let project = fixtures().join("project");
    let out = haris(&[
        "scan",
        &path_arg(&project),
        "--advisories",
        &path_arg(&advisories),
    ]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("Found 0 vulnerable packages")
    );
}

#[test]
fn exit_code_2_on_unreadable_advisories() {
    let project = fixtures().join("project");
    let missing = fixtures().join("does-not-exist.json");
    let out = haris(&[
        "scan",
        &path_arg(&project),
        "--advisories",
        &path_arg(&missing),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("cannot read advisories")
    );
}

#[test]
fn exit_code_2_on_a_broken_lockfile() {
    let dir = temp_dir("broken");
    std::fs::write(dir.join("package-lock.json"), "{ not json").unwrap();
    let advisories = fixtures().join("advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&dir),
        "--advisories",
        &path_arg(&advisories),
    ]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("error: package-lock.json")
    );
}

#[test]
fn scans_a_single_lockfile() {
    let file = fixtures().join("project/api/Cargo.lock");
    let advisories = fixtures().join("advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&file),
        "--advisories",
        &path_arg(&advisories),
    ]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout.starts_with("Scanned 1 lockfile and 9 packages."),
        "{stdout}"
    );
    assert!(stdout.contains("regex"));
}

#[test]
fn exit_code_2_on_an_unsupported_file_name() {
    let file = fixtures().join("advisories.json");
    let out = haris(&["scan", &path_arg(&file), "--advisories", &path_arg(&file)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("not a supported lockfile name")
    );
}
