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
        "Scanned 4 lockfiles and 52 packages. Found 5 vulnerable packages with 5 vulnerabilities."
    ));
    let expected_sections = [
        "api/Cargo.lock (cargo)",
        "ml/requirements.txt (pip)",
        "shop/composer.lock (composer)",
        "web/package-lock.json (npm)",
    ];
    for section in expected_sections {
        assert!(stdout.contains(section), "missing {section}:\n{stdout}");
    }
    // Lockfiles under node_modules and .venv are not scanned; withdrawn and non-matching
    // advisories are not reported.
    assert!(!stdout.contains("node_modules"));
    assert!(!stdout.contains(".venv"));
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
        // The advisory names the package "DJANGO": PyPI names are normalized.
        ("ml/requirements.txt", "Django@3.2.0", "HARIS-TEST-0007", 1),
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
    assert_eq!(v["packages"], 52);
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

/// Builds a database directory from the fixture advisories, without network access.
fn fixture_db(name: &str) -> PathBuf {
    let dir = temp_dir(name);
    let advisories = haris_cli::osv::load(&fixtures().join("advisories.json")).unwrap();
    for eco in haris_cli::db::ECOSYSTEMS {
        let list: Vec<_> = advisories
            .iter()
            .filter(|a| a.affected.iter().any(|x| x.ecosystem == *eco))
            .collect();
        std::fs::write(
            dir.join(format!("{eco}.json")),
            serde_json::to_vec(&list).unwrap(),
        )
        .unwrap();
    }
    dir
}

#[test]
fn scan_uses_the_local_database() {
    let db = fixture_db("db-scan");
    let project = fixtures().join("project");
    let out = haris(&["scan", &path_arg(&project), "--db-dir", &path_arg(&db)]);
    std::fs::remove_dir_all(&db).unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("Found 5 vulnerable packages"), "{stdout}");
}

#[test]
fn scan_reads_the_database_directory_from_the_environment() {
    let db = fixture_db("db-env");
    let project = fixtures().join("project");
    let out = Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(["scan", &path_arg(&project)])
        .env("HARIS_DB_DIR", &db)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&db).unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn scan_without_database_asks_for_an_update() {
    let empty = temp_dir("db-empty");
    let project = fixtures().join("project");
    let out = haris(&["scan", &path_arg(&project), "--db-dir", &path_arg(&empty)]);
    std::fs::remove_dir_all(&empty).unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("run `haris db update --for "), "{stderr}");
}

#[test]
fn db_status_on_an_empty_database() {
    let empty = temp_dir("db-status");
    let out = haris(&["db", "status", "--db-dir", &path_arg(&empty)]);
    std::fs::remove_dir_all(&empty).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout).unwrap().contains("Empty."));
}

#[test]
fn db_update_rejects_unknown_ecosystems_before_downloading() {
    let empty = temp_dir("db-bad-eco");
    let out = haris(&[
        "db",
        "update",
        "-e",
        "Hackage",
        "--db-dir",
        &path_arg(&empty),
    ]);
    std::fs::remove_dir_all(&empty).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("unsupported ecosystem: Hackage")
    );
}

fn scan_json(dir: &str) -> serde_json::Value {
    let root = fixtures().join(dir);
    let advisories = fixtures().join("os-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    serde_json::from_slice(&out.stdout).expect("valid JSON")
}

fn findings(v: &serde_json::Value) -> Vec<(String, String, String)> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["package"].as_str().unwrap().to_string(),
                f["version"].as_str().unwrap().to_string(),
                f["advisory"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn scans_installed_debian_packages() {
    let v = scan_json("rootfs-debian");
    assert_eq!(v["os"]["family"], "debian");
    assert_eq!(v["os"]["version"], "12.5");
    // Matched by source package (openssh, glibc) and Debian 12 only; the removed
    // package and the Debian 11 advisory are not reported.
    let want = [
        ("libc6", "2.36-9+deb12u4", "HARIS-TEST-0103"),
        ("openssh-client", "1:9.2p1-2+deb12u2", "HARIS-TEST-0101"),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect();
    assert_eq!(findings(&v), want);
}

#[test]
fn scans_installed_alpine_packages() {
    let v = scan_json("rootfs-alpine");
    assert_eq!(v["os"]["family"], "alpine");
    // busybox is newer than the fix and is not reported.
    assert_eq!(
        findings(&v),
        [(
            "musl".to_string(),
            "1.2.4-r2".to_string(),
            "HARIS-TEST-0104".to_string()
        )]
    );
}

fn scan_ubuntu(dir: &str) -> Vec<(String, String, String)> {
    let root = fixtures().join(dir);
    let advisories = fixtures().join("ubuntu-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    findings(&serde_json::from_slice(&out.stdout).unwrap())
}

#[test]
fn scans_installed_ubuntu_packages() {
    // Real advisories: 22.04 is affected by CVE-2023-38545 but already has the
    // CVE-2022-32221 fix (7.81.0-1ubuntu1.6).
    let got = scan_ubuntu("rootfs-ubuntu");
    let want = [
        ("curl", "7.81.0-1ubuntu1.13", "UBUNTU-CVE-2023-38545"),
        ("libcurl4", "7.81.0-1ubuntu1.13", "UBUNTU-CVE-2023-38545"),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn ubuntu_releases_without_standard_advisories_use_ubuntu_pro() {
    // 16.04 only has Ubuntu Pro (ESM) advisories.
    let got = scan_ubuntu("rootfs-ubuntu-esm");
    assert_eq!(got.len(), 2);
    assert!(
        got.iter()
            .all(|(_, v, id)| v == "7.47.0-1ubuntu2.19" && id == "UBUNTU-CVE-2022-32221")
    );
}

fn scan_rpm(dir: &str) -> (Option<i32>, serde_json::Value) {
    let root = fixtures().join(dir);
    let advisories = fixtures().join("rpm-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    (
        out.status.code(),
        serde_json::from_slice(&out.stdout).unwrap(),
    )
}

fn owned(rows: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
    rows.iter()
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect()
}

#[test]
fn scans_installed_rocky_packages() {
    // Real advisories: 7.76.1-40.el9_8.4 is older than the RLSA-2026:55439 fix
    // (40.el9_8.5) but newer than the RLSA-2026:1350 one (35.el9_7.3).
    let (code, report) = scan_rpm("rootfs-rocky");
    assert_eq!(code, Some(1));
    assert_eq!(report["os"]["family"], "rocky");
    assert_eq!(
        findings(&report),
        owned(&[("curl", "7.76.1-40.el9_8.4", "RLSA-2026:55439")])
    );
}

#[test]
fn red_hat_advisories_from_all_repositories_of_a_release_apply() {
    // The advisories list `Red Hat:enterprise_linux:9::baseos`.
    let (code, report) = scan_rpm("rootfs-rhel");
    assert_eq!(code, Some(1));
    assert_eq!(
        findings(&report),
        owned(&[
            ("curl", "7.76.1-40.el9_8.4", "RHSA-2026:55439"),
            ("libcurl", "7.76.1-40.el9_8.4", "RHSA-2026:55439"),
        ])
    );
}

#[test]
fn os_packages_without_advisories_are_reported_as_not_checked() {
    let (code, report) = scan_rpm("rootfs-amazon");
    assert_eq!(code, Some(0));
    assert_eq!(report["os"]["family"], "amazon");
    assert_eq!(report["packages"], 3);
    assert_eq!(
        report["unchecked"],
        serde_json::json!(["var/lib/rpm/rpmdb.sqlite"])
    );
}

#[test]
fn scans_go_modules_with_go_sum_for_old_go_versions() {
    // go 1.16: golang.org/x/text is only listed in go.sum. Real advisories.
    let root = fixtures().join("go-project");
    let advisories = fixtures().join("go-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        findings(&report),
        owned(&[
            ("golang.org/x/text", "v0.3.7", "GO-2022-1059"),
            ("google.golang.org/grpc", "v1.56.2", "GO-2023-2153"),
        ])
    );
}

#[test]
fn db_update_for_a_path_without_lockfiles_has_nothing_to_do() {
    let dir = std::env::temp_dir().join(format!("haris-cli-for-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("empty")).unwrap();
    let out = haris(&[
        "db",
        "update",
        "--for",
        &path_arg(&dir.join("empty")),
        "--db-dir",
        &path_arg(&dir.join("db")),
    ]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Nothing to update"), "{stdout}");
}

#[test]
fn db_update_for_and_ecosystem_are_exclusive() {
    let out = haris(&["db", "update", "--for", ".", "-e", "npm"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

#[test]
fn summary_counts_os_package_databases_separately() {
    let root = fixtures().join("rootfs-rocky");
    let advisories = fixtures().join("rpm-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("Scanned 1 OS package database and 3 packages."),
        "{stdout}"
    );
}

fn image_fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../haris-artifact/tests/testdata")
        .join(name)
}

fn scan_image(target: &str) -> (Option<i32>, serde_json::Value) {
    let advisories = fixtures().join("image-advisories.json");
    let out = haris(&[
        "image",
        target,
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {stderr}"));
    (out.status.code(), report)
}

fn image_findings(report: &serde_json::Value) -> Vec<(String, String, String)> {
    let mut rows: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["lockfile"].as_str().unwrap().to_string(),
                f["package"].as_str().unwrap().to_string(),
                f["advisory"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn scans_the_final_file_system_of_an_image() {
    for target in [
        path_arg(&image_fixture("debian-app.tar")),
        path_arg(&image_fixture("debian-app.tar.gz")),
        path_arg(&image_fixture("debian-app-oci")),
        format!("{}:1.0", path_arg(&image_fixture("debian-app-oci"))),
    ] {
        let (code, report) = scan_image(&target);
        assert_eq!(code, Some(1), "{target}");
        assert_eq!(report["os"]["family"], "debian", "{target}");
        assert_eq!(report["image"]["layers"], 3, "{target}");
        // The deleted app/ and hidden srv/old/ lockfiles are gone; curl is judged by the
        // upgraded version in the top layer, so the deb12u5 fix does not apply.
        assert_eq!(
            image_findings(&report),
            owned(&[
                ("opt/tool/Cargo.lock", "smallvec", "HARIS-TEST-0203"),
                ("srv/new/Cargo.lock", "smallvec", "HARIS-TEST-0203"),
                ("usr/bin/rtool", "serde", "HARIS-TEST-0209"),
                (
                    "usr/lib/node_modules/lodash/package.json",
                    "lodash",
                    "HARIS-TEST-0205",
                ),
                (
                    "usr/lib/python3/dist-packages/requests-2.25.0.dist-info/METADATA",
                    "requests",
                    "HARIS-TEST-0206",
                ),
                (
                    "usr/lib/ruby/gems/3.1.0/specifications/rack-2.2.3.gemspec",
                    "rack",
                    "HARIS-TEST-0204",
                ),
                ("usr/local/bin/app", "golang.org/x/net", "HARIS-TEST-0208"),
                ("var/lib/dpkg/status", "curl", "HARIS-TEST-0201"),
                ("var/lib/dpkg/status", "libcurl4", "HARIS-TEST-0201"),
                (
                    "var/www/vendor/composer/installed.json",
                    "guzzlehttp/psr7",
                    "HARIS-TEST-0207",
                ),
            ]),
            "{target}"
        );
    }
}

#[test]
fn image_report_shows_tags_and_layers() {
    let advisories = fixtures().join("image-advisories.json");
    let out = haris(&[
        "image",
        &path_arg(&image_fixture("debian-app.tar")),
        "--advisories",
        &path_arg(&advisories),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("(example/debian-app:1.0), 3 layers"),
        "{stdout}"
    );
}

#[test]
fn image_that_cannot_be_read_is_an_error() {
    let out = haris(&["image", &path_arg(&fixtures().join("advisories.json"))]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot read image"), "{stderr}");
}

#[test]
fn scans_gemfile_lock_with_rubygems_versions() {
    // Real advisory: rack 2.2.3 is in the 2.2 branch, fixed in the four-part 2.2.3.1.
    let root = fixtures().join("ruby-project");
    let advisories = fixtures().join("ruby-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        findings(&report),
        owned(&[("rack", "2.2.3", "GHSA-wq4h-7r42-5hrr")])
    );
    assert_eq!(
        report["findings"][0]["fixed"],
        serde_json::json!(["2.2.3.1"])
    );
}

#[test]
fn scans_nuget_lockfiles() {
    // Real advisory: Newtonsoft.Json before 13.0.1.
    let root = fixtures().join("dotnet-project");
    let advisories = fixtures().join("dotnet-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        findings(&report),
        owned(&[("Newtonsoft.Json", "12.0.3", "GHSA-5crp-9r3c-p9vr")])
    );
}

#[test]
fn scans_gradle_lockfiles_with_maven_versions() {
    // Real advisory: jackson-databind 2.13.4 is fixed in the four-part 2.13.4.2.
    let root = fixtures().join("gradle-project");
    let advisories = fixtures().join("maven-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        findings(&report),
        owned(&[(
            "com.fasterxml.jackson.core:jackson-databind",
            "2.13.4",
            "GHSA-jjjh-jjxp-wpff"
        )])
    );
    // junit is test-only.
    assert_eq!(report["findings"][0]["dev"], false);
}

#[test]
fn scans_dart_elixir_and_swift_and_reports_cocoapods_as_unchecked() {
    let root = fixtures().join("mobile-project");
    let advisories = fixtures().join("mobile-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        findings(&report),
        owned(&[
            // Grouped by file: Package.resolved, mix.lock, pubspec.lock.
            ("github.com/vapor/vapor", "4.70.0", "HARIS-TEST-0303"),
            ("plug", "1.14.0", "HARIS-TEST-0302"),
            ("http", "0.13.5", "HARIS-TEST-0301"),
        ])
    );
    assert_eq!(report["unchecked"], serde_json::json!(["Podfile.lock"]));
    let table = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
    ]);
    let stdout = String::from_utf8_lossy(&table.stdout);
    assert!(
        stdout.contains(
            "Not checked: Podfile.lock (no advisories are available for this ecosystem yet)"
        ),
        "{stdout}"
    );
}

#[test]
fn scans_julia_pylock_and_lists_conan_as_unchecked() {
    let root = fixtures().join("misc-project");
    let advisories = fixtures().join("misc-advisories.json");
    let out = haris(&[
        "scan",
        &path_arg(&root),
        "--advisories",
        &path_arg(&advisories),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // Julia's Project.toml does not reach "Unused", so it is not reported.
    assert_eq!(
        findings(&report),
        owned(&[
            ("HTTP", "1.5.0", "HARIS-TEST-0401"),
            ("jinja2", "3.1.2", "HARIS-TEST-0403"),
        ])
    );
    assert_eq!(report["unchecked"], serde_json::json!(["cpp/conan.lock"]));
}
