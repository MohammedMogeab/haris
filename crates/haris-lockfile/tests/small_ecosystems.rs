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

#[test]
fn conan_reference_files() {
    // Version 1 lockfiles list nodes in map order.
    golden::check_all_with(
        "conan",
        &haris_lockfile::conan::ConanParser::new(),
        ".golden.json",
        true,
    );
}

#[test]
fn julia_reference_files() {
    golden::check_all("julia", &haris_lockfile::julia::JuliaManifestParser::new());
}

#[test]
fn pylock_reference_files() {
    golden::check_all(
        "pylock",
        &haris_lockfile::python::pylock::PylockParser::new(),
    );
}

#[test]
fn julia_projects_keep_reachable_packages() {
    use haris_lockfile::Parser;
    use serde::Deserialize;

    #[derive(Deserialize, Debug, PartialEq)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        #[serde(rename = "ID")]
        id: String,
        name: String,
        version: String,
        relationship: String,
        dev: bool,
    }
    let base =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/julia_project");
    for project in ["dep_ext_v1.9", "happy", "no_deps_v1.6", "shadowed_dep_v1.9"] {
        let dir = base.join(project);
        let manifest = std::fs::read(dir.join("Manifest.toml")).unwrap();
        let result = haris_lockfile::julia::JuliaManifestParser::new()
            .parse(&manifest)
            .unwrap();
        let project_toml = std::fs::read(dir.join("Project.toml")).unwrap();
        let got: Vec<Row> = haris_lockfile::julia::apply_project(&result, &project_toml)
            .unwrap()
            .into_iter()
            .map(|p| Row {
                id: p.id,
                name: p.name,
                version: p.version,
                relationship: p.relationship.to_string(),
                dev: p.dev,
            })
            .collect();
        let want: Vec<Row> =
            serde_json::from_slice(&std::fs::read(dir.join("analyzed.golden.json")).unwrap())
                .unwrap();
        assert_eq!(got, want, "{project}");
    }
}
