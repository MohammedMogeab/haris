mod golden;

use haris_lockfile::python::{
    pip::PipParser, pipenv::PipenvParser, poetry::PoetryParser, uv::UvParser,
};

#[test]
fn pip_reference_files() {
    golden::check_all("pip", &PipParser::new());
}

#[test]
fn pip_minimum_version_reference_files() {
    golden::check_all_with(
        "pip",
        &PipParser::with_min_version(),
        ".min.golden.json",
        false,
    );
}

#[test]
fn pipenv_reference_files() {
    // The reference output lists packages in no fixed order.
    golden::check_all_with("pipenv", &PipenvParser::new(), ".golden.json", true);
}

#[test]
fn poetry_reference_files() {
    golden::check_all("poetry", &PoetryParser::new());
}

#[test]
fn uv_reference_files() {
    golden::check_all("uv", &UvParser::new());
}

#[test]
fn installed_package_metadata_reference_files() {
    golden::check_all(
        "packaging",
        &haris_lockfile::python::packaging::PackagingParser::new(),
    );
}
