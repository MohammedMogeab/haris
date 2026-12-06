mod golden;

use haris_lockfile::dotnet::{
    core_deps::CoreDepsParser, nuget_config::NugetConfigParser, nuget_lock::NugetLockParser,
    packages_props::PackagesPropsParser,
};

#[test]
fn nuget_lock_reference_files() {
    // The reference output lists dependencies in no fixed order.
    golden::check_all_with("nuget_lock", &NugetLockParser::new(), ".golden.json", true);
}

#[test]
fn nuget_config_reference_files() {
    golden::check_all("nuget_config", &NugetConfigParser::new());
}

#[test]
fn packages_props_reference_files() {
    golden::check_all("nuget_packagesprops", &PackagesPropsParser::new());
}

#[test]
fn deps_json_reference_files() {
    golden::check_all("dotnet_core_deps", &CoreDepsParser::new());
}
