//! Scanning a container image saved to disk (`docker save` archive or OCI layout).
//!
//! Each layer is walked once; the files that identify the OS, the OS package databases
//! and `Cargo.lock` files are analyzed, and the per-file results are merged across layers
//! so that only what the final image contains is reported. Other lockfiles
//! (`package-lock.json`, `composer.lock`, ...) describe how an app was built rather than
//! what is installed, so they are not read in images.

use std::path::{Path, PathBuf};

use haris_analyzer::os::{self, Os};
use haris_artifact::apply::Merged;
use haris_artifact::{archive, layer};
use haris_types::Package;

use crate::discover::{Lockfile, LockfileKind};
use crate::scan::parse_content;

/// What was read from an image.
pub struct ImageContents {
    pub name: String,
    pub repo_tags: Vec<String>,
    pub layers: usize,
    pub os: Option<Os>,
    /// Package sources in the final image, in path order, with their packages.
    pub parsed: Vec<(Lockfile, Result<Vec<Package>, String>)>,
}

const DPKG_STATUS_DIR: &str = "var/lib/dpkg/status.d/";

/// The kind of package source at `path` inside an image, if it is one.
fn source_kind(path: &str) -> Option<LockfileKind> {
    if path == haris_analyzer::dpkg::STATUS_FILE {
        return Some(LockfileKind::Dpkg);
    }
    if let Some(name) = path.strip_prefix(DPKG_STATUS_DIR)
        && !name.is_empty()
        && !name.contains('/')
        && !name.ends_with(".md5sums")
    {
        return Some(LockfileKind::Dpkg);
    }
    if haris_analyzer::apk::INSTALLED_FILES.contains(&path) {
        return Some(LockfileKind::Apk);
    }
    if haris_analyzer::rpm::DATABASE_FILES.contains(&path) {
        return Some(LockfileKind::Rpm);
    }
    if path.rsplit('/').next() == Some("Cargo.lock") {
        return Some(LockfileKind::Cargo);
    }
    if is_installed_gemspec(path) {
        return Some(LockfileKind::GemSpec);
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    // Installed packages: what the image will run, unlike build lockfiles.
    if name == "package.json" {
        return Some(LockfileKind::NodePkg);
    }
    if is_python_package_file(path) {
        return Some(LockfileKind::PythonPkg);
    }
    if name == "installed.json" {
        return Some(LockfileKind::ComposerVendor);
    }
    // .NET manifests describe what is deployed, so they are read in images too.
    if let Some(
        kind @ (LockfileKind::NugetLock
        | LockfileKind::NugetConfig
        | LockfileKind::PackagesProps
        | LockfileKind::DotNetDeps
        | LockfileKind::JuliaManifest),
    ) = LockfileKind::from_file_name(name)
    {
        return Some(kind);
    }
    None
}

/// A Python package's metadata: `METADATA` in a `.dist-info` directory, or an egg's
/// `PKG-INFO` / `METADATA` (or a single-file `.egg-info`).
fn is_python_package_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    (name == "METADATA" && path.contains(".dist-info"))
        || [
            "EGG-INFO/PKG-INFO",
            ".egg-info",
            ".egg-info/PKG-INFO",
            ".egg-info/METADATA",
        ]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

/// `<anything>/specifications/<name>.gemspec`, where RubyGems records installed gems.
fn is_installed_gemspec(path: &str) -> bool {
    path.find("/specifications/").is_some_and(|i| {
        let rest = &path[i + "/specifications/".len()..];
        rest.len() > ".gemspec".len() && rest.ends_with(".gemspec")
    })
}

fn is_release_file(path: &str) -> bool {
    os::RELEASE_FILES.iter().any(|(p, _)| *p == path)
}

type Parsed = (LockfileKind, Vec<Package>);

/// Executables are checked for embedded Go and Rust dependency lists: `.exe` files and
/// files with an execute permission bit.
fn is_executable(path: &str, mode: u32) -> bool {
    path.ends_with(".exe") || mode & 0o111 != 0
}

/// Every kind of package source at `path` (an executable is tried as both binaries).
fn kinds(path: &str, mode: u32) -> Vec<LockfileKind> {
    let mut kinds: Vec<LockfileKind> = source_kind(path).into_iter().collect();
    if kinds.is_empty() && is_executable(path, mode) {
        kinds.extend([LockfileKind::GoBinary, LockfileKind::RustBinary]);
    }
    kinds
}

/// Merged results are keyed `<path>/type:<kind>`, so that deleting a path also deletes
/// the results found in it.
const TYPE_SEPARATOR: &str = "/type:";

/// Reads the image at `path` and analyzes its layers. Files that cannot be analyzed are
/// skipped, as are executables without dependency information.
pub fn analyze(path: &Path) -> Result<ImageContents, String> {
    let image = archive::open(path).map_err(|e| e.to_string())?;
    let mut merged: Merged<Parsed> = Merged::default();
    let mut found_os = Os::default();
    for i in 0..image.layer_count() {
        let reader = image
            .open_layer(i)
            .map_err(|e| format!("layer {}: {e}", i + 1))?;
        let mut results: Vec<(String, Parsed)> = Vec::new();
        let mut layer_os = Os::default();
        let whiteouts = layer::walk(
            reader,
            |p, mode| is_release_file(p) || !kinds(p, mode).is_empty(),
            |p, mode, content| {
                if let Some(found) = os::parse_release_file(p, &content) {
                    layer_os.merge(found);
                }
                for kind in kinds(p, mode) {
                    if let Ok(packages) = parse_content(kind, &content) {
                        let key = format!("{p}{TYPE_SEPARATOR}{}", kind.as_str());
                        results.push((key, (kind, packages)));
                    }
                }
                Ok(())
            },
        )
        .map_err(|e| format!("layer {}: {e}", i + 1))?;
        found_os.merge(layer_os);
        merged.apply(&whiteouts, results);
    }
    let parsed = merged
        .into_results()
        .into_iter()
        .map(|(key, (kind, packages))| {
            let p = key
                .rsplit_once(TYPE_SEPARATOR)
                .map_or(key.as_str(), |(p, _)| p);
            (
                Lockfile {
                    path: PathBuf::from(p),
                    kind,
                },
                Ok(packages),
            )
        })
        .collect();
    Ok(ImageContents {
        name: image.name.clone(),
        repo_tags: image.repo_tags.clone(),
        layers: image.layer_count(),
        os: (!found_os.family.is_empty()).then_some(found_os),
        parsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_sources_in_images() {
        assert_eq!(source_kind("var/lib/dpkg/status"), Some(LockfileKind::Dpkg));
        assert_eq!(
            source_kind("var/lib/dpkg/status.d/base"),
            Some(LockfileKind::Dpkg)
        );
        assert_eq!(source_kind("var/lib/dpkg/status.d/base.md5sums"), None);
        assert_eq!(source_kind("lib/apk/db/installed"), Some(LockfileKind::Apk));
        assert_eq!(
            source_kind("var/lib/rpm/rpmdb.sqlite"),
            Some(LockfileKind::Rpm)
        );
        assert_eq!(source_kind("app/Cargo.lock"), Some(LockfileKind::Cargo));
        assert_eq!(
            source_kind("usr/lib/ruby/gems/3.1.0/specifications/rack-2.2.3.gemspec"),
            Some(LockfileKind::GemSpec)
        );
        assert_eq!(source_kind("specifications/rack.gemspec"), None);
        assert_eq!(source_kind("app/Gemfile.lock"), None);
        assert_eq!(
            source_kind("app/MyApp.deps.json"),
            Some(LockfileKind::DotNetDeps)
        );
        assert_eq!(
            source_kind("src/packages.lock.json"),
            Some(LockfileKind::NugetLock)
        );
        // Lockfiles that describe a build, not an installation, are not read.
        assert_eq!(source_kind("app/package-lock.json"), None);
        assert_eq!(
            source_kind("app/node_modules/lodash/package.json"),
            Some(LockfileKind::NodePkg)
        );
        assert_eq!(
            source_kind("usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA"),
            Some(LockfileKind::PythonPkg)
        );
        assert_eq!(
            source_kind("usr/lib/python3/site-packages/six-1.16.0.egg-info/PKG-INFO"),
            Some(LockfileKind::PythonPkg)
        );
        assert_eq!(source_kind("srv/METADATA"), None);
        assert_eq!(
            source_kind("app/vendor/composer/installed.json"),
            Some(LockfileKind::ComposerVendor)
        );
        assert_eq!(source_kind("app/composer.lock"), None);
        assert!(is_release_file("etc/os-release"));
        assert!(!is_release_file("tmp/os-release"));
    }
}
