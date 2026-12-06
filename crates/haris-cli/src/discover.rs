//! Finds supported lockfiles under a directory.

use std::fmt;
use std::path::{Path, PathBuf};

/// A lockfile format the scanner understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LockfileKind {
    Composer,
    Cargo,
    Npm,
    Yarn,
    Pnpm,
    Bun,
    Pip,
    Pipenv,
    Poetry,
    Uv,
    GoMod,
    Bundler,
    NugetLock,
    /// `gradle.lockfile` (and `*gradle.lockfile`).
    GradleLock,
    SbtLock,
    PubLock,
    SwiftResolved,
    PodfileLock,
    MixLock,
    ConanLock,
    /// Julia's `Manifest.toml` (with `Project.toml` next to it when present).
    JuliaManifest,
    Pylock,
    NugetConfig,
    /// `Directory.Packages.props` and other `*packages.props` files.
    PackagesProps,
    /// A built .NET application's `*.deps.json`.
    DotNetDeps,
    /// An installed npm package's `package.json` (read in images only).
    NodePkg,
    /// An installed Python package's `METADATA` or `PKG-INFO` (read in images only).
    PythonPkg,
    /// Composer's `vendor/composer/installed.json` (read in images only).
    ComposerVendor,
    /// A Go executable's embedded module list (read in images only).
    GoBinary,
    /// A Rust executable built with `cargo auditable` (read in images only).
    RustBinary,
    /// An installed gem's specification (read in images only).
    GemSpec,
    /// The dpkg status database of a Debian or Ubuntu file system.
    Dpkg,
    /// The apk installed database of an Alpine file system.
    Apk,
    /// The rpm database of a Red Hat style file system.
    Rpm,
}

impl LockfileKind {
    /// The kind for a file name, if supported.
    pub fn from_file_name(name: &str) -> Option<LockfileKind> {
        Some(match name {
            "composer.lock" => LockfileKind::Composer,
            "Cargo.lock" => LockfileKind::Cargo,
            "package-lock.json" => LockfileKind::Npm,
            "yarn.lock" => LockfileKind::Yarn,
            "pnpm-lock.yaml" => LockfileKind::Pnpm,
            "bun.lock" => LockfileKind::Bun,
            "requirements.txt" => LockfileKind::Pip,
            "Pipfile.lock" => LockfileKind::Pipenv,
            "poetry.lock" => LockfileKind::Poetry,
            "uv.lock" => LockfileKind::Uv,
            "go.mod" => LockfileKind::GoMod,
            "Gemfile.lock" => LockfileKind::Bundler,
            "packages.lock.json" => LockfileKind::NugetLock,
            "build.sbt.lock" => LockfileKind::SbtLock,
            "pubspec.lock" => LockfileKind::PubLock,
            "Package.resolved" => LockfileKind::SwiftResolved,
            "Podfile.lock" => LockfileKind::PodfileLock,
            "mix.lock" => LockfileKind::MixLock,
            "conan.lock" => LockfileKind::ConanLock,
            "Manifest.toml" => LockfileKind::JuliaManifest,
            "pylock.toml" => LockfileKind::Pylock,
            n if n
                .strip_prefix("pylock.")
                .and_then(|r| r.strip_suffix(".toml"))
                .is_some_and(|id| !id.is_empty() && !id.contains('.')) =>
            {
                LockfileKind::Pylock
            }
            n if n.ends_with("gradle.lockfile") => LockfileKind::GradleLock,
            "packages.config" => LockfileKind::NugetConfig,
            n if n.to_lowercase().ends_with("packages.props") => LockfileKind::PackagesProps,
            n if n.ends_with(".deps.json") => LockfileKind::DotNetDeps,
            _ => return None,
        })
    }

    /// Whether this is an installed-package database of an OS rather than a lockfile.
    pub const fn is_os_database(self) -> bool {
        matches!(
            self,
            LockfileKind::Dpkg | LockfileKind::Apk | LockfileKind::Rpm
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            LockfileKind::Composer => "composer",
            LockfileKind::Cargo => "cargo",
            LockfileKind::Npm => "npm",
            LockfileKind::Yarn => "yarn",
            LockfileKind::Pnpm => "pnpm",
            LockfileKind::Bun => "bun",
            LockfileKind::Pip => "pip",
            LockfileKind::Pipenv => "pipenv",
            LockfileKind::Poetry => "poetry",
            LockfileKind::Uv => "uv",
            LockfileKind::GoMod => "gomod",
            LockfileKind::Bundler => "bundler",
            LockfileKind::NugetLock | LockfileKind::NugetConfig => "nuget",
            LockfileKind::GradleLock => "gradle",
            LockfileKind::SbtLock => "sbt",
            LockfileKind::PubLock => "pub",
            LockfileKind::SwiftResolved => "swift",
            LockfileKind::PodfileLock => "cocoapods",
            LockfileKind::MixLock => "hex",
            LockfileKind::ConanLock => "conan",
            LockfileKind::JuliaManifest => "julia",
            LockfileKind::Pylock => "pylock",
            LockfileKind::PackagesProps => "packages-props",
            LockfileKind::DotNetDeps => "dotnet-core",
            LockfileKind::GemSpec => "gemspec",
            LockfileKind::NodePkg => "node-pkg",
            LockfileKind::PythonPkg => "python-pkg",
            LockfileKind::ComposerVendor => "composer-vendor",
            LockfileKind::GoBinary => "gobinary",
            LockfileKind::RustBinary => "rustbinary",
            LockfileKind::Dpkg => "dpkg",
            LockfileKind::Apk => "apk",
            LockfileKind::Rpm => "rpm",
        }
    }
}

impl fmt::Display for LockfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A lockfile found on disk.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lockfile {
    pub path: PathBuf,
    pub kind: LockfileKind,
}

/// Directories never searched: installed dependencies, virtual environments, build
/// output and VCS metadata.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".git",
    ".hg",
    ".svn",
];

/// Directories skipped only directly under the scan root, for scanning `/`:
/// kernel and runtime pseudo file systems.
const ROOT_SKIP_DIRS: &[&str] = &["proc", "sys", "dev", "run"];

/// Finds lockfiles under `root` (or `root` itself if it is a lockfile), sorted by path.
/// Symbolic links are not followed.
pub fn find_lockfiles(root: &Path) -> std::io::Result<Vec<Lockfile>> {
    let meta = std::fs::symlink_metadata(root)?;
    let mut out = Vec::new();
    if meta.is_file() {
        if let Some(kind) = file_kind(root) {
            out.push(Lockfile {
                path: root.to_path_buf(),
                kind,
            });
        }
        return Ok(out);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();
            if file_type.is_dir() {
                let name = entry.file_name();
                let pseudo = dir == root && ROOT_SKIP_DIRS.iter().any(|s| name == *s);
                if !pseudo && !SKIP_DIRS.iter().any(|s| name == *s) {
                    stack.push(path);
                }
            } else if file_type.is_file()
                && let Some(kind) = file_kind(&path)
            {
                out.push(Lockfile { path, kind });
            }
        }
    }
    out.sort();
    Ok(out)
}

fn file_kind(path: &Path) -> Option<LockfileKind> {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(LockfileKind::from_file_name)
}

/// The installed-package databases of the OS file system rooted at `root`
/// (`var/lib/dpkg/status` and `var/lib/dpkg/status.d/*`, `lib/apk/db/installed`,
/// `var/lib/rpm/rpmdb.sqlite` and the other rpm database locations).
pub fn find_os_databases(root: &Path) -> Vec<Lockfile> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    let status = root.join(haris_analyzer::dpkg::STATUS_FILE);
    if status.is_file() {
        out.push(Lockfile {
            path: status,
            kind: LockfileKind::Dpkg,
        });
    }
    if let Ok(entries) = std::fs::read_dir(root.join(haris_analyzer::dpkg::STATUS_DIR)) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_none_or(|e| e != "md5sums"))
            .collect();
        files.sort();
        out.extend(files.into_iter().map(|path| Lockfile {
            path,
            kind: LockfileKind::Dpkg,
        }));
    }
    if let Some(installed) = haris_analyzer::apk::INSTALLED_FILES
        .iter()
        .map(|p| root.join(p))
        .find(|p| p.is_file())
    {
        out.push(Lockfile {
            path: installed,
            kind: LockfileKind::Apk,
        });
    }
    out.extend(
        haris_analyzer::rpm::DATABASE_FILES
            .iter()
            .map(|p| root.join(p))
            .filter(|p| p.is_file())
            .map(|path| Lockfile {
                path,
                kind: LockfileKind::Rpm,
            }),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_lockfiles_and_skips_dependency_dirs() {
        let dir = std::env::temp_dir().join(format!("haris-discover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for p in [
            "app/composer.lock",
            "app/package-lock.json",
            "app/node_modules/x/package-lock.json",
            "api/Cargo.lock",
            "api/target/Cargo.lock",
            "web/pnpm-lock.yaml",
            "web/notes.txt",
        ] {
            let path = dir.join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "").unwrap();
        }
        let found: Vec<(String, LockfileKind)> = find_lockfiles(&dir)
            .unwrap()
            .into_iter()
            .map(|l| {
                let rel = l.path.strip_prefix(&dir).unwrap();
                (rel.to_string_lossy().replace('\\', "/"), l.kind)
            })
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            found,
            [
                ("api/Cargo.lock".to_string(), LockfileKind::Cargo),
                ("app/composer.lock".to_string(), LockfileKind::Composer),
                ("app/package-lock.json".to_string(), LockfileKind::Npm),
                ("web/pnpm-lock.yaml".to_string(), LockfileKind::Pnpm),
            ]
        );
    }

    #[test]
    fn single_file_root() {
        let dir = std::env::temp_dir().join(format!("haris-single-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("yarn.lock");
        std::fs::write(&file, "").unwrap();
        let found = find_lockfiles(&file).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            found,
            [Lockfile {
                path: file,
                kind: LockfileKind::Yarn
            }]
        );
    }
}
