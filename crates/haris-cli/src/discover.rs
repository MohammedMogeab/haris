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
    Pip,
    Pipenv,
    Poetry,
    Uv,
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
            "requirements.txt" => LockfileKind::Pip,
            "Pipfile.lock" => LockfileKind::Pipenv,
            "poetry.lock" => LockfileKind::Poetry,
            "uv.lock" => LockfileKind::Uv,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            LockfileKind::Composer => "composer",
            LockfileKind::Cargo => "cargo",
            LockfileKind::Npm => "npm",
            LockfileKind::Yarn => "yarn",
            LockfileKind::Pnpm => "pnpm",
            LockfileKind::Pip => "pip",
            LockfileKind::Pipenv => "pipenv",
            LockfileKind::Poetry => "poetry",
            LockfileKind::Uv => "uv",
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
                if !SKIP_DIRS.iter().any(|s| name == *s) {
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
