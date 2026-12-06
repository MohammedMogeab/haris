//! Walking one image layer: a tar stream of files plus whiteout markers that delete files
//! of lower layers (`.wh.<name>`) or hide a whole directory's lower contents
//! (`.wh..wh..opq`).

use std::io::Read;

use crate::Error;

const OPAQUE: &str = ".wh..wh..opq";
const WHITEOUT: &str = ".wh.";

/// Directories never walked: version-control data and virtual file systems.
fn is_skipped_dir(path: &str) -> bool {
    matches!(path, "proc" | "sys" | "dev") || path.rsplit('/').next() == Some(".git")
}

/// Largest file handed to the callback; larger wanted files are an error.
pub const MAX_FILE: u64 = 1 << 30;

/// The deletions a layer makes in the layers below it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Whiteouts {
    /// Directories whose lower contents are hidden, with a trailing `/`.
    pub opaque_dirs: Vec<String>,
    /// Deleted files or directories.
    pub files: Vec<String>,
}

/// `path.Clean` without a leading `/`.
pub fn clean_path(name: &str) -> String {
    let absolute = name.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return if absolute { String::new() } else { ".".into() };
    }
    parts.join("/")
}

/// Walks a layer's tar stream. For each regular file for which `wanted` returns true
/// (given its path, relative and `/`-separated, and its permission bits), `on_file` gets its
/// path, permission bits and content.
pub fn walk(
    layer: impl Read,
    mut wanted: impl FnMut(&str, u32) -> bool,
    mut on_file: impl FnMut(&str, u32, Vec<u8>) -> Result<(), Error>,
) -> Result<Whiteouts, Error> {
    let mut out = Whiteouts::default();
    let mut skipped_dirs: Vec<String> = Vec::new();
    let mut archive = tar::Archive::new(layer);
    let entries = archive
        .entries()
        .map_err(|e| Error(format!("failed to extract the archive: {e}")))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| Error(format!("failed to extract the archive: {e}")))?;
        let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let file_path = clean_path(&raw);
        let (dir, name) = match file_path.rfind('/') {
            Some(i) => (&file_path[..=i], &file_path[i + 1..]),
            None => ("", file_path.as_str()),
        };
        if name == OPAQUE {
            out.opaque_dirs.push(dir.to_string());
            continue;
        }
        if let Some(deleted) = name.strip_prefix(WHITEOUT) {
            out.files.push(clean_path(&format!("{dir}{deleted}")));
            continue;
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            if is_skipped_dir(&file_path) {
                skipped_dirs.push(file_path);
            }
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        if skipped_dirs
            .iter()
            .any(|d| file_path == *d || file_path.starts_with(&format!("{d}/")))
        {
            continue;
        }
        let mode = entry.header().mode().unwrap_or(0);
        if !wanted(&file_path, mode) {
            continue;
        }
        let size = entry.size();
        if size > MAX_FILE {
            return Err(Error(format!("{file_path}: file too large ({size} bytes)")));
        }
        let mut content = Vec::with_capacity(size as usize);
        entry
            .read_to_end(&mut content)
            .map_err(|e| Error(format!("{file_path}: {e}")))?;
        on_file(&file_path, mode, content)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_like_go() {
        assert_eq!(clean_path("/etc/./os-release"), "etc/os-release");
        assert_eq!(clean_path("a/../b"), "b");
        assert_eq!(clean_path("../x"), "../x");
        assert_eq!(clean_path("/../x"), "x");
        assert_eq!(clean_path("./"), ".");
    }
}
