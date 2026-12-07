//! Language analyzers: steps that refine lockfile results with other project files, such as
//! the `package.json` next to a `yarn.lock`.

use std::path::{Path, PathBuf};

use haris_lockfile::glob::path_match;

pub mod cargo;
pub mod composer;
pub mod python;
pub mod yarn;

/// `path.Join` for `/`-separated relative paths, cleaned.
pub(crate) fn join(dir: &str, name: &str) -> String {
    let joined = if dir.is_empty() || dir == "." {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    };
    clean(&joined)
}

/// `path.Clean` for relative paths.
pub(crate) fn clean(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

fn has_meta(p: &str) -> bool {
    p.contains(['\\', '*', '?', '['])
}

/// The file system path of a relative path under `root`.
pub(crate) fn on_disk(root: &Path, rel: &str) -> PathBuf {
    if rel == "." {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

/// Go's `fs.Glob` over the directory tree at `root`; `pattern` and results are relative.
pub(crate) fn glob(root: &Path, pattern: &str) -> Result<Vec<String>, String> {
    glob_depth(root, pattern, 0)
}

fn glob_depth(root: &Path, pattern: &str, depth: usize) -> Result<Vec<String>, String> {
    if depth > 10_000 {
        return Err("syntax error in pattern".into());
    }
    path_match(pattern, "").map_err(|_| "syntax error in pattern".to_string())?;
    if !has_meta(pattern) {
        // Paths leaving the root are not valid file system paths.
        if pattern.split('/').any(|s| s == "..") || pattern.starts_with('/') {
            return Ok(Vec::new());
        }
        return Ok(if on_disk(root, pattern).exists() {
            vec![pattern.to_string()]
        } else {
            Vec::new()
        });
    }
    let (dir, file) = match pattern.rfind('/') {
        Some(i) => (&pattern[..=i], &pattern[i + 1..]),
        None => ("", pattern),
    };
    let dir = if dir.is_empty() {
        ".".to_string()
    } else {
        dir[..dir.len() - 1].to_string()
    };
    if !has_meta(&dir) {
        return glob_in(root, &dir, file, Vec::new());
    }
    if dir == pattern {
        return Err("syntax error in pattern".into());
    }
    let mut matches = Vec::new();
    for d in glob_depth(root, &dir, depth + 1)? {
        matches = glob_in(root, &d, file, matches)?;
    }
    Ok(matches)
}

fn glob_in(
    root: &Path,
    dir: &str,
    pattern: &str,
    mut matches: Vec<String>,
) -> Result<Vec<String>, String> {
    let Ok(entries) = std::fs::read_dir(on_disk(root, dir)) else {
        return Ok(matches);
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        if path_match(pattern, &n).map_err(|_| "syntax error in pattern".to_string())? {
            matches.push(join(dir, &n));
        }
    }
    Ok(matches)
}

/// Relative paths of files named `name` under `start` (a file or directory), in lexical
/// walk order.
pub(crate) fn find_files(root: &Path, start: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let path = on_disk(root, start);
    if path.is_file() {
        if start.rsplit('/').next() == Some(name) {
            out.push(start.to_string());
        }
        return out;
    }
    let Ok(entries) = std::fs::read_dir(&path) else {
        return out;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        out.extend(find_files(root, &join(start, &n), name));
    }
    out
}
