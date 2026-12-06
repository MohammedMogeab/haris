//! Merging per-layer results into the view of the final image file system.
//!
//! Layers are applied bottom first. A layer's whiteouts and opaque directories remove
//! results of lower layers, then its own results are added, replacing any lower result
//! for the same path.

use std::collections::BTreeMap;

use crate::layer::Whiteouts;

/// Results by file path, as seen from the top of the layers applied so far.
#[derive(Debug, Clone)]
pub struct Merged<T> {
    by_path: BTreeMap<String, T>,
}

impl<T> Default for Merged<T> {
    fn default() -> Self {
        Merged {
            by_path: BTreeMap::new(),
        }
    }
}

impl<T> Merged<T> {
    /// Removes `path` and everything below it.
    fn delete(&mut self, path: &str) {
        // Deleting the empty path matches nothing, as in the reference implementation.
        if path.is_empty() {
            return;
        }
        let prefix = format!("{path}/");
        self.by_path
            .retain(|p, _| p != path && !p.starts_with(&prefix));
    }

    /// Applies the next layer up.
    pub fn apply(&mut self, whiteouts: &Whiteouts, results: impl IntoIterator<Item = (String, T)>) {
        for dir in &whiteouts.opaque_dirs {
            self.delete(dir.trim_end_matches('/'));
        }
        for file in &whiteouts.files {
            self.delete(file);
        }
        self.by_path.extend(results);
    }

    /// The merged results in path order.
    pub fn into_results(self) -> Vec<(String, T)> {
        self.by_path.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wh(opaque: &[&str], files: &[&str]) -> Whiteouts {
        Whiteouts {
            opaque_dirs: opaque.iter().map(|s| s.to_string()).collect(),
            files: files.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn results(items: &[(&str, u32)]) -> Vec<(String, u32)> {
        items.iter().map(|(p, v)| (p.to_string(), *v)).collect()
    }

    #[test]
    fn later_layers_override_and_delete() {
        let mut m = Merged::default();
        m.apply(
            &wh(&[], &[]),
            results(&[
                ("app/Cargo.lock", 1),
                ("var/lib/dpkg/status", 1),
                ("srv/a/Cargo.lock", 1),
            ]),
        );
        // Layer 2: replaces dpkg status, deletes app/, hides srv/ contents.
        m.apply(
            &wh(&["srv/"], &["app"]),
            results(&[("var/lib/dpkg/status", 2), ("srv/b/Cargo.lock", 2)]),
        );
        assert_eq!(
            m.into_results(),
            results(&[("srv/b/Cargo.lock", 2), ("var/lib/dpkg/status", 2)])
        );
    }

    #[test]
    fn deleting_a_file_keeps_siblings_with_the_same_prefix() {
        let mut m = Merged::default();
        m.apply(
            &wh(&[], &[]),
            results(&[("a/b", 1), ("a/bc", 1), ("a/b/c", 1)]),
        );
        m.apply(&wh(&[], &["a/b"]), Vec::new());
        assert_eq!(m.into_results(), results(&[("a/bc", 1)]));
    }

    #[test]
    fn whiteouts_apply_only_to_lower_layers() {
        let mut m = Merged::default();
        m.apply(&wh(&[], &[]), results(&[("x/f", 1)]));
        m.apply(&wh(&["x/"], &[]), results(&[("x/f", 2)]));
        assert_eq!(m.into_results(), results(&[("x/f", 2)]));
    }
}
