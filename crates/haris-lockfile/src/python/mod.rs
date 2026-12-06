//! Python ecosystem parsers.

use std::sync::LazyLock;

use regex::Regex;

pub mod packaging;
pub mod pip;
pub mod pipenv;
pub mod poetry;
pub mod pylock;
pub mod pyproject;
pub mod uv;

static NAME_SEPARATORS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[-_.]+").expect("valid regex"));

/// Normalizes a package name as PEP 503 describes: runs of `.`, `-` and `_` become one
/// `-`, and (when `lowercase`) the name is lowercased.
/// See <https://peps.python.org/pep-0503/#normalized-names>
pub fn normalize_pkg_name(name: &str, lowercase: bool) -> String {
    let name = NAME_SEPARATORS.replace_all(name, "-");
    if lowercase {
        name.to_lowercase()
    } else {
        name.into_owned()
    }
}

/// Lines split on `\n`, each without a trailing `\r`. A final newline adds no empty line.
pub(crate) fn scan_lines(text: &str) -> Vec<&str> {
    let mut v: Vec<&str> = text.split('\n').collect();
    if v.last() == Some(&"") {
        v.pop();
    }
    v.into_iter()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(
            normalize_pkg_name("Flask_SQLAlchemy", true),
            "flask-sqlalchemy"
        );
        assert_eq!(normalize_pkg_name("zope.interface", true), "zope-interface");
        assert_eq!(normalize_pkg_name("a-_.b", false), "a-b");
        assert_eq!(normalize_pkg_name("Django", false), "Django");
    }

    #[test]
    fn splits_lines() {
        assert_eq!(scan_lines("a\r\nb\n\nc\n"), ["a", "b", "", "c"]);
        assert!(scan_lines("").is_empty());
    }
}
