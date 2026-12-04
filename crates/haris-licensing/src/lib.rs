//! Licence string splitting and normalisation.
//!
//! Port of Trivy: pkg/licensing (normalize.go). Only `SplitLicenses` is ported so far.
//! Upstream commit: 4670659 (aquasecurity/trivy, Apache-2.0). See crates/NOTICE.
//
// Derived from Trivy (https://github.com/aquasecurity/trivy), pkg/licensing/normalize.go.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

use std::sync::LazyLock;

use regex::Regex;

/// Prefix for a licence given as full text rather than a name.
pub const LICENSE_TEXT_PREFIX: &str = "text://";
/// Prefix for a licence given as a file reference.
pub const LICENSE_FILE_PREFIX: &str = "file://";
/// Prefix for a licence that matched no known name.
pub const CUSTOM_LICENSE_PREFIX: &str = "CUSTOM License";

/// Splits on "or"/"and" (with spaces or underscores, optional leading comma) or on commas.
static LICENSE_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(,?[_ ]+(?:or|and)[_ ]+)|(,[ ]*)").expect("valid regex"));

/// Typical keywords for licence texts.
const LICENSE_TEXT_KEYWORDS: &[&str] = &[
    "http://",
    "https://",
    "(c)",
    "as-is",
    ";",
    "hereby",
    "permission to use",
    "permission is",
    "use in source",
    "use, copy, modify",
    "using",
];

/// Licences that the split logic cannot separate correctly.
/// Key: first word after an "or"/"and" separator. Value: the full licence name.
fn python_license_exception(first_word: &str) -> Option<&'static str> {
    match first_word {
        "lesser" => Some("GNU Library or Lesser General Public License (LGPL)"),
        "distribution" => Some("Common Development and Distribution License 1.0 (CDDL-1.0)"),
        "disclaimer" => Some("Historical Permission Notice and Disclaimer (HPND)"),
        _ => None,
    }
}

fn is_license_text(lower: &str) -> bool {
    LICENSE_TEXT_KEYWORDS.iter().any(|k| lower.contains(k))
}

/// Splits a licence expression into separate licences, without interpreting "and"/"or".
///
/// Examples:
/// - `GPL-1+,GPL-2` → `["GPL-1+", "GPL-2"]`
/// - `GPL-1+ or Artistic or Artistic-dist` → `["GPL-1+", "Artistic", "Artistic-dist"]`
/// - `LGPLv3+_or_GPLv2+` → `["LGPLv3+", "GPLv2+"]`
/// - `Apache License,Version 2.0` → `["Apache License, Version 2.0"]`
///
/// A string that looks like licence text is returned whole, prefixed with
/// [`LICENSE_TEXT_PREFIX`].
pub fn split_licenses(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    if is_license_text(&s.to_lowercase()) {
        return vec![format!("{LICENSE_TEXT_PREFIX}{s}")];
    }

    let mut licenses: Vec<String> = Vec::new();
    for maybe in LICENSE_SPLIT.split(s) {
        let lower = maybe.to_lowercase();
        let first_word = lower.split_once(' ').map_or(lower.as_str(), |(w, _)| w);
        if let Some(last) = licenses.last_mut() {
            // e.g. `Apache License, Version 2.0`
            if first_word == "ver" || first_word == "version" {
                last.push_str(", ");
                last.push_str(maybe);
                continue;
            }
            // e.g. `GNU Lesser General Public License v2 or later (LGPLv2+)`
            if first_word == "later" {
                last.push_str(" or ");
                last.push_str(maybe);
                continue;
            }
            if let Some(lic) = python_license_exception(first_word) {
                if lic == format!("{last} or {maybe}") || lic == format!("{last} and {maybe}") {
                    *last = lic.to_string();
                }
                continue;
            }
        }
        licenses.push(maybe.to_string());
    }
    licenses
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cases from Trivy's pkg/licensing/normalize_test.go (TestSplitLicenses).
    #[test]
    fn split_licenses_matches_trivy() {
        let cases: &[(&str, &str, &[&str])] = &[
            ("simple list comma-separated", "GPL-1+,GPL-2", &["GPL-1+", "GPL-2"]),
            (
                "simple list comma-separated",
                "GPL-1+,GPL-2,GPL-3",
                &["GPL-1+", "GPL-2", "GPL-3"],
            ),
            (
                "3 licenses 'or'-separated",
                "GPL-1+ or Artistic or Artistic-dist",
                &["GPL-1+", "Artistic", "Artistic-dist"],
            ),
            ("two licenses _or_ separated", "LGPLv3+_or_GPLv2+", &["LGPLv3+", "GPLv2+"]),
            ("licenses `and`-separated", "BSD-3-CLAUSE and GPL-2", &["BSD-3-CLAUSE", "GPL-2"]),
            (
                "three licenses and/or separated",
                "GPL-1+ or Artistic, and BSD-4-clause-POWERDOG",
                &["GPL-1+", "Artistic", "BSD-4-clause-POWERDOG"],
            ),
            (
                "two licenses with version",
                "Apache License,Version 2.0, OSET Public License version 2.1",
                &["Apache License, Version 2.0", "OSET Public License version 2.1"],
            ),
            (
                "the license starts with `ver`",
                "verbatim and BSD-4-clause",
                &["verbatim", "BSD-4-clause"],
            ),
            (
                "the license with `or later`",
                "GNU Affero General Public License v3 or later (AGPLv3+)",
                &["GNU Affero General Public License v3 or later (AGPLv3+)"],
            ),
            (
                "Python license exceptions",
                "GNU Library or Lesser General Public License (LGPL), Common Development and Distribution License 1.0 (CDDL-1.0), Historical Permission Notice and Disclaimer (HPND)",
                &[
                    "GNU Library or Lesser General Public License (LGPL)",
                    "Common Development and Distribution License 1.0 (CDDL-1.0)",
                    "Historical Permission Notice and Disclaimer (HPND)",
                ],
            ),
            (
                "License text",
                "* Permission to use this software in any way is granted without",
                &["text://* Permission to use this software in any way is granted without"],
            ),
        ];
        for (name, input, want) in cases {
            assert_eq!(split_licenses(input), *want, "case: {name}");
        }
    }

    #[test]
    fn empty_string_gives_no_licenses() {
        assert!(split_licenses("").is_empty());
    }
}
