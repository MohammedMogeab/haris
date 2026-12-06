//! Formats a scan report as a table or JSON.

use std::fmt::Write;
use std::path::Path;

use serde_json::json;

use crate::scan::{Finding, Report};

/// Shows `path` relative to `root` with forward slashes.
fn display_path(path: &Path, root: &Path) -> String {
    let rel = path
        .strip_prefix(root)
        .ok()
        .filter(|r| !r.as_os_str().is_empty())
        .unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A plain-text report: a summary line, then a table per lockfile with findings.
pub fn table(report: &Report, root: &Path) -> String {
    let mut out = String::new();
    let vulnerable: std::collections::BTreeSet<_> = report
        .findings
        .iter()
        .map(|f| (&f.lockfile, &f.package, &f.version))
        .collect();
    let databases = report
        .lockfiles
        .iter()
        .filter(|l| l.kind.is_os_database())
        .count();
    let lockfiles = report.lockfiles.len() - databases;
    let mut sources = Vec::new();
    if lockfiles > 0 || databases == 0 {
        sources.push(plural(lockfiles, "lockfile", "lockfiles"));
    }
    if databases > 0 {
        sources.push(plural(
            databases,
            "OS package database",
            "OS package databases",
        ));
    }
    let _ = writeln!(
        out,
        "Scanned {} and {}. Found {} with {}.",
        sources.join(", "),
        plural(report.packages, "package", "packages"),
        plural(
            vulnerable.len(),
            "vulnerable package",
            "vulnerable packages"
        ),
        plural(report.findings.len(), "vulnerability", "vulnerabilities"),
    );

    if let Some(image) = &report.image {
        let tags = if image.repo_tags.is_empty() {
            String::new()
        } else {
            format!(" ({})", image.repo_tags.join(", "))
        };
        let _ = writeln!(
            out,
            "Image: {}{tags}, {}",
            image.name,
            plural(image.layers, "layer", "layers")
        );
    }
    if let Some(os) = &report.os {
        let _ = writeln!(out, "Detected OS: {} {}", os.family, os.name);
    }
    for path in &report.unchecked {
        let is_os = report
            .lockfiles
            .iter()
            .any(|l| l.path == *path && l.kind.is_os_database());
        let _ = writeln!(
            out,
            "Not checked: {} (no advisories are available for this {} yet)",
            display_path(path, root),
            if is_os { "OS" } else { "ecosystem" }
        );
    }

    let mut current: Option<&Path> = None;
    let mut rows: Vec<[String; 6]> = Vec::new();
    let flush = |out: &mut String, rows: &mut Vec<[String; 6]>| {
        if rows.is_empty() {
            return;
        }
        let header = [
            "PACKAGE",
            "INSTALLED",
            "ADVISORY",
            "SEVERITY",
            "FIXED IN",
            "LINE",
        ];
        let mut widths = header.map(str::len);
        for r in rows.iter() {
            for (w, c) in widths.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let line = |cells: &[String; 6]| {
            let mut s = String::from("  ");
            for (i, (c, w)) in cells.iter().zip(widths).enumerate() {
                let gap = if i == 0 { "" } else { "  " };
                let _ = write!(s, "{gap}{c:<w$}");
            }
            s.trim_end().to_string()
        };
        let _ = writeln!(out, "{}", line(&header.map(String::from)));
        for r in rows.drain(..) {
            let _ = writeln!(out, "{}", line(&r));
        }
    };
    for f in &report.findings {
        if current != Some(f.lockfile.as_path()) {
            flush(&mut out, &mut rows);
            let _ = writeln!(out, "\n{} ({})", display_path(&f.lockfile, root), f.kind);
            current = Some(&f.lockfile);
        }
        rows.push(row(f));
    }
    flush(&mut out, &mut rows);

    for e in &report.errors {
        let _ = writeln!(
            out,
            "\nerror: {}: {}",
            display_path(&e.lockfile, root),
            e.message
        );
    }
    out
}

fn row(f: &Finding) -> [String; 6] {
    let package = if f.dev {
        format!("{} (dev)", f.package)
    } else {
        f.package.clone()
    };
    [
        package,
        f.version.clone(),
        f.advisory_ids.join(", "),
        f.severity.clone().unwrap_or_else(|| "-".into()),
        if f.fixed.is_empty() {
            "-".into()
        } else {
            f.fixed.join(", ")
        },
        f.line.map_or_else(|| "-".into(), |l| l.to_string()),
    ]
}

/// A machine-readable report.
pub fn json(report: &Report, root: &Path) -> String {
    let findings: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "lockfile": display_path(&f.lockfile, root),
                "type": f.kind.as_str(),
                "package": f.package,
                "version": f.version,
                "dev": f.dev,
                "relationship": f.relationship,
                "line": f.line,
                "advisory": f.advisory_id,
                "advisories": f.advisory_ids,
                "aliases": f.aliases,
                "summary": f.summary,
                "severity": f.severity,
                "fixed": f.fixed,
            })
        })
        .collect();
    let errors: Vec<_> = report
        .errors
        .iter()
        .map(|e| json!({ "lockfile": display_path(&e.lockfile, root), "message": e.message }))
        .collect();
    let lockfiles: Vec<_> = report
        .lockfiles
        .iter()
        .map(|l| display_path(&l.path, root))
        .collect();
    let os = report
        .os
        .as_ref()
        .map(|o| json!({ "family": o.family, "version": o.name }));
    let unchecked: Vec<_> = report
        .unchecked
        .iter()
        .map(|p| display_path(p, root))
        .collect();
    let image = report
        .image
        .as_ref()
        .map(|i| json!({ "name": i.name, "repo_tags": i.repo_tags, "layers": i.layers }));
    let value = json!({
        "image": image,
        "os": os,
        "unchecked": unchecked,
        "lockfiles": lockfiles,
        "packages": report.packages,
        "findings": findings,
        "errors": errors,
    });
    serde_json::to_string_pretty(&value).expect("serializable") + "\n"
}
