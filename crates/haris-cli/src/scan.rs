//! Matches the packages of each lockfile against advisories.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use haris_detect::compare::{
    Advisory as Ranges, Comparer, GenericComparer, NpmComparer, Pep440Comparer,
};
use haris_lockfile::Parser;
use haris_lockfile::nodejs::{npm::NpmParser, pnpm::PnpmParser, yarn::YarnParser};
use haris_lockfile::php::composer::ComposerParser;
use haris_lockfile::python::{
    normalize_pkg_name, pip::PipParser, pipenv::PipenvParser, poetry::PoetryParser, uv::UvParser,
};
use haris_lockfile::rust::cargo::CargoParser;
use haris_types::Package;

use crate::discover::{Lockfile, LockfileKind, find_lockfiles};
use crate::osv::Advisory;

/// One vulnerable package in one lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub lockfile: PathBuf,
    pub kind: LockfileKind,
    pub package: String,
    pub version: String,
    pub dev: bool,
    pub relationship: String,
    /// First line of the package's entry in the lockfile, when known.
    pub line: Option<usize>,
    /// The advisory ID shown first (the alphabetically first of `advisory_ids`).
    pub advisory_id: String,
    /// Every advisory reported for this package that describes the same vulnerability
    /// (their IDs or aliases overlap), e.g. a GHSA and a RUSTSEC entry.
    pub advisory_ids: Vec<String>,
    /// Other identifiers of the vulnerability, such as CVE IDs.
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Option<String>,
    pub fixed: Vec<String>,
}

/// A lockfile that could not be read or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanError {
    pub lockfile: PathBuf,
    pub message: String,
}

/// The result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub lockfiles: Vec<Lockfile>,
    pub packages: usize,
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
}

/// The OSV ecosystem name for packages from a lockfile kind.
pub fn ecosystem(kind: LockfileKind) -> &'static str {
    match kind {
        LockfileKind::Composer => "Packagist",
        LockfileKind::Cargo => "crates.io",
        LockfileKind::Npm | LockfileKind::Yarn | LockfileKind::Pnpm => "npm",
        LockfileKind::Pip | LockfileKind::Pipenv | LockfileKind::Poetry | LockfileKind::Uv => {
            "PyPI"
        }
    }
}

/// Normalizes a package name for matching within an ecosystem.
fn normalize(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        "Packagist" => name.to_lowercase(),
        // PEP 503: `Flask_SQLAlchemy` and `flask-sqlalchemy` are the same package.
        "PyPI" => normalize_pkg_name(name, true),
        _ => name.to_string(),
    }
}

fn parse(kind: LockfileKind, data: &[u8]) -> Result<Vec<Package>, haris_lockfile::Error> {
    let result = match kind {
        LockfileKind::Composer => ComposerParser::new().parse(data),
        LockfileKind::Cargo => CargoParser::new().parse(data),
        LockfileKind::Npm => NpmParser::new().parse(data),
        LockfileKind::Yarn => YarnParser::new().parse(data),
        LockfileKind::Pnpm => PnpmParser::new().parse(data),
        LockfileKind::Pip => PipParser::new().parse(data),
        LockfileKind::Pipenv => PipenvParser::new().parse(data),
        LockfileKind::Poetry => PoetryParser::new().parse(data),
        LockfileKind::Uv => UvParser::new().parse(data),
    }?;
    Ok(result.packages)
}

fn is_vulnerable(ecosystem: &str, version: &str, ranges: &Ranges) -> bool {
    match ecosystem {
        "npm" => NpmComparer::new().is_vulnerable(version, ranges),
        "PyPI" => Pep440Comparer::new().is_vulnerable(version, ranges),
        _ => GenericComparer::new().is_vulnerable(version, ranges),
    }
}

/// An advisory's ranges for one package, with its fixed versions.
type Candidate<'a> = (&'a Advisory, Ranges, Vec<String>);

/// Index of advisories by (ecosystem, normalized package name).
struct Index<'a> {
    by_package: HashMap<(String, String), Vec<Candidate<'a>>>,
}

impl<'a> Index<'a> {
    fn new(advisories: &'a [Advisory]) -> Self {
        let mut by_package: HashMap<_, Vec<_>> = HashMap::new();
        for adv in advisories {
            for a in &adv.affected {
                if a.vulnerable.is_empty() {
                    continue;
                }
                let key = (a.ecosystem.clone(), normalize(&a.ecosystem, &a.name));
                let ranges = Ranges {
                    vulnerable_versions: a.vulnerable.clone(),
                    patched_versions: Vec::new(),
                    unaffected_versions: Vec::new(),
                };
                by_package
                    .entry(key)
                    .or_default()
                    .push((adv, ranges, a.fixed.clone()));
            }
        }
        Index { by_package }
    }
}

/// Scans `root` (a directory or a single lockfile) against `advisories`.
pub fn scan(root: &Path, advisories: &[Advisory]) -> std::io::Result<Report> {
    check_root(root)?;
    let lockfiles = find_lockfiles(root)?;
    Ok(scan_lockfiles(lockfiles, advisories))
}

/// The OSV ecosystems needed to scan `lockfiles`, without duplicates.
pub fn ecosystems(lockfiles: &[Lockfile]) -> Vec<&'static str> {
    let set: BTreeSet<&'static str> = lockfiles.iter().map(|l| ecosystem(l.kind)).collect();
    set.into_iter().collect()
}

/// Scans already discovered lockfiles against `advisories`.
pub fn scan_lockfiles(lockfiles: Vec<Lockfile>, advisories: &[Advisory]) -> Report {
    let index = Index::new(advisories);
    let mut report = Report::default();

    for lockfile in &lockfiles {
        let packages = match std::fs::read(&lockfile.path)
            .map_err(|e| e.to_string())
            .and_then(|data| parse(lockfile.kind, &data).map_err(|e| e.to_string()))
        {
            Ok(p) => p,
            Err(message) => {
                report.errors.push(ScanError {
                    lockfile: lockfile.path.clone(),
                    message,
                });
                continue;
            }
        };
        report.packages += packages.len();

        let eco = ecosystem(lockfile.kind);
        // One finding per package and advisory, even if several ranges match.
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for pkg in &packages {
            if pkg.version.is_empty() {
                continue;
            }
            let key = (eco.to_string(), normalize(eco, &pkg.name));
            let Some(candidates) = index.by_package.get(&key) else {
                continue;
            };
            for (adv, ranges, fixed) in candidates {
                if !is_vulnerable(eco, &pkg.version, ranges) {
                    continue;
                }
                if !seen.insert((pkg.id.clone(), adv.id.clone())) {
                    continue;
                }
                report.findings.push(Finding {
                    lockfile: lockfile.path.clone(),
                    kind: lockfile.kind,
                    package: pkg.name.clone(),
                    version: pkg.version.clone(),
                    dev: pkg.dev,
                    relationship: pkg.relationship.to_string(),
                    line: pkg.locations.first().map(|l| l.start_line),
                    advisory_id: adv.id.clone(),
                    advisory_ids: vec![adv.id.clone()],
                    aliases: adv.aliases.clone(),
                    summary: adv.summary.clone(),
                    severity: adv.severity.clone(),
                    fixed: fixed.clone(),
                });
            }
        }
    }
    report.lockfiles = lockfiles;
    report.findings = merge_aliases(std::mem::take(&mut report.findings));
    report.findings.sort_by(|a, b| {
        (&a.lockfile, &a.package, &a.version, &a.advisory_id).cmp(&(
            &b.lockfile,
            &b.package,
            &b.version,
            &b.advisory_id,
        ))
    });
    report
}

/// Merges findings for the same package whose advisories describe the same vulnerability,
/// i.e. whose IDs and aliases overlap.
fn merge_aliases(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for f in findings {
        let names = |x: &Finding| -> BTreeSet<String> {
            x.advisory_ids.iter().chain(&x.aliases).cloned().collect()
        };
        let mine = names(&f);
        let same = out.iter().position(|o| {
            o.lockfile == f.lockfile
                && o.package == f.package
                && o.version == f.version
                && !names(o).is_disjoint(&mine)
        });
        match same {
            None => out.push(f),
            Some(i) => {
                let o = &mut out[i];
                o.advisory_ids.extend(f.advisory_ids);
                o.advisory_ids.sort();
                o.advisory_ids.dedup();
                o.advisory_id = o.advisory_ids[0].clone();
                o.aliases.extend(f.aliases);
                o.aliases.sort();
                o.aliases.dedup();
                o.aliases.retain(|a| !o.advisory_ids.contains(a));
                if o.severity.is_none() {
                    o.severity = f.severity;
                }
                if o.summary.is_empty() {
                    o.summary = f.summary;
                }
                o.fixed.extend(f.fixed);
                o.fixed.sort();
                o.fixed.dedup();
            }
        }
    }
    out
}

/// Fails if `root` is a file whose name is not a supported lockfile.
pub fn check_root(root: &Path) -> std::io::Result<()> {
    if root.is_file()
        && root
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(LockfileKind::from_file_name)
            .is_none()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a supported lockfile name (composer.lock, Cargo.lock, package-lock.json,              yarn.lock, pnpm-lock.yaml)",
        ));
    }
    Ok(())
}
