//! Matches the packages of each lockfile against advisories.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use haris_analyzer::os::Os;
use haris_detect::compare::{
    Advisory as Ranges, Comparer, GenericComparer, MavenComparer, NpmComparer, OsComparer,
    Pep440Comparer, RubyGemsComparer,
};
use haris_lockfile::Parser;
use haris_lockfile::conan::ConanParser;
use haris_lockfile::dart::PubParser;
use haris_lockfile::dotnet::{
    core_deps::CoreDepsParser, nuget_config::NugetConfigParser, nuget_lock::NugetLockParser,
    packages_props::PackagesPropsParser,
};
use haris_lockfile::golang::binary::GoBinaryParser;
use haris_lockfile::golang::{GoModParser, merge_go_sum};
use haris_lockfile::hex::MixLockParser;
use haris_lockfile::java::{gradle::GradleLockParser, sbt::SbtLockParser};
use haris_lockfile::julia::JuliaManifestParser;
use haris_lockfile::nodejs::packagejson::InstalledPackageParser;
use haris_lockfile::nodejs::{bun::BunParser, npm::NpmParser, pnpm::PnpmParser, yarn::YarnParser};
use haris_lockfile::php::composer::ComposerParser;
use haris_lockfile::python::packaging::PackagingParser;
use haris_lockfile::python::pylock::PylockParser;
use haris_lockfile::python::{
    normalize_pkg_name, pip::PipParser, pipenv::PipenvParser, poetry::PoetryParser, uv::UvParser,
};
use haris_lockfile::ruby::{bundler::BundlerParser, gemspec::GemspecParser};
use haris_lockfile::rust::binary::RustBinaryParser;
use haris_lockfile::rust::cargo::CargoParser;
use haris_lockfile::swift::{CocoaPodsParser, SwiftParser};
use haris_types::Package;
use haris_version::os::Scheme;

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

/// The image a report is about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageSummary {
    pub name: String,
    pub repo_tags: Vec<String>,
    pub layers: usize,
}

/// The result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Set when a container image was scanned.
    pub image: Option<ImageSummary>,
    /// The operating system detected at the scan root, if any.
    pub os: Option<Os>,
    pub lockfiles: Vec<Lockfile>,
    pub packages: usize,
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
    /// OS package databases that were read but not checked: there are no advisories for
    /// the detected OS (or no OS was detected).
    pub unchecked: Vec<PathBuf>,
}

/// The OSV ecosystem for packages from a lockfile kind. OS package databases need the
/// detected OS: `Debian:12`, `Alpine:v3.19`. `None` if it cannot be determined.
pub fn ecosystem(kind: LockfileKind, os: Option<&Os>) -> Option<String> {
    Some(match kind {
        LockfileKind::Composer | LockfileKind::ComposerVendor => "Packagist".into(),
        LockfileKind::NodePkg => "npm".into(),
        LockfileKind::PythonPkg => "PyPI".into(),
        LockfileKind::Cargo => "crates.io".into(),
        LockfileKind::Npm | LockfileKind::Yarn | LockfileKind::Pnpm | LockfileKind::Bun => {
            "npm".into()
        }
        LockfileKind::Pip | LockfileKind::Pipenv | LockfileKind::Poetry | LockfileKind::Uv => {
            "PyPI".into()
        }
        LockfileKind::GoMod | LockfileKind::GoBinary => "Go".into(),
        LockfileKind::RustBinary => "crates.io".into(),
        LockfileKind::Bundler | LockfileKind::GemSpec => "RubyGems".into(),
        LockfileKind::NugetLock
        | LockfileKind::NugetConfig
        | LockfileKind::PackagesProps
        | LockfileKind::DotNetDeps => "NuGet".into(),
        LockfileKind::GradleLock | LockfileKind::SbtLock => "Maven".into(),
        LockfileKind::PubLock => "Pub".into(),
        LockfileKind::SwiftResolved => "SwiftURL".into(),
        LockfileKind::MixLock => "Hex".into(),
        // No advisory source covers CocoaPods yet.
        LockfileKind::PodfileLock | LockfileKind::ConanLock => return None,
        LockfileKind::JuliaManifest => "Julia".into(),
        LockfileKind::Pylock => "PyPI".into(),
        LockfileKind::Dpkg => {
            let os = os?;
            match os.family.as_str() {
                "debian" => {
                    // Debian advisories are per major release; testing/sid has no number.
                    let major = os
                        .name
                        .split('.')
                        .next()
                        .filter(|m| m.parse::<u32>().is_ok())?;
                    format!("Debian:{major}")
                }
                "ubuntu" => ubuntu_ecosystem(&os.name)?,
                _ => return None,
            }
        }
        LockfileKind::Apk => {
            let os = os.filter(|o| o.family == "alpine")?;
            let mut parts = os.name.split('.');
            let (major, minor) = (parts.next()?, parts.next()?);
            format!("Alpine:v{major}.{minor}")
        }
        LockfileKind::Rpm => {
            let os = os?;
            let major = os
                .name
                .split('.')
                .next()
                .filter(|m| m.parse::<u32>().is_ok())?;
            match os.family.as_str() {
                // Red Hat advisories are per repository (`::baseos`, `::appstream`); the
                // index groups them by release.
                "redhat" => format!("Red Hat:enterprise_linux:{major}"),
                "alma" => format!("AlmaLinux:{major}"),
                "rocky" => format!("Rocky Linux:{major}"),
                _ => return None,
            }
        }
    })
}

/// The ecosystem an advisory is indexed under: Red Hat repositories of one release are
/// grouped, `Red Hat:enterprise_linux:9::appstream` → `Red Hat:enterprise_linux:9`.
fn index_ecosystem(ecosystem: &str) -> &str {
    if ecosystem.starts_with("Red Hat:")
        && let Some((release, _repository)) = ecosystem.split_once("::")
    {
        return release;
    }
    ecosystem
}

/// `Ubuntu:22.04:LTS` for long-term-support releases (April of even years), else
/// `Ubuntu:23.10`.
fn ubuntu_ecosystem(version: &str) -> Option<String> {
    let (year, month) = version.split_once('.')?;
    let year: u32 = year.parse().ok()?;
    let lts = year.is_multiple_of(2) && month == "04";
    Some(if lts {
        format!("Ubuntu:{version}:LTS")
    } else {
        format!("Ubuntu:{version}")
    })
}

/// Releases past standard support only have Ubuntu Pro (ESM) advisories:
/// `Ubuntu:16.04:LTS` → `Ubuntu:Pro:16.04:LTS`.
fn ubuntu_pro_ecosystem(ecosystem: &str) -> Option<String> {
    let release = ecosystem.strip_prefix("Ubuntu:")?;
    (!release.starts_with("Pro:")).then(|| format!("Ubuntu:Pro:{release}"))
}

/// The database file holding an ecosystem's advisories: `Debian:12` -> `Debian`.
pub fn database_name(ecosystem: &str) -> &str {
    ecosystem.split(':').next().unwrap_or(ecosystem)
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

fn parse(kind: LockfileKind, data: &[u8]) -> Result<Vec<Package>, String> {
    let result = match kind {
        LockfileKind::Composer => ComposerParser::new().parse(data),
        LockfileKind::Cargo => CargoParser::new().parse(data),
        LockfileKind::Npm => NpmParser::new().parse(data),
        LockfileKind::Yarn => YarnParser::new().parse(data),
        LockfileKind::Pnpm => PnpmParser::new().parse(data),
        LockfileKind::Bun => BunParser::new().parse(data),
        LockfileKind::Pip => PipParser::new().parse(data),
        LockfileKind::Pipenv => PipenvParser::new().parse(data),
        LockfileKind::Poetry => PoetryParser::new().parse(data),
        LockfileKind::Uv => UvParser::new().parse(data),
        LockfileKind::Bundler => BundlerParser::new().parse(data),
        LockfileKind::GemSpec => GemspecParser::new().parse(data),
        LockfileKind::NodePkg => InstalledPackageParser::new().parse(data),
        LockfileKind::PythonPkg => PackagingParser::new().parse(data),
        LockfileKind::ComposerVendor => ComposerParser::new().parse(data),
        LockfileKind::GoBinary => GoBinaryParser::new().parse(data),
        LockfileKind::RustBinary => RustBinaryParser::new().parse(data),
        LockfileKind::NugetLock => NugetLockParser::new().parse(data),
        LockfileKind::NugetConfig => NugetConfigParser::new().parse(data),
        LockfileKind::PackagesProps => PackagesPropsParser::new().parse(data),
        LockfileKind::DotNetDeps => CoreDepsParser::new().parse(data),
        LockfileKind::GradleLock => GradleLockParser::new().parse(data),
        LockfileKind::SbtLock => SbtLockParser::new().parse(data),
        LockfileKind::PubLock => PubParser::new().parse(data),
        LockfileKind::SwiftResolved => SwiftParser::new().parse(data),
        LockfileKind::PodfileLock => CocoaPodsParser::new().parse(data),
        LockfileKind::MixLock => MixLockParser::new().parse(data),
        LockfileKind::ConanLock => ConanParser::new().parse(data),
        LockfileKind::JuliaManifest => JuliaManifestParser::new().parse(data),
        LockfileKind::Pylock => PylockParser::new().parse(data),
        LockfileKind::Dpkg => {
            return haris_analyzer::dpkg::parse_status(data).map_err(|e| e.to_string());
        }
        LockfileKind::Apk => return Ok(haris_analyzer::apk::parse_installed(data)),
        LockfileKind::Rpm | LockfileKind::GoMod => {
            unreachable!("read from their path")
        }
    }
    .map_err(|e| e.to_string())?;
    Ok(result.packages)
}

/// Packages from `go.mod`. Before Go 1.17 indirect dependencies are only in `go.sum`,
/// which is read from the same directory when present.
fn parse_go_mod(path: &Path) -> Result<Vec<Package>, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let (result, needs_sum) = GoModParser::new(true, false)
        .parse_go_mod(&data)
        .map_err(|e| e.to_string())?;
    let mut packages = result.packages;
    if needs_sum && let Ok(sum) = std::fs::read(path.with_file_name("go.sum")) {
        merge_go_sum(&mut packages, &haris_lockfile::golang::gosum::parse(&sum));
    }
    // The main module itself is not a dependency.
    packages.retain(|p| p.relationship != haris_types::Relationship::Root);
    Ok(packages)
}

/// A manifest step: refines a lockfile's packages from files in its directory.
type Step = fn(&Path, &[Package]) -> Result<Option<Vec<Package>>, String>;

/// Parses a lockfile and applies `step` with the files next to it; without them (or if
/// they cannot be read) the lockfile's packages are kept as they are.
fn parse_with_step(kind: LockfileKind, path: &Path, step: Step) -> Result<Vec<Package>, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let packages = parse_with_deps(kind, &data)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    match step(dir, &packages) {
        Ok(Some(refined)) => Ok(refined),
        _ => Ok(packages),
    }
}

/// Parses a lockfile and attaches each package's dependencies to it.
fn parse_with_deps(kind: LockfileKind, data: &[u8]) -> Result<Vec<Package>, String> {
    let result = match kind {
        LockfileKind::Poetry => PoetryParser::new().parse(data),
        LockfileKind::Pylock => PylockParser::new().parse(data),
        LockfileKind::Cargo => CargoParser::new().parse(data),
        _ => return parse(kind, data),
    }
    .map_err(|e| e.to_string())?;
    Ok(result
        .packages
        .iter()
        .map(|p| {
            let mut p = p.clone();
            if let Some(d) = result.dependencies.iter().find(|d| d.id == p.id) {
                p.depends_on = d.depends_on.clone();
            }
            p
        })
        .collect())
}

/// Packages from `composer.lock`, marked direct or indirect from the `composer.json` next
/// to it when there is one.
fn parse_composer(path: &Path) -> Result<Vec<Package>, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let packages = parse(LockfileKind::Composer, &data)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    match haris_analyzer::language::composer::apply_composer_json(dir, &packages) {
        Ok(Some(marked)) => Ok(marked),
        _ => Ok(packages),
    }
}

/// Packages from `yarn.lock`, with direct, indirect and dev packages marked from the
/// `package.json` next to it (and its workspaces) when there is one.
fn parse_yarn(path: &Path) -> Result<Vec<Package>, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let (result, patterns) = YarnParser::new()
        .parse_with_patterns(&data)
        .map_err(|e| e.to_string())?;
    let dir = path.parent().unwrap_or(Path::new("."));
    match haris_analyzer::language::yarn::apply_package_json(dir, ".", &result, &patterns) {
        Ok(Some(packages)) => Ok(packages),
        // Without a usable package.json the lockfile's packages are kept as they are.
        _ => Ok(result.packages),
    }
}

/// Packages from Julia's `Manifest.toml`; with a `Project.toml` next to it, only the
/// packages the project reaches are kept.
fn parse_julia(path: &Path) -> Result<Vec<Package>, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let result = JuliaManifestParser::new()
        .parse(&data)
        .map_err(|e| e.to_string())?;
    match std::fs::read(path.with_file_name("Project.toml")) {
        Ok(project) => haris_lockfile::julia::apply_project(&result, &project)
            // An unreadable project file keeps the full manifest, as in the reference.
            .or(Ok(result.packages)),
        Err(_) => Ok(result.packages),
    }
}

/// `[epoch:]version[-release]`.
fn full_version(epoch: i64, version: &str, release: &str) -> String {
    let mut v = String::new();
    if epoch > 0 {
        v.push_str(&format!("{epoch}:"));
    }
    v.push_str(version);
    if !release.is_empty() {
        v.push('-');
        v.push_str(release);
    }
    v
}

/// The name and version an advisory is matched against. Debian and Alpine advisories are
/// about source packages, RPM ones about binary packages; OS versions are full versions
/// including epoch and revision.
fn match_key(kind: LockfileKind, pkg: &Package) -> (String, String) {
    match kind {
        LockfileKind::Dpkg => (
            pkg.src_name.clone(),
            full_version(pkg.src_epoch, &pkg.src_version, &pkg.src_release),
        ),
        LockfileKind::Apk => {
            let name = if pkg.src_name.is_empty() {
                &pkg.name
            } else {
                &pkg.src_name
            };
            let version = if pkg.src_version.is_empty() {
                &pkg.version
            } else {
                &pkg.src_version
            };
            (name.clone(), version.clone())
        }
        LockfileKind::Rpm => (
            pkg.name.clone(),
            full_version(pkg.epoch, &pkg.version, &pkg.release),
        ),
        _ => (pkg.name.clone(), pkg.version.clone()),
    }
}

/// The installed version shown in reports.
fn display_version(kind: LockfileKind, pkg: &Package) -> String {
    match kind {
        LockfileKind::Dpkg | LockfileKind::Rpm => {
            full_version(pkg.epoch, &pkg.version, &pkg.release)
        }
        _ => pkg.version.clone(),
    }
}

fn is_vulnerable(ecosystem: &str, version: &str, ranges: &Ranges) -> bool {
    match ecosystem {
        "npm" => NpmComparer::new().is_vulnerable(version, ranges),
        "PyPI" => Pep440Comparer::new().is_vulnerable(version, ranges),
        "RubyGems" => RubyGemsComparer::new().is_vulnerable(version, ranges),
        "Maven" => MavenComparer::new().is_vulnerable(version, ranges),
        e if e.starts_with("Debian") || e.starts_with("Ubuntu") => {
            OsComparer::new(Scheme::Deb).is_vulnerable(version, ranges)
        }
        e if e.starts_with("Alpine") => OsComparer::new(Scheme::Apk).is_vulnerable(version, ranges),
        e if e.starts_with("Red Hat")
            || e.starts_with("AlmaLinux")
            || e.starts_with("Rocky Linux") =>
        {
            OsComparer::new(Scheme::Rpm).is_vulnerable(version, ranges)
        }
        _ => GenericComparer::new().is_vulnerable(version, ranges),
    }
}

/// Orders two versions of an ecosystem's packages. Versions that do not parse sort after
/// those that do, and among themselves as text.
pub fn compare_versions(ecosystem: &str, a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn by<T>(a: Option<T>, b: Option<T>, cmp: impl Fn(&T, &T) -> Ordering) -> Option<Ordering> {
        match (a, b) {
            (Some(x), Some(y)) => Some(cmp(&x, &y)),
            (Some(_), None) => Some(Ordering::Less),
            (None, Some(_)) => Some(Ordering::Greater),
            (None, None) => None,
        }
    }
    let os = |scheme| haris_version::os::compare(scheme, a, b).ok();
    let ordering = match ecosystem {
        "npm" => by(
            haris_version::npm::parse_version(a).ok(),
            haris_version::npm::parse_version(b).ok(),
            |x, y| x.compare(y),
        ),
        "PyPI" => by(
            haris_version::pep440::Version::parse(a).ok(),
            haris_version::pep440::Version::parse(b).ok(),
            |x, y| x.compare(y),
        ),
        "Maven" => Some(
            haris_version::maven::Version::parse(a)
                .compare(&haris_version::maven::Version::parse(b)),
        ),
        "RubyGems" => by(
            haris_version::gem::Version::parse(a).ok(),
            haris_version::gem::Version::parse(b).ok(),
            |x, y| x.compare(y),
        ),
        e if e.starts_with("Debian") || e.starts_with("Ubuntu") => os(Scheme::Deb),
        e if e.starts_with("Alpine") => os(Scheme::Apk),
        e if e.starts_with("Red Hat")
            || e.starts_with("AlmaLinux")
            || e.starts_with("Rocky Linux") =>
        {
            os(Scheme::Rpm)
        }
        _ => by(
            haris_version::generic::Version::parse(a).ok(),
            haris_version::generic::Version::parse(b).ok(),
            |x, y| x.cmp(y),
        ),
    };
    ordering.filter(|o| o.is_ne()).unwrap_or_else(|| a.cmp(b))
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
                let ecosystem = index_ecosystem(&a.ecosystem);
                let key = (ecosystem.to_string(), normalize(ecosystem, &a.name));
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

    fn has_ecosystem(&self, ecosystem: &str) -> bool {
        self.by_package.keys().any(|(e, _)| e == ecosystem)
    }
}

/// Scans `root` (a directory or a single lockfile) against `advisories`. When `root` is an
/// OS file system (e.g. `/` or an unpacked image), its installed packages are scanned too.
pub fn scan(root: &Path, advisories: &[Advisory]) -> std::io::Result<Report> {
    check_root(root)?;
    let (os, lockfiles) = discover_all(root)?;
    Ok(scan_lockfiles(lockfiles, os, advisories))
}

/// Detects the OS at `root` and finds its package databases and all lockfiles below it.
pub fn discover_all(root: &Path) -> std::io::Result<(Option<Os>, Vec<Lockfile>)> {
    let os = if root.is_dir() {
        haris_analyzer::os::detect(root)
    } else {
        None
    };
    let mut lockfiles = crate::discover::find_os_databases(root);
    lockfiles.extend(find_lockfiles(root)?);
    Ok((os, lockfiles))
}

/// The OSV ecosystems needed to scan `lockfiles`, without duplicates.
pub fn ecosystems(lockfiles: &[Lockfile], os: Option<&Os>) -> Vec<String> {
    let set: BTreeSet<String> = lockfiles
        .iter()
        .filter_map(|l| ecosystem(l.kind, os))
        .collect();
    set.into_iter().collect()
}

/// Scans already discovered lockfiles against `advisories`.
pub fn scan_lockfiles(lockfiles: Vec<Lockfile>, os: Option<Os>, advisories: &[Advisory]) -> Report {
    let parsed = lockfiles
        .into_iter()
        .map(|lockfile| {
            let packages = if lockfile.kind == LockfileKind::Rpm {
                haris_analyzer::rpm::parse_database(&lockfile.path).map_err(|e| e.to_string())
            } else if lockfile.kind == LockfileKind::GoMod {
                parse_go_mod(&lockfile.path)
            } else if lockfile.kind == LockfileKind::JuliaManifest {
                parse_julia(&lockfile.path)
            } else if lockfile.kind == LockfileKind::Yarn {
                parse_yarn(&lockfile.path)
            } else if lockfile.kind == LockfileKind::Composer {
                parse_composer(&lockfile.path)
            } else if lockfile.kind == LockfileKind::Poetry {
                parse_with_step(
                    lockfile.kind,
                    &lockfile.path,
                    haris_analyzer::language::python::apply_poetry_pyproject,
                )
            } else if lockfile.kind == LockfileKind::Cargo {
                parse_with_step(lockfile.kind, &lockfile.path, |dir, packages| {
                    haris_analyzer::language::cargo::apply_cargo_toml(dir, ".", packages)
                })
            } else if lockfile.kind == LockfileKind::Pylock {
                parse_with_step(
                    lockfile.kind,
                    &lockfile.path,
                    haris_analyzer::language::python::apply_pylock_pyproject,
                )
            } else {
                std::fs::read(&lockfile.path)
                    .map_err(|e| e.to_string())
                    .and_then(|data| parse(lockfile.kind, &data))
            };
            (lockfile, packages)
        })
        .collect();
    scan_parsed(parsed, os, advisories)
}

/// Parses file content of a given kind (not RPM databases or `go.mod`, which need more
/// than one file or a path).
pub fn parse_content(kind: LockfileKind, data: &[u8]) -> Result<Vec<Package>, String> {
    match kind {
        LockfileKind::Rpm => {
            haris_analyzer::rpm::parse_database_bytes(data).map_err(|e| e.to_string())
        }
        _ => parse(kind, data),
    }
}

/// Matches already parsed packages against `advisories`.
pub fn scan_parsed(
    parsed: Vec<(Lockfile, Result<Vec<Package>, String>)>,
    os: Option<Os>,
    advisories: &[Advisory],
) -> Report {
    let index = Index::new(advisories);
    let mut report = Report::default();
    let mut lockfiles = Vec::with_capacity(parsed.len());

    for (lockfile, parsed) in parsed {
        lockfiles.push(lockfile.clone());
        let lockfile = &lockfile;
        let packages = match parsed {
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

        let Some(mut eco) = ecosystem(lockfile.kind, os.as_ref()) else {
            report.unchecked.push(lockfile.path.clone());
            continue;
        };
        // Use Ubuntu Pro advisories only for releases without standard ones: mixing both
        // would flag packages that already have the standard fix.
        if let Some(pro) = ubuntu_pro_ecosystem(&eco)
            && !index.has_ecosystem(&eco)
            && index.has_ecosystem(&pro)
        {
            eco = pro;
        }
        let eco = eco.as_str();
        // One finding per package and advisory, even if several ranges match.
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for pkg in &packages {
            let (match_name, match_version) = match_key(lockfile.kind, pkg);
            if match_version.is_empty() {
                continue;
            }
            let key = (eco.to_string(), normalize(eco, &match_name));
            let Some(candidates) = index.by_package.get(&key) else {
                continue;
            };
            for (adv, ranges, fixed) in candidates {
                if !is_vulnerable(eco, &match_version, ranges) {
                    continue;
                }
                if !seen.insert((pkg.id.clone(), adv.id.clone())) {
                    continue;
                }
                report.findings.push(Finding {
                    lockfile: lockfile.path.clone(),
                    kind: lockfile.kind,
                    package: pkg.name.clone(),
                    version: display_version(lockfile.kind, pkg),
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
    report.os = os;
    report.lockfiles = lockfiles;
    report.findings = merge_aliases(std::mem::take(&mut report.findings));
    // Fixed versions in version order (`9.1.0` before `10.0.0`), not text order.
    for f in &mut report.findings {
        if let Some(eco) = ecosystem(f.kind, report.os.as_ref()) {
            f.fixed.sort_by(|a, b| compare_versions(&eco, a, b));
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_versions_sort_by_ecosystem_rules() {
        fn sorted<'a>(eco: &str, list: &[&'a str]) -> Vec<&'a str> {
            let mut v = list.to_vec();
            v.sort_by(|a, b| compare_versions(eco, a, b));
            v
        }
        assert_eq!(
            sorted("npm", &["10.0.0", "9.1.0", "9.1.0-rc.1"]),
            ["9.1.0-rc.1", "9.1.0", "10.0.0"]
        );
        assert_eq!(
            sorted("PyPI", &["2.0", "1.10", "1.9.post1"]),
            ["1.9.post1", "1.10", "2.0"]
        );
        assert_eq!(
            sorted("Debian:12", &["1:1.0-1", "2.0-1", "1.10-1"]),
            ["1.10-1", "2.0-1", "1:1.0-1"]
        );
        assert_eq!(
            sorted(
                "Rocky Linux:9",
                &["0:7.76.1-40.el9_8.10", "0:7.76.1-40.el9_8.9"]
            ),
            ["0:7.76.1-40.el9_8.9", "0:7.76.1-40.el9_8.10"]
        );
        assert_eq!(
            sorted("Go", &["1.57.1", "1.56.10", "1.56.3"]),
            ["1.56.3", "1.56.10", "1.57.1"]
        );
        // Versions that do not parse go last.
        assert_eq!(
            sorted("npm", &["not-a-version", "1.0.0"]),
            ["1.0.0", "not-a-version"]
        );
    }

    #[test]
    fn rpm_release_ecosystems() {
        let eco = |family: &str, name: &str| {
            let os = Os {
                family: family.into(),
                name: name.into(),
            };
            ecosystem(LockfileKind::Rpm, Some(&os))
        };
        assert_eq!(eco("rocky", "9.4").as_deref(), Some("Rocky Linux:9"));
        assert_eq!(eco("alma", "8.10").as_deref(), Some("AlmaLinux:8"));
        assert_eq!(
            eco("redhat", "9.4").as_deref(),
            Some("Red Hat:enterprise_linux:9")
        );
        assert_eq!(eco("amazon", "2 (Karoo)"), None);
        assert_eq!(eco("rocky", "nine"), None);
        assert_eq!(ecosystem(LockfileKind::Rpm, None), None);
        assert_eq!(
            index_ecosystem("Red Hat:enterprise_linux:9::appstream"),
            "Red Hat:enterprise_linux:9"
        );
        assert_eq!(index_ecosystem("Rocky Linux:9"), "Rocky Linux:9");
        assert_eq!(database_name("Rocky Linux:9"), "Rocky Linux");
    }

    #[test]
    fn ubuntu_release_names() {
        assert_eq!(
            ubuntu_ecosystem("22.04").as_deref(),
            Some("Ubuntu:22.04:LTS")
        );
        assert_eq!(ubuntu_ecosystem("23.10").as_deref(), Some("Ubuntu:23.10"));
        assert_eq!(ubuntu_ecosystem("21.04").as_deref(), Some("Ubuntu:21.04"));
        assert_eq!(ubuntu_ecosystem("jammy"), None);
        assert_eq!(
            ubuntu_pro_ecosystem("Ubuntu:16.04:LTS").as_deref(),
            Some("Ubuntu:Pro:16.04:LTS")
        );
        assert_eq!(ubuntu_pro_ecosystem("Ubuntu:Pro:16.04:LTS"), None);
        assert_eq!(ubuntu_pro_ecosystem("Debian:12"), None);
    }

    #[test]
    fn cargo_toml_drops_dev_dependencies() {
        let lock = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../haris-analyzer/tests/testdata/cargo/happy/Cargo.lock");
        let names = |packages: Vec<Package>| -> Vec<String> {
            packages.into_iter().map(|p| p.name).collect()
        };
        let all = names(parse(LockfileKind::Cargo, &std::fs::read(&lock).unwrap()).unwrap());
        assert!(all.iter().any(|n| n == "winapi"));
        let kept = names(
            parse_with_step(LockfileKind::Cargo, &lock, |dir, packages| {
                haris_analyzer::language::cargo::apply_cargo_toml(dir, ".", packages)
            })
            .unwrap(),
        );
        assert!(kept.iter().any(|n| n == "regex"));
        assert!(!kept.iter().any(|n| n == "winapi"));
    }
}
