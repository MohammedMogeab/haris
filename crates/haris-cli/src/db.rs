//! A local advisory database built from osv.dev exports.
//!
//! `haris db update` downloads `<source>/<ecosystem>/all.zip` for each ecosystem and
//! converts it into one compact JSON file per ecosystem, plus `metadata.json`.
//! ZIP entries are read in memory and never extracted, and their sizes are capped.
//! Each export's ETag is remembered, so an unchanged export is not downloaded again.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::osv::{self, Advisory};

/// Where osv.dev publishes its per-ecosystem exports.
pub const DEFAULT_SOURCE: &str = "https://osv-vulnerabilities.storage.googleapis.com";

/// Ecosystems the scanner can match, as named by OSV.
pub const ECOSYSTEMS: &[&str] = &[
    "npm",
    "Packagist",
    "crates.io",
    "PyPI",
    "Go",
    "RubyGems",
    "NuGet",
    "Maven",
    "Pub",
    "SwiftURL",
    "Hex",
    "Julia",
    "Debian",
    "Alpine",
    "Ubuntu",
    "Red Hat",
    "AlmaLinux",
    "Rocky Linux",
];

/// Ecosystems downloaded when none are named. Ubuntu is left out: its export is about
/// 1 GB, so it is downloaded only on request (`-e Ubuntu`).
pub const DEFAULT_ECOSYSTEMS: &[&str] = &[
    "npm",
    "Packagist",
    "crates.io",
    "PyPI",
    "Go",
    "RubyGems",
    "NuGet",
    "Maven",
    "Pub",
    "SwiftURL",
    "Hex",
    "Julia",
    "Debian",
    "Alpine",
    "Red Hat",
    "AlmaLinux",
    "Rocky Linux",
];

/// Largest accepted download.
const MAX_DOWNLOAD: u64 = 2 << 30;
/// Largest accepted advisory file inside the ZIP.
const MAX_ENTRY: u64 = 16 << 20;
/// Largest accepted total of uncompressed advisory files.
const MAX_TOTAL: u64 = 8 << 30;

const METADATA_FILE: &str = "metadata.json";
const SCHEMA: u32 = 1;

/// What was stored for one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcosystemInfo {
    pub advisories: usize,
    /// Entries that were not valid OSV or were too large.
    pub skipped: usize,
    /// When the advisories last changed, in seconds since the Unix epoch.
    pub updated_at: u64,
    pub source: String,
    /// The export's ETag, sent back to skip unchanged downloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// When the export was last checked, in seconds since the Unix epoch.
    #[serde(default)]
    pub checked_at: u64,
}

/// The result of fetching an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// Written to the output file, with the server's ETag if it sent one.
    Downloaded { etag: Option<String> },
    /// The server reported that the export matches the ETag sent.
    NotModified,
}

/// What `update` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Updated {
    pub metadata: Metadata,
    /// Ecosystems whose export had not changed and were not downloaded.
    pub unchanged: Vec<String>,
}

/// The database's `metadata.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub schema: u32,
    pub ecosystems: BTreeMap<String, EcosystemInfo>,
}

/// The default database directory: `$HARIS_DB_DIR`, else the user's cache directory.
pub fn default_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("HARIS_DB_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let cache = if cfg!(windows) {
        env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Caches"))
    } else {
        env("XDG_CACHE_HOME").or_else(|| env("HOME").map(|h| h.join(".cache")))
    }?;
    Some(cache.join("haris").join("db"))
}

fn ecosystem_file(dir: &Path, ecosystem: &str) -> PathBuf {
    dir.join(format!("{ecosystem}.json"))
}

/// Reads `metadata.json`; a missing file is an empty database.
pub fn read_metadata(dir: &Path) -> Result<Metadata, String> {
    let path = dir.join(METADATA_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: invalid metadata: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Metadata::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Writes `bytes` to `path` through a temporary file, so readers never see a partial file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Converts an osv.dev export ZIP into advisories. Returns them and the number of
/// skipped entries (not OSV JSON, or larger than the per-entry limit).
pub fn convert_zip<R: Read + Seek>(reader: R) -> Result<(Vec<Advisory>, usize), String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("invalid ZIP: {e}"))?;
    let mut advisories = Vec::new();
    let mut skipped = 0;
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("invalid ZIP entry: {e}"))?;
        let is_json = entry.name().is_ok_and(|n| n.ends_with(".json"));
        if entry.is_dir() || !is_json {
            continue;
        }
        if entry.size() > MAX_ENTRY {
            skipped += 1;
            continue;
        }
        // The declared size may be wrong; never read more than the limit.
        let mut bytes = Vec::new();
        entry
            .take(MAX_ENTRY + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read ZIP entry: {e}"))?;
        if bytes.len() as u64 > MAX_ENTRY {
            skipped += 1;
            continue;
        }
        total += bytes.len() as u64;
        if total > MAX_TOTAL {
            return Err("ZIP contents exceed the size limit".into());
        }
        match osv::parse(&bytes) {
            Ok(list) => advisories.extend(list),
            Err(_) => skipped += 1,
        }
    }
    advisories.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((advisories, skipped))
}

/// Downloads `url` into `out`. With `etag`, the server may answer that the export is
/// unchanged instead of sending it.
///
/// A failed transfer (e.g. a dropped connection) is retried up to [`ATTEMPTS`] times,
/// starting the file over each time.
pub fn download(url: &str, etag: Option<&str>, out: &mut File) -> Result<Fetched, String> {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(30)))
        .user_agent(concat!("haris/", env!("CARGO_PKG_VERSION")))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut last_error = String::new();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            std::thread::sleep(Duration::from_secs(2 * u64::from(attempt)));
        }
        out.set_len(0).map_err(|e| e.to_string())?;
        out.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        match download_once(&agent, url, etag, out) {
            Ok(fetched) => return Ok(fetched),
            // Too large is final; anything else may be a transient network error.
            Err(Failure::Final(e)) => return Err(e),
            Err(Failure::Retry(e)) => last_error = e,
        }
    }
    Err(format!("{last_error} (after {ATTEMPTS} attempts)"))
}

/// How many times a download is tried.
pub const ATTEMPTS: u32 = 3;

enum Failure {
    Retry(String),
    Final(String),
}

fn download_once(
    agent: &ureq::Agent,
    url: &str,
    etag: Option<&str>,
    out: &mut File,
) -> Result<Fetched, Failure> {
    let mut request = agent.get(url);
    if let Some(etag) = etag {
        request = request.header("If-None-Match", etag);
    }
    let response = request.call().map_err(|e| match e {
        // An HTTP error status (e.g. 404) will not change on retry.
        ureq::Error::StatusCode(code) => Failure::Final(format!("{url}: HTTP {code}")),
        e => Failure::Retry(format!("{url}: {e}")),
    })?;
    if response.status() == 304 {
        return Ok(Fetched::NotModified);
    }
    let new_etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut body = response.into_body().into_reader().take(MAX_DOWNLOAD + 1);
    let n = std::io::copy(&mut body, out).map_err(|e| Failure::Retry(format!("{url}: {e}")))?;
    if n > MAX_DOWNLOAD {
        return Err(Failure::Final(format!(
            "{url}: download exceeds the size limit"
        )));
    }
    Ok(Fetched::Downloaded { etag: new_etag })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Updates the database in `dir` for `ecosystems`, fetching each export with `fetch`.
/// `progress` is called before each download. Unless `force` is set, the stored ETag is
/// sent so that unchanged exports are skipped.
pub fn update<F, P>(
    dir: &Path,
    ecosystems: &[&str],
    source: &str,
    force: bool,
    fetch: F,
    mut progress: P,
) -> Result<Updated, String>
where
    F: Fn(&str, Option<&str>, &mut File) -> Result<Fetched, String>,
    P: FnMut(&str, &str),
{
    for eco in ecosystems {
        if !ECOSYSTEMS.contains(eco) {
            return Err(format!("unsupported ecosystem: {eco}"));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut metadata = read_metadata(dir).unwrap_or_default();
    metadata.schema = SCHEMA;
    let mut unchanged = Vec::new();

    for eco in ecosystems {
        // Ecosystem names can contain spaces (`Rocky Linux`).
        let url = format!(
            "{}/{}/all.zip",
            source.trim_end_matches('/'),
            eco.replace(' ', "%20")
        );
        progress(eco, &url);
        // Only trust the ETag if the converted file is still there and from this source.
        let previous = metadata.ecosystems.get(*eco).cloned();
        let etag = previous
            .as_ref()
            .filter(|p| !force && p.source == url && ecosystem_file(dir, eco).is_file())
            .and_then(|p| p.etag.clone());
        let part = dir.join(format!(".{eco}.zip.part"));
        let result = (|| {
            let mut file = File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
            let new_etag = match fetch(&url, etag.as_deref(), &mut file)? {
                Fetched::Downloaded { etag } => etag,
                Fetched::NotModified => {
                    let mut info = previous.clone().ok_or_else(|| {
                        format!("{url}: server reported no change for an unknown export")
                    })?;
                    info.checked_at = now();
                    return Ok::<_, String>((info, false));
                }
            };
            drop(file);
            let file = File::open(&part).map_err(|e| format!("{}: {e}", part.display()))?;
            let (advisories, skipped) =
                convert_zip(std::io::BufReader::new(file)).map_err(|e| format!("{url}: {e}"))?;
            let json = serde_json::to_vec(&advisories).map_err(|e| e.to_string())?;
            write_atomic(&ecosystem_file(dir, eco), &json)?;
            let time = now();
            Ok((
                EcosystemInfo {
                    advisories: advisories.len(),
                    skipped,
                    updated_at: time,
                    source: url.clone(),
                    etag: new_etag,
                    checked_at: time,
                },
                true,
            ))
        })();
        let _ = std::fs::remove_file(&part);
        let (info, changed) = result?;
        if !changed {
            unchanged.push(eco.to_string());
        }
        metadata.ecosystems.insert(eco.to_string(), info);
        let json = serde_json::to_vec_pretty(&metadata).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(METADATA_FILE), &json)?;
    }
    Ok(Updated {
        metadata,
        unchanged,
    })
}

/// Loads the stored advisories for `ecosystems`. Ecosystems never downloaded are reported
/// in the second value.
pub fn load(dir: &Path, ecosystems: &[&str]) -> Result<(Vec<Advisory>, Vec<String>), String> {
    let mut advisories = Vec::new();
    let mut missing = Vec::new();
    for eco in ecosystems {
        let path = ecosystem_file(dir, eco);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let list: Vec<Advisory> = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("{}: corrupt database file: {e}", path.display()))?;
                advisories.extend(list);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(eco.to_string()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok((advisories, missing))
}

/// Formats seconds since the Unix epoch as `YYYY-MM-DD HH:MM UTC`.
pub fn format_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;

    fn make_zip(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in entries {
                w.start_file(*name, opts).unwrap();
                w.write_all(body.as_bytes()).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    const MS: &str = r#"{"id":"T-1","affected":[{"package":{"ecosystem":"npm","name":"ms"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}"#;

    #[test]
    fn converts_zip_and_skips_bad_entries() {
        let zip = make_zip(&[
            ("T-1.json", MS),
            ("README.txt", "not an advisory"),
            ("broken.json", "{"),
            ("T-0.json", r#"{"id":"T-0"}"#),
        ]);
        let (advisories, skipped) = convert_zip(Cursor::new(zip)).unwrap();
        let ids: Vec<_> = advisories.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["T-0", "T-1"]);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn rejects_non_zip() {
        assert!(convert_zip(Cursor::new(b"not a zip".to_vec())).is_err());
    }

    #[test]
    fn update_then_load() {
        let dir = std::env::temp_dir().join(format!("haris-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let zip = make_zip(&[("T-1.json", MS)]);
        let mut urls = Vec::new();
        let meta = update(
            &dir,
            &["npm"],
            "https://example.invalid/",
            false,
            |_, _, file| {
                file.write_all(&zip).map_err(|e| e.to_string())?;
                Ok(Fetched::Downloaded { etag: None })
            },
            |eco, url| urls.push(format!("{eco} {url}")),
        )
        .unwrap()
        .metadata;
        assert_eq!(urls, ["npm https://example.invalid/npm/all.zip"]);
        assert_eq!(meta.ecosystems["npm"].advisories, 1);
        assert_eq!(read_metadata(&dir).unwrap(), meta);

        let (advisories, missing) = load(&dir, &["npm", "crates.io"]).unwrap();
        assert_eq!(advisories.len(), 1);
        assert_eq!(missing, ["crates.io"]);
        // No temporary files are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.') || n.ends_with(".tmp"))
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn rejects_unknown_ecosystem() {
        let dir = std::env::temp_dir().join("haris-db-unused");
        let err = update(
            &dir,
            &["../evil"],
            DEFAULT_SOURCE,
            false,
            |_, _, _| Ok(Fetched::NotModified),
            |_, _| {},
        );
        assert!(err.unwrap_err().contains("unsupported ecosystem"));
    }

    #[test]
    fn unchanged_exports_are_not_downloaded_again() {
        let dir = std::env::temp_dir().join(format!("haris-db-etag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let zip = make_zip(&[("T-1.json", MS)]);
        let sent = std::cell::RefCell::new(Vec::new());
        // A server that answers 304 when the ETag matches.
        let server = |_: &str, etag: Option<&str>, file: &mut File| {
            sent.borrow_mut().push(etag.map(str::to_string));
            if etag == Some("\"v1\"") {
                return Ok(Fetched::NotModified);
            }
            file.write_all(&zip).map_err(|e| e.to_string())?;
            Ok(Fetched::Downloaded {
                etag: Some("\"v1\"".into()),
            })
        };
        let run = |force: bool| update(&dir, &["npm"], DEFAULT_SOURCE, force, server, |_, _| {});

        let first = run(false).unwrap();
        assert!(first.unchanged.is_empty());
        assert_eq!(
            first.metadata.ecosystems["npm"].etag.as_deref(),
            Some("\"v1\"")
        );
        let second = run(false).unwrap();
        assert_eq!(second.unchanged, ["npm"]);
        assert_eq!(second.metadata.ecosystems["npm"].advisories, 1);
        // Forced, or with the converted file gone, the export is downloaded in full.
        assert!(run(true).unwrap().unchanged.is_empty());
        std::fs::remove_file(dir.join("npm.json")).unwrap();
        assert!(run(false).unwrap().unchanged.is_empty());
        assert_eq!(load(&dir, &["npm"]).unwrap().0.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
        let sent = sent.borrow();
        assert_eq!(*sent, [None, Some("\"v1\"".to_string()), None, None]);
    }

    #[test]
    fn old_metadata_without_etags_still_loads() {
        let old = r#"{"schema":1,"ecosystems":{"npm":{"advisories":2,"skipped":0,
            "updated_at":5,"source":"https://x/npm/all.zip"}}}"#;
        let meta: Metadata = serde_json::from_str(old).unwrap();
        assert_eq!(meta.ecosystems["npm"].etag, None);
        assert_eq!(meta.ecosystems["npm"].checked_at, 0);
    }

    #[test]
    fn formats_times() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_796_342_400), "2026-12-04 00:00 UTC");
        assert_eq!(format_time(951_782_400 + 3_660), "2000-02-29 01:01 UTC");
    }
}
