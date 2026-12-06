//! Reader for RPM package databases.
//!
//! Three on-disk formats are supported, tried in this order:
//! - SQLite (`rpmdb.sqlite`, RHEL 9, Fedora 33+, Azure Linux);
//! - NDB (`Packages.db`, SUSE);
//! - BerkeleyDB hash (`Packages`, RHEL/CentOS 5 to 8, Amazon Linux 2).
//!
//! Each database stores one header blob per installed package; [`header`] parses the
//! blob and [`package`] reads the fields Haris needs from it.

use std::fmt;
use std::path::Path;

mod bdb;
pub mod header;
mod ndb;
pub mod package;
mod sqlite;

pub use package::PackageInfo;

/// Why a database could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}

/// Lists the packages in the database at `path`, in database order.
pub fn list_packages(path: &Path) -> Result<Vec<PackageInfo>, Error> {
    let data = std::fs::read(path)?;
    let blobs = if sqlite::is_sqlite(&data)? {
        sqlite::read(path)?
    } else {
        read_blobs(&data)?
    };
    packages(&blobs)
}

/// Lists the packages in a database held in memory (e.g. read from an image layer).
/// SQLite databases are written to a temporary file to be opened.
pub fn list_packages_from_bytes(data: &[u8]) -> Result<Vec<PackageInfo>, Error> {
    if !sqlite::is_sqlite(data)? {
        return packages(&read_blobs(data)?);
    }
    let dir = temp_dir()?;
    let path = dir.join("rpmdb.sqlite");
    let result = std::fs::write(&path, data)
        .map_err(Error::from)
        .and_then(|()| sqlite::read(&path));
    let _ = std::fs::remove_dir_all(&dir);
    packages(&result?)
}

/// A new private directory under the system temporary directory.
fn temp_dir() -> Result<std::path::PathBuf, Error> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = base.join(format!("haris-rpmdb-{}-{n}-{nanos}", std::process::id()));
        // create_dir fails if it exists, so the directory is ours alone.
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error("could not create a temporary directory".into()))
}

fn read_blobs(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    match ndb::read(data)? {
        Some(blobs) => Ok(blobs),
        None => bdb::read(data),
    }
}

fn packages(blobs: &[Vec<u8>]) -> Result<Vec<PackageInfo>, Error> {
    blobs
        .iter()
        .map(|blob| {
            let entries = header::import(blob)
                .map_err(|e| Error(format!("error during importing header: {e}")))?;
            PackageInfo::from_entries(&entries)
                .map_err(|e| Error(format!("invalid package info: {e}")))
        })
        .collect()
}
