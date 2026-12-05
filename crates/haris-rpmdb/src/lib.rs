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
    } else if let Some(blobs) = ndb::read(&data)? {
        blobs
    } else {
        bdb::read(&data)?
    };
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
