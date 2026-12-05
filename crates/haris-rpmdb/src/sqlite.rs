//! SQLite databases: one header blob per row of the `Packages` table.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::Error;

const MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub fn is_sqlite(data: &[u8]) -> Result<bool, Error> {
    let head = data
        .get(..16)
        .ok_or_else(|| Error("binary read error: unexpected EOF".into()))?;
    Ok(head == MAGIC)
}

/// `file:` URI that opens the database without writing next to it (no journal, no lock
/// files), since it is usually part of a scanned file system.
fn immutable_uri(path: &Path) -> String {
    let mut p = path.to_string_lossy().replace('\\', "/");
    if p.as_bytes().get(1) == Some(&b':') {
        p.insert(0, '/');
    }
    let mut uri = String::from("file:");
    for c in p.chars() {
        match c {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3f"),
            '#' => uri.push_str("%23"),
            c => uri.push(c),
        }
    }
    uri + "?immutable=1"
}

pub fn read(path: &Path) -> Result<Vec<Vec<u8>>, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(immutable_uri(path), flags)
        .map_err(|e| Error(format!("failed to open sqlite3: {e}")))?;
    let mut stmt = conn
        .prepare("SELECT blob FROM Packages")
        .map_err(|e| Error(format!("failed to SELECT query: {e}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|e| Error(format!("failed to SELECT query: {e}")))?;
    rows.map(|r| r.map_err(|e| Error(format!("failed to Scan Row: {e}"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_escapes_and_keeps_drive_letters() {
        assert_eq!(
            immutable_uri(Path::new("/var/lib/rpm/rpmdb.sqlite")),
            "file:/var/lib/rpm/rpmdb.sqlite?immutable=1"
        );
        assert_eq!(
            immutable_uri(Path::new(r"C:\a%b\c#?.db")),
            "file:/C:/a%25b/c%23%3f.db?immutable=1"
        );
    }
}
