//! NDB databases (`Packages.db`), rpm's own format, used by SUSE.
//!
//! A 32-byte header gives the number of 4 KiB slot pages. Each 16-byte slot names a
//! package index and the block (in 16-byte units) holding its blob header and blob.

use crate::Error;

const HEADER_MAGIC: u32 = u32::from_le_bytes(*b"RpmP");
const SLOT_MAGIC: u32 = u32::from_le_bytes(*b"Slot");
const BLOB_MAGIC: u32 = u32::from_le_bytes(*b"BlbS");
const SLOTS_PER_PAGE: usize = 4096 / 16;
const MAX_SLOT_PAGES: u32 = 2048;
const HEADER_SIZE: usize = 32;
const BLOCK_SIZE: usize = 16;

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The blobs, or `None` when the data is not an NDB database.
pub fn read(data: &[u8]) -> Result<Option<Vec<Vec<u8>>>, Error> {
    if data.len() < HEADER_SIZE {
        return Err(Error("failed to read metadata: unexpected EOF".into()));
    }
    let field = |i: usize| u32_at(data, i * 4).unwrap_or_default();
    let (magic, version, slot_pages) = (field(0), field(1), field(3));
    if magic != HEADER_MAGIC || slot_pages == 0 || version != 0 {
        return Ok(None);
    }
    if slot_pages > MAX_SLOT_PAGES {
        return Err(Error(format!("slot page limit exceeded: {slot_pages:x}")));
    }
    // The header takes the place of the first two slots.
    let count = slot_pages as usize * SLOTS_PER_PAGE - 2;
    if data.len() < HEADER_SIZE + count * BLOCK_SIZE {
        return Err(Error(
            "failed to read NDB slot pages: unexpected EOF".into(),
        ));
    }
    let mut blobs = Vec::new();
    for i in 0..count {
        let at = HEADER_SIZE + i * BLOCK_SIZE;
        let slot = |k: usize| u32_at(data, at + k * 4).unwrap_or_default();
        let (slot_magic, pkg_index, blk_offset) = (slot(0), slot(1), slot(2));
        if slot_magic != SLOT_MAGIC {
            return Err(Error(format!("bad slot Magic: {slot_magic:x}")));
        }
        if pkg_index == 0 {
            continue;
        }
        let start = blk_offset as usize * BLOCK_SIZE;
        let blob = |k: usize| {
            u32_at(data, start + k * 4).ok_or_else(|| Error("unexpected end of file".into()))
        };
        let (blob_magic, blob_index, blob_len) = (blob(0)?, blob(1)?, blob(3)?);
        if blob_magic != BLOB_MAGIC {
            return Err(Error(format!(
                "unexpected NDB blob Magic for pkg {pkg_index}: {blob_magic:x}"
            )));
        }
        if blob_index != pkg_index {
            return Err(Error(format!(
                "failed to find NDB blob for pkg {pkg_index}"
            )));
        }
        let body = start + BLOCK_SIZE;
        if body >= data.len() && blob_len > 0 {
            return Err(Error("unexpected end of file".into()));
        }
        let end = body.saturating_add(blob_len as usize).min(data.len());
        let mut value = data[body.min(end)..end].to_vec();
        // A short read leaves the rest of the buffer zeroed.
        value.resize(blob_len as usize, 0);
        blobs.push(value);
    }
    Ok(Some(blobs))
}
