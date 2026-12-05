//! RPM header blobs: an index of tagged entries followed by a data store.
//!
//! Layout: `il` (entry count) and `dl` (data length) as big-endian u32, then `il`
//! 16-byte entries (tag, type, offset, count, all big-endian), then `dl` bytes of data.
//! The first entry may be a region tag whose trailer says how many entries belong to it;
//! later "dribble" entries override region entries with the same tag.

use std::collections::HashMap;

use crate::Error;

pub const RPMTAG_HEADERIMAGE: i32 = 61;
pub const RPMTAG_HEADERSIGNATURES: i32 = 62;
pub const RPMTAG_HEADERIMMUTABLE: i32 = 63;
pub const HEADER_I18NTABLE: i32 = 100;

pub const RPM_NULL_TYPE: u32 = 0;
pub const RPM_INT16_TYPE: u32 = 3;
pub const RPM_INT32_TYPE: u32 = 4;
pub const RPM_STRING_TYPE: u32 = 6;
pub const RPM_BIN_TYPE: u32 = 7;
pub const RPM_STRING_ARRAY_TYPE: u32 = 8;
pub const RPM_I18NSTRING_TYPE: u32 = 9;
const RPM_MAX_TYPE: u32 = 9;

/// Size of one index entry, also the length of a region tag's data.
const ENTRY_SIZE: i32 = 16;
const HEADER_MAX_BYTES: i32 = 256 * 1024 * 1024;

const TYPE_SIZES: [i32; 16] = [0, 1, 1, 2, 4, 8, -1, 1, -1, -1, 0, 0, 0, 0, 0, 0];
const TYPE_ALIGN: [i32; 16] = [1, 1, 1, 2, 4, 8, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0];

fn type_size(t: u32) -> i32 {
    TYPE_SIZES.get(t as usize).copied().unwrap_or(0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EntryInfo {
    tag: i32,
    kind: u32,
    offset: i32,
    count: u32,
}

impl EntryInfo {
    fn read(b: &[u8]) -> EntryInfo {
        let be = |i: usize| [b[i], b[i + 1], b[i + 2], b[i + 3]];
        EntryInfo {
            tag: i32::from_be_bytes(be(0)),
            kind: u32::from_be_bytes(be(4)),
            offset: i32::from_be_bytes(be(8)),
            count: u32::from_be_bytes(be(12)),
        }
    }
}

/// One tag and its raw data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub tag: i32,
    pub kind: u32,
    pub count: u32,
    pub length: usize,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
struct Blob {
    pe_list: Vec<EntryInfo>,
    il: i32,
    dl: i32,
    data_start: i32,
    data_end: i32,
    region_tag: i32,
    ril: i32,
    rdl: i32,
}

fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}

/// Parses a header blob into its entries.
pub fn import(data: &[u8]) -> Result<Vec<IndexEntry>, Error> {
    let blob = init(data)?;
    import_entries(&blob, data)
}

fn read_i32(data: &[u8], at: usize) -> Option<i32> {
    data.get(at..at + 4)
        .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn init(data: &[u8]) -> Result<Blob, Error> {
    let il = read_i32(data, 0).ok_or_else(|| err("invalid index length"))?;
    let dl = read_i32(data, 4).ok_or_else(|| err("invalid data length"))?;
    let mut blob = Blob {
        il,
        dl,
        ..Blob::default()
    };
    blob.data_start = 8i32.wrapping_add(il.wrapping_mul(ENTRY_SIZE));
    let pvlen = blob.data_start.wrapping_add(dl);
    blob.data_end = blob.data_start.wrapping_add(dl);
    if il < 1 {
        return Err(err("region no tags error"));
    }
    // Entries that do not fit in the data stay zeroed, as in rpm.
    blob.pe_list = (0..il as usize)
        .map(|i| {
            let at = 8 + i * ENTRY_SIZE as usize;
            data.get(at..at + ENTRY_SIZE as usize)
                .map(EntryInfo::read)
                .unwrap_or_default()
        })
        .collect();
    if pvlen >= HEADER_MAX_BYTES {
        return Err(err(format!(
            "blob size({pvlen}) BAD, 8 + 16 * il({il}) + dl({dl})"
        )));
    }
    verify_region(&mut blob, data)?;
    verify_info(&blob, data)?;
    Ok(blob)
}

fn out_of_range(dl: i32, offset: i32) -> bool {
    offset < 0 || offset > dl
}

fn verify_region(blob: &mut Blob, data: &[u8]) -> Result<(), Error> {
    let mut einfo = blob.pe_list[0];
    let region_tag = if matches!(
        einfo.tag,
        RPMTAG_HEADERIMAGE | RPMTAG_HEADERSIGNATURES | RPMTAG_HEADERIMMUTABLE
    ) {
        einfo.tag
    } else {
        0
    };
    if einfo.tag != region_tag {
        return Ok(());
    }
    if !(einfo.kind == RPM_BIN_TYPE && einfo.count == ENTRY_SIZE as u32) {
        return Err(err("invalid region tag"));
    }
    if out_of_range(blob.dl, einfo.offset.wrapping_add(ENTRY_SIZE)) {
        return Err(err("invalid region offset"));
    }
    let region_end = blob.data_start.wrapping_add(einfo.offset);
    if region_end < 0
        || region_end > data.len() as i32
        || region_end + ENTRY_SIZE > data.len() as i32
    {
        return Err(err("invalid region offset"));
    }
    let trailer = EntryInfo::read(&data[region_end as usize..(region_end + ENTRY_SIZE) as usize]);
    blob.rdl = region_end + ENTRY_SIZE - blob.data_start;
    if region_tag == RPMTAG_HEADERSIGNATURES && einfo.tag == RPMTAG_HEADERIMAGE {
        einfo.tag = RPMTAG_HEADERSIGNATURES;
    }
    if !(einfo.tag == region_tag && einfo.kind == RPM_BIN_TYPE && einfo.count == ENTRY_SIZE as u32)
    {
        return Err(err("invalid region trailer"));
    }
    let offset = trailer.offset.wrapping_neg();
    blob.ril = offset / ENTRY_SIZE;
    if offset % ENTRY_SIZE != 0
        || out_of_range(blob.il, blob.ril)
        || out_of_range(blob.dl, blob.rdl)
    {
        return Err(err(format!("invalid region size, region {region_tag}")));
    }
    blob.region_tag = region_tag;
    Ok(())
}

fn verify_info(blob: &Blob, data: &[u8]) -> Result<(), Error> {
    let skip = usize::from(blob.region_tag != 0);
    for info in &blob.pe_list[skip..] {
        // The reference implementation also intends an offset-order check, but it never
        // fires there (a shadowed variable), so it is left out to accept the same input.
        if info.tag < HEADER_I18NTABLE {
            return Err(err(format!("invalid tag info: {info:?}")));
        }
        if info.kind > RPM_MAX_TYPE {
            return Err(err(format!("invalid type info: {info:?}")));
        }
        if info.offset & (TYPE_ALIGN[info.kind as usize] - 1) != 0 {
            return Err(err(format!("invalid align info: {info:?}")));
        }
        if out_of_range(blob.dl, info.offset) {
            return Err(err(format!("invalid range info: {info:?}")));
        }
        let length = data_length(
            data,
            info.kind,
            info.count,
            blob.data_start.wrapping_add(info.offset),
            blob.data_end,
        );
        let end = info.offset.wrapping_add(length);
        if out_of_range(blob.dl, end) || length <= 0 {
            return Err(err(format!("invalid data length info: {info:?}")));
        }
    }
    Ok(())
}

fn import_entries(blob: &Blob, data: &[u8]) -> Result<Vec<IndexEntry>, Error> {
    let first = blob.pe_list[0];
    let (entries, rdlen) = if first.tag >= HEADER_I18NTABLE {
        // An original v3 header: everything is one legacy region.
        region_swab(data, &blob.pe_list, 0, blob.data_start, blob.data_end)?
    } else {
        // A v4 header, or a v3 header upgraded with a legacy region.
        let ril = if first.offset == 0 { blob.il } else { blob.ril };
        let region = blob
            .pe_list
            .get(1..ril.max(1) as usize)
            .ok_or_else(|| err("invalid region length"))?;
        let (mut entries, mut rdlen) =
            region_swab(data, region, 0, blob.data_start, blob.data_end)?;
        if rdlen < 0 {
            return Err(err("invalid region length"));
        }
        if blob.ril < blob.pe_list.len() as i32 - 1 {
            let dribble = blob.pe_list.get(ril as usize..).unwrap_or_default();
            let (extra, len) = region_swab(data, dribble, rdlen, blob.data_start, blob.data_end)?;
            if len < 0 {
                return Err(err("invalid length of dribble entries"));
            }
            rdlen = len;
            // Later entries win for the same tag.
            let mut by_tag: HashMap<i32, IndexEntry> = HashMap::new();
            let mut order: Vec<i32> = Vec::new();
            for e in entries.into_iter().chain(extra) {
                if !by_tag.contains_key(&e.tag) {
                    order.push(e.tag);
                }
                by_tag.insert(e.tag, e);
            }
            entries = order
                .into_iter()
                .filter_map(|t| by_tag.remove(&t))
                .collect();
        }
        (entries, rdlen + ENTRY_SIZE)
    };
    if rdlen != blob.dl {
        return Err(err(format!(
            "the calculated length ({rdlen}) is different from the data length ({})",
            blob.dl
        )));
    }
    Ok(entries)
}

fn region_swab(
    data: &[u8],
    pe_list: &[EntryInfo],
    mut dl: i32,
    data_start: i32,
    data_end: i32,
) -> Result<(Vec<IndexEntry>, i32), Error> {
    let mut out = Vec::with_capacity(pe_list.len());
    for (i, info) in pe_list.iter().enumerate() {
        let start = data_start.wrapping_add(info.offset);
        if start >= data_end {
            return Err(err("invalid data offset"));
        }
        let length = if i + 1 < pe_list.len() && type_size(info.kind) == -1 {
            pe_list[i + 1].offset.wrapping_sub(info.offset)
        } else {
            data_length(data, info.kind, info.count, start, data_end)
        };
        if length < 0 {
            return Err(err("invalid data length"));
        }
        let end = start as i64 + length as i64;
        if start < 0 || start as usize > data.len() || end > data.len() as i64 {
            return Err(err("invalid data length"));
        }
        out.push(IndexEntry {
            tag: info.tag,
            kind: info.kind,
            count: info.count,
            length: length as usize,
            data: data[start as usize..end as usize].to_vec(),
        });
        dl = dl.wrapping_add(length + align_diff(info.kind, dl as u32));
    }
    Ok((out, dl))
}

fn data_length(data: &[u8], kind: u32, count: u32, start: i32, data_end: i32) -> i32 {
    match kind {
        RPM_STRING_TYPE => {
            if count != 1 {
                return -1;
            }
            str_tag_len(data, 1, start, data_end)
        }
        RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE => str_tag_len(data, count, start, data_end),
        _ => {
            let size = type_size(kind);
            if size == -1 {
                return -1;
            }
            let length = TYPE_SIZES[(kind & 0xf) as usize] as i64 * count as i64;
            if length < 0
                || length > i32::MAX as i64
                || (data_end > 0 && start as i64 + length > data_end as i64)
            {
                return -1;
            }
            length as i32
        }
    }
}

fn align_diff(kind: u32, align_size: u32) -> i32 {
    let size = type_size(kind);
    if size > 1 {
        let diff = size - (align_size as i64 % size as i64) as i32;
        if diff != size {
            return diff;
        }
    }
    0
}

/// Length of `count` NUL-terminated strings starting at `start`.
fn str_tag_len(data: &[u8], count: u32, start: i32, data_end: i32) -> i32 {
    if start >= data_end || data_end > data.len() as i32 || start < 0 {
        return -1;
    }
    let mut length: i32 = 0;
    for _ in 0..count {
        let offset = start + length;
        if offset > data.len() as i32 || offset > data_end {
            return -1;
        }
        let nul = data[offset as usize..data_end as usize]
            .iter()
            .position(|&b| b == 0)
            .map_or(-1, |p| p as i32);
        length += nul + 1;
    }
    length
}
