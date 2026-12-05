//! BerkeleyDB hash databases (`Packages`), used before rpm 4.16.
//!
//! Page 0 is the hash metadata page. Hash pages hold key/value index pairs; each value
//! that is an off-page item points to a chain of overflow pages holding the header blob.

use crate::Error;

const HASH_MAGIC: u32 = 0x0006_1561;
const HASH_MAGIC_BE: u32 = 0x6115_0600;
const PAGE_HEADER_SIZE: usize = 26;
const HASH_UNSORTED_PAGE: u8 = 2;
const HASH_OFF_INDEX_PAGE: u8 = 3;
const OVERFLOW_PAGE: u8 = 7;
const HASH_METADATA_PAGE: u8 = 8;
const HASH_PAGE: u8 = 13;
const HASH_OFF_PAGE_SIZE: usize = 12;
const VALID_PAGE_SIZES: [u32; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

#[derive(Clone, Copy)]
struct Order {
    big: bool,
}

impl Order {
    fn u16(self, b: &[u8], at: usize) -> u16 {
        let v = [b[at], b[at + 1]];
        if self.big {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        }
    }

    fn u32(self, b: &[u8], at: usize) -> u32 {
        let v = [b[at], b[at + 1], b[at + 2], b[at + 3]];
        if self.big {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }
    }
}

struct PageHeader {
    next_page: u32,
    entries: u16,
    free_area_offset: u16,
    page_type: u8,
}

fn page_header(page: &[u8], order: Order) -> PageHeader {
    PageHeader {
        next_page: order.u32(page, 16),
        entries: order.u16(page, 20),
        free_area_offset: order.u16(page, 22),
        page_type: page[25],
    }
}

fn page(data: &[u8], number: u32, size: u32) -> Result<&[u8], Error> {
    // Page offsets are 32-bit, as in the reference reader.
    let start = size.wrapping_mul(number) as usize;
    if start >= data.len() {
        return Err(Error(format!("failed to read page={number}: end of file")));
    }
    data.get(start..start + size as usize)
        .ok_or_else(|| Error(format!("short page size: {size}!={}", data.len() - start)))
}

pub fn read(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    if data.len() < 512 {
        return Err(Error(
            "failed to read metadata: unexpected end of file".into(),
        ));
    }
    let mut order = Order { big: false };
    if order.u32(data, 12) == HASH_MAGIC_BE {
        order.big = true;
    }
    let magic = order.u32(data, 12);
    let page_size = order.u32(data, 20);
    let encryption = data[24];
    let page_type = data[25];
    let last_page = order.u32(data, 32);
    if encryption != 0 {
        return Err(Error(format!(
            "unexpected encryption algorithm: {encryption}"
        )));
    }
    if magic != HASH_MAGIC {
        return Err(Error(format!("unexpected DB magic number: {magic}")));
    }
    if page_type != HASH_METADATA_PAGE {
        return Err(Error(format!("unexpected page type: {page_type}")));
    }
    if !VALID_PAGE_SIZES.contains(&page_size) {
        return Err(Error(format!("unexpected page size: {page_size}")));
    }

    let mut blobs = Vec::new();
    for number in 0..=last_page {
        let page_data = page(data, number, page_size)?;
        let header = page_header(page_data, order);
        if header.page_type != HASH_UNSORTED_PAGE && header.page_type != HASH_PAGE {
            continue;
        }
        for index in value_indexes(page_data, header.entries, order)? {
            let index = index as usize;
            let kind = *page_data
                .get(index)
                .ok_or_else(|| Error(format!("invalid hash index: {index}")))?;
            if kind != HASH_OFF_INDEX_PAGE {
                continue;
            }
            blobs.push(value_content(data, page_data, index, page_size, order)?);
        }
    }
    Ok(blobs)
}

/// Offsets of the values in a hash page's key/value index pairs.
fn value_indexes(page: &[u8], entries: u16, order: Order) -> Result<Vec<u16>, Error> {
    if !entries.is_multiple_of(2) {
        return Err(Error(format!(
            "invalid hash index: entries should only come in pairs ({entries})"
        )));
    }
    let size = entries as usize * 2;
    let index = page
        .get(PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + size)
        .ok_or_else(|| Error(format!("invalid hash index: {entries} entries")))?;
    Ok((2..size).step_by(4).map(|i| order.u16(index, i)).collect())
}

/// Follows an off-page item's overflow chain and joins its pages.
fn value_content(
    data: &[u8],
    page_data: &[u8],
    index: usize,
    page_size: u32,
    order: Order,
) -> Result<Vec<u8>, Error> {
    let entry = page_data
        .get(index..index + HASH_OFF_PAGE_SIZE)
        .ok_or_else(|| Error("invalid off-page entry".into()))?;
    let mut number = order.u32(entry, 4);
    let mut value = Vec::new();
    // A chain longer than the file has pages must loop.
    let max_pages = data.len() / page_size as usize;
    let mut followed = 0;
    while number != 0 {
        followed += 1;
        if followed > max_pages {
            return Err(Error("overflow page chain does not end".into()));
        }
        let current = page(data, number, page_size)?;
        let header = page_header(current, order);
        if header.page_type != OVERFLOW_PAGE {
            // The reference reader loops forever here; stop with an error instead.
            return Err(Error(format!("page={number} is not an overflow page")));
        }
        let bytes = if header.next_page == 0 {
            current
                .get(PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + header.free_area_offset as usize)
                .ok_or_else(|| Error(format!("invalid free area offset on page={number}")))?
        } else {
            &current[PAGE_HEADER_SIZE..]
        };
        value.extend_from_slice(bytes);
        number = header.next_page;
    }
    Ok(value)
}
