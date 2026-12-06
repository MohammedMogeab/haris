//! Minimal readers for executable formats (ELF, PE, Mach-O): the headers, segments,
//! sections and symbols needed to find embedded dependency information. Malformed files
//! are rejected rather than read partially.

/// A segment or section: where its bytes are in memory and in the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    /// Virtual address.
    pub addr: u64,
    /// Size in memory.
    pub mem_size: u64,
    /// Offset of the bytes in the file.
    pub offset: u64,
    /// Number of bytes in the file.
    pub file_size: u64,
    /// ELF program header type, ELF section type, PE characteristics, or Mach-O
    /// `maxprot << 32 | initprot`, depending on the format.
    pub kind: u64,
    /// ELF segment flags.
    pub flags: u64,
}

/// An ELF symbol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub section: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Elf,
    Pe { image_base: u64 },
    MachO,
}

/// A parsed executable.
#[derive(Debug, Clone)]
pub struct Exe<'a> {
    pub data: &'a [u8],
    pub format: Format,
    /// ELF program headers or Mach-O segments, in file order.
    pub segments: Vec<Region>,
    /// Sections, in file order (for ELF, index 0 is the null section).
    pub sections: Vec<Region>,
    /// ELF `.symtab` symbols, without the null symbol; `None` when there is no table.
    pub symbols: Option<Vec<Symbol>>,
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, d: &[u8], at: usize) -> Option<u64> {
        let b = d.get(at..at + 2)?;
        Some(u64::from(if self.big {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        }))
    }

    fn u32(self, d: &[u8], at: usize) -> Option<u64> {
        let b: [u8; 4] = d.get(at..at + 4)?.try_into().ok()?;
        Some(u64::from(if self.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }))
    }

    fn u64(self, d: &[u8], at: usize) -> Option<u64> {
        let b: [u8; 8] = d.get(at..at + 8)?.try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }

    /// A 4- or 8-byte word.
    fn word(self, d: &[u8], at: usize, wide: bool) -> Option<u64> {
        if wide {
            self.u64(d, at)
        } else {
            self.u32(d, at)
        }
    }
}

fn cstr(d: &[u8], at: usize) -> String {
    let Some(rest) = d.get(at..) else {
        return String::new();
    };
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

const SHT_SYMTAB: u64 = 2;
const SHT_NOBITS: u64 = 8;

fn parse_elf(data: &[u8]) -> Option<Exe<'_>> {
    let wide = match data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let e = Endian {
        big: match data.get(5)? {
            1 => false,
            2 => true,
            _ => return None,
        },
    };
    let (phoff, shoff, rest) = if wide {
        (e.u64(data, 0x20)?, e.u64(data, 0x28)?, 0x34)
    } else {
        (e.u32(data, 0x1c)?, e.u32(data, 0x20)?, 0x28)
    };
    let phentsize = e.u16(data, rest + 2)? as usize;
    let phnum = e.u16(data, rest + 4)? as usize;
    let shentsize = e.u16(data, rest + 6)? as usize;
    let shnum = e.u16(data, rest + 8)? as usize;
    let shstrndx = e.u16(data, rest + 10)? as usize;

    let mut segments = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let at = (phoff as usize).checked_add(i.checked_mul(phentsize)?)?;
        let seg = if wide {
            Region {
                kind: e.u32(data, at)?,
                flags: e.u32(data, at + 4)?,
                offset: e.u64(data, at + 8)?,
                addr: e.u64(data, at + 16)?,
                file_size: e.u64(data, at + 32)?,
                mem_size: e.u64(data, at + 40)?,
                name: String::new(),
            }
        } else {
            Region {
                kind: e.u32(data, at)?,
                offset: e.u32(data, at + 4)?,
                addr: e.u32(data, at + 8)?,
                file_size: e.u32(data, at + 16)?,
                mem_size: e.u32(data, at + 20)?,
                flags: e.u32(data, at + 24)?,
                name: String::new(),
            }
        };
        segments.push(seg);
    }

    struct RawSection {
        name_off: u64,
        kind: u64,
        addr: u64,
        offset: u64,
        size: u64,
        link: u64,
        entsize: u64,
    }
    let mut raw = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let at = (shoff as usize).checked_add(i.checked_mul(shentsize)?)?;
        raw.push(if wide {
            RawSection {
                name_off: e.u32(data, at)?,
                kind: e.u32(data, at + 4)?,
                addr: e.u64(data, at + 16)?,
                offset: e.u64(data, at + 24)?,
                size: e.u64(data, at + 32)?,
                link: e.u32(data, at + 40)?,
                entsize: e.u64(data, at + 56)?,
            }
        } else {
            RawSection {
                name_off: e.u32(data, at)?,
                kind: e.u32(data, at + 4)?,
                addr: e.u32(data, at + 12)?,
                offset: e.u32(data, at + 16)?,
                size: e.u32(data, at + 20)?,
                link: e.u32(data, at + 24)?,
                entsize: e.u32(data, at + 36)?,
            }
        });
    }
    let names_at = raw.get(shstrndx).map(|s| s.offset as usize);
    let sections: Vec<Region> = raw
        .iter()
        .map(|s| Region {
            name: names_at.map_or(String::new(), |n| {
                cstr(data, n.saturating_add(s.name_off as usize))
            }),
            addr: s.addr,
            mem_size: s.size,
            offset: s.offset,
            file_size: if s.kind == SHT_NOBITS { 0 } else { s.size },
            kind: s.kind,
            flags: 0,
        })
        .collect();

    let symbols = raw
        .iter()
        .find(|s| s.kind == SHT_SYMTAB)
        .and_then(|symtab| {
            let strtab = raw.get(symtab.link as usize)?;
            let entsize = if symtab.entsize == 0 {
                if wide { 24 } else { 16 }
            } else {
                symtab.entsize as usize
            };
            let count = (symtab.size as usize) / entsize;
            let mut syms = Vec::new();
            // Symbol 0 is the null symbol.
            for i in 1..count {
                let at = (symtab.offset as usize).checked_add(i * entsize)?;
                let (name_off, value, size, shndx) = if wide {
                    (
                        e.u32(data, at)?,
                        e.u64(data, at + 8)?,
                        e.u64(data, at + 16)?,
                        e.u16(data, at + 6)?,
                    )
                } else {
                    (
                        e.u32(data, at)?,
                        e.u32(data, at + 4)?,
                        e.u32(data, at + 8)?,
                        e.u16(data, at + 14)?,
                    )
                };
                syms.push(Symbol {
                    name: cstr(
                        data,
                        (strtab.offset as usize).saturating_add(name_off as usize),
                    ),
                    value,
                    size,
                    section: shndx as u16,
                });
            }
            Some(syms)
        });
    Some(Exe {
        data,
        format: Format::Elf,
        segments,
        sections,
        symbols,
    })
}

/// Machines accepted by the reference PE reader.
const PE_MACHINES: [u64; 8] = [0x8664, 0xaa64, 0x1c4, 0x14c, 0x5032, 0x5064, 0x5128, 0x0];

/// A string from a COFF string table (`offset` counts the 4-byte length prefix).
fn pe_string(table: &[u8], offset: u64) -> Option<String> {
    let start = offset.checked_sub(4)? as usize;
    if start > table.len() {
        return None;
    }
    Some(cstr(table, start))
}

fn parse_pe(data: &[u8]) -> Option<Exe<'_>> {
    let e = Endian { big: false };
    // The reference reads a 96-byte DOS header first.
    if data.len() < 96 {
        return None;
    }
    let pe_off = e.u32(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let machine = e.u16(data, coff)?;
    if !PE_MACHINES.contains(&machine) {
        return None;
    }
    let nsections = e.u16(data, coff + 2)? as usize;
    let symtab = e.u32(data, coff + 8)?;
    let nsyms = e.u32(data, coff + 12)?;
    let opt_size = e.u16(data, coff + 16)? as usize;

    // String table and symbols: only read to reject files the reference rejects.
    let mut strings: &[u8] = &[];
    if symtab > 0 {
        let at = (symtab as u32).wrapping_add(18u32.wrapping_mul(nsyms as u32)) as usize;
        let len = e.u32(data, at)?;
        if len > 4 {
            strings = data.get(at + 4..at + len as usize)?;
        }
    }
    if symtab != 0 && nsyms > 0 {
        let table =
            data.get(symtab as usize..(symtab as usize).checked_add(18 * nsyms as usize)?)?;
        let mut aux = 0u8;
        for sym in table.chunks(18) {
            if aux > 0 {
                aux -= 1;
                continue;
            }
            if sym[..4] == [0, 0, 0, 0] {
                pe_string(strings, e.u32(sym, 4)?)?;
            }
            aux = sym[17];
        }
    }

    let opt = coff + 20;
    let mut image_base = 0;
    if opt_size > 0 {
        if opt_size < 2 {
            return None;
        }
        let (min, dirs_at) = match e.u16(data, opt)? {
            0x10b => {
                image_base = e.u32(data, opt + 28)?;
                (96usize, opt + 92)
            }
            0x20b => {
                image_base = e.u64(data, opt + 24)?;
                (112usize, opt + 108)
            }
            _ => return None,
        };
        if opt_size < min {
            return None;
        }
        let ndirs = e.u32(data, dirs_at)?;
        if (opt_size - min) as u64 != ndirs * 8 {
            return None;
        }
        data.get(opt + min..opt + opt_size)?;
    }
    let table = opt + opt_size;
    let mut sections = Vec::with_capacity(nsections);
    for i in 0..nsections {
        let at = table + i * 40;
        let raw_name = data.get(at..at + 8)?;
        let name = if raw_name[0] == b'/' {
            let digits = cstr(raw_name, 1);
            let n: i64 = digits.parse().ok()?;
            pe_string(strings, n as u32 as u64)?
        } else {
            cstr(raw_name, 0)
        };
        let nrelocs = e.u16(data, at + 32)? as usize;
        if nrelocs > 0 {
            let relocs = e.u32(data, at + 24)? as usize;
            data.get(relocs..relocs.checked_add(10 * nrelocs)?)?;
        }
        let raw_ptr = e.u32(data, at + 20)?;
        sections.push(Region {
            name,
            mem_size: e.u32(data, at + 8)?,
            addr: e.u32(data, at + 12)?,
            file_size: e.u32(data, at + 16)?,
            offset: raw_ptr,
            kind: e.u32(data, at + 36)?,
            // A section without raw data cannot be read.
            flags: u64::from(raw_ptr == 0),
        });
    }
    Some(Exe {
        data,
        format: Format::Pe { image_base },
        segments: Vec::new(),
        sections,
        symbols: None,
    })
}

const LC_SEGMENT: u64 = 0x1;
const LC_SEGMENT_64: u64 = 0x19;

fn fixed_name(d: &[u8], at: usize) -> Option<String> {
    let b = d.get(at..at + 16)?;
    let end = b.iter().position(|&c| c == 0).unwrap_or(16);
    Some(String::from_utf8_lossy(&b[..end]).into_owned())
}

fn parse_macho(data: &[u8]) -> Option<Exe<'_>> {
    let magic = Endian { big: true }.u32(data, 0)?;
    let (e, wide) = match magic {
        0xfeedface => (Endian { big: true }, false),
        0xfeedfacf => (Endian { big: true }, true),
        0xcefaedfe => (Endian { big: false }, false),
        0xcffaedfe => (Endian { big: false }, true),
        _ => return None,
    };
    let ncmds = e.u32(data, 16)? as usize;
    let mut at = if wide { 32 } else { 28 };
    let mut segments = Vec::new();
    let mut sections = Vec::new();
    for _ in 0..ncmds {
        let cmd = e.u32(data, at)?;
        let size = e.u32(data, at + 4)? as usize;
        if size < 8 {
            return None;
        }
        if cmd == LC_SEGMENT_64 || cmd == LC_SEGMENT {
            let w = cmd == LC_SEGMENT_64;
            let step = if w { 8 } else { 4 };
            let name = fixed_name(data, at + 8)?;
            let mut p = at + 24;
            let vmaddr = e.word(data, p, w)?;
            p += step;
            let vmsize = e.word(data, p, w)?;
            p += step;
            let fileoff = e.word(data, p, w)?;
            p += step;
            let filesize = e.word(data, p, w)?;
            p += step;
            let maxprot = e.u32(data, p)?;
            let initprot = e.u32(data, p + 4)?;
            let nsects = e.u32(data, p + 8)? as usize;
            segments.push(Region {
                name,
                addr: vmaddr,
                mem_size: vmsize,
                offset: fileoff,
                file_size: filesize,
                kind: (maxprot << 32) | initprot,
                flags: 0,
            });
            let mut s = p + 16;
            for _ in 0..nsects {
                let sname = fixed_name(data, s)?;
                let addr = e.word(data, s + 32, w)?;
                let ssize = e.word(data, s + 32 + step, w)?;
                let offset = e.u32(data, s + 32 + 2 * step)?;
                sections.push(Region {
                    name: sname,
                    addr,
                    mem_size: ssize,
                    offset,
                    file_size: ssize,
                    kind: 0,
                    flags: 0,
                });
                s += if w { 80 } else { 68 };
            }
        }
        at = at.checked_add(size)?;
    }
    Some(Exe {
        data,
        format: Format::MachO,
        segments,
        sections,
        symbols: None,
    })
}

/// The format of `data`, if it starts like a supported executable.
pub fn parse(data: &[u8]) -> Option<Exe<'_>> {
    let head = data.get(..16)?;
    if head.starts_with(b"\x7FELF") {
        parse_elf(data)
    } else if head.starts_with(b"MZ") {
        parse_pe(data)
    } else if head.starts_with(b"\xFE\xED\xFA") || head[1..].starts_with(b"\xFA\xED\xFE") {
        parse_macho(data)
    } else {
        None
    }
}

impl Exe<'_> {
    /// The file bytes of a region, clipped to the file.
    pub fn region_bytes(&self, r: &Region) -> &[u8] {
        let start = (r.offset as usize).min(self.data.len());
        let end = start
            .saturating_add(r.file_size as usize)
            .min(self.data.len());
        &self.data[start..end]
    }

    /// Whether reading the region fails (a PE section without raw data).
    pub fn is_unreadable(&self, r: &Region) -> bool {
        matches!(self.format, Format::Pe { .. }) && r.flags == 1
    }

    /// The bytes of a section by name (zeros for an ELF `NOBITS` section).
    pub fn section_data(&self, name: &str) -> Option<Vec<u8>> {
        let s = self.sections.iter().find(|s| s.name == name)?;
        if self.is_unreadable(s) {
            return None;
        }
        if self.format == Format::Elf && s.kind == SHT_NOBITS {
            return Some(vec![0; s.mem_size as usize]);
        }
        Some(self.region_bytes(s).to_vec())
    }
}
