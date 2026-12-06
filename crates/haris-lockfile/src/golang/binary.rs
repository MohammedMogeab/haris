//! Go binaries: the module list Go embeds in executables (`go version -m`).

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use haris_types::{Dependency, LangType, Package, Relationship, sort_packages};
use haris_version::gosemver as semver;

use crate::exe::{self, Exe, Format, Region};
use crate::{Error, ParseResult, Parser, package_id};

const BUILD_INFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const BUILD_INFO_ALIGN: u64 = 16;
const BUILD_INFO_HEADER_SIZE: u64 = 32;
const SEARCH_CHUNK_SIZE: u64 = 1 << 20;

/// Why a file has no module list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryError {
    /// Not an ELF, PE or Mach-O file.
    UnrecognizedExe,
    /// An executable without Go build information.
    NotGo,
    Malformed(String),
}

fn err_of(e: BinaryError) -> Error {
    Error::Format {
        line: 0,
        message: match e {
            BinaryError::UnrecognizedExe => "unrecognized executable format".into(),
            BinaryError::NotGo => "non go binary".into(),
            BinaryError::Malformed(m) => m,
        },
    }
}

/// Reads at most `size` bytes at virtual address `addr`; fewer at the end of the region.
fn read_data<'a>(x: &'a Exe, addr: u64, size: u64) -> Result<&'a [u8], BinaryError> {
    let (region, base) = data_region(x, addr).ok_or(BinaryError::UnrecognizedExe)?;
    if x.is_unreadable(region) {
        return Err(BinaryError::Malformed(
            "unexpected read from section with uninitialized data".into(),
        ));
    }
    let bytes = x.region_bytes(region);
    let start = (addr.wrapping_sub(base)) as usize;
    let available = bytes.get(start..).unwrap_or(&[]);
    Ok(&available[..available.len().min(size as usize)])
}

/// Reads exactly `size` bytes at `addr`. A short read is the end of the data, which
/// means the file is not a Go executable (as in the reference reader).
fn read_exact<'a>(x: &'a Exe, addr: u64, size: u64) -> Result<&'a [u8], BinaryError> {
    let b = read_data(x, addr, size)?;
    if (b.len() as u64) < size {
        return Err(BinaryError::NotGo);
    }
    Ok(b)
}

/// The region holding `addr` and the address its bytes start at.
fn data_region<'a>(x: &'a Exe, addr: u64) -> Option<(&'a Region, u64)> {
    match x.format {
        Format::Elf => x
            .segments
            .iter()
            .find(|p| p.addr <= addr && addr <= p.addr.wrapping_add(p.file_size).wrapping_sub(1))
            .map(|p| (p, p.addr)),
        Format::Pe { image_base } => {
            let rel = addr.wrapping_sub(image_base);
            x.sections
                .iter()
                .find(|s| {
                    s.addr <= rel
                        && rel <= (s.addr.wrapping_add(s.file_size) as u32).wrapping_sub(1) as u64
                })
                .map(|s| (s, s.addr.wrapping_add(image_base)))
        }
        Format::MachO => x
            .segments
            .iter()
            .find(|s| {
                s.addr <= addr
                    && addr <= s.addr.wrapping_add(s.file_size).wrapping_sub(1)
                    && s.name != "__PAGEZERO"
            })
            .map(|s| (s, s.addr)),
    }
}

/// Where to search for the build information, and how far. ELF and Mach-O binaries are
/// only searched in their dedicated section (as Go 1.27 does).
fn data_start(x: &Exe) -> (u64, u64) {
    match x.format {
        Format::Elf => x
            .sections
            .iter()
            .find(|s| s.name == ".go.buildinfo")
            .map_or((0, 0), |s| (s.addr, s.mem_size)),
        Format::Pe { image_base } => {
            const INITIALIZED_DATA: u64 = 0x40;
            const MEM_READ: u64 = 0x4000_0000;
            const MEM_WRITE: u64 = 0x8000_0000;
            const ALIGN_32BYTES: u64 = 0x60_0000;
            x.sections
                .iter()
                .find(|s| {
                    s.addr != 0
                        && s.file_size != 0
                        && s.kind & !ALIGN_32BYTES == INITIALIZED_DATA | MEM_READ | MEM_WRITE
                })
                .map_or((0, 0), |s| (s.addr + image_base, s.mem_size))
        }
        Format::MachO => x
            .sections
            .iter()
            .find(|s| s.name == "__go_buildinfo")
            .map_or((0, 0), |s| (s.addr, s.mem_size)),
    }
}

fn search_magic(x: &Exe, start: u64, size: u64) -> Result<u64, BinaryError> {
    let end = start.wrapping_add(size);
    if end < start {
        return Err(BinaryError::UnrecognizedExe);
    }
    let mut start = (start + BUILD_INFO_ALIGN - 1) & !(BUILD_INFO_ALIGN - 1);
    if start >= end {
        return Err(BinaryError::NotGo);
    }
    while start < end {
        let remaining = end - start;
        let chunk = SEARCH_CHUNK_SIZE.min(remaining);
        let buf = read_data(x, start, chunk)?;
        if buf.is_empty() {
            return Err(BinaryError::NotGo);
        }
        let mut data = buf;
        while !data.is_empty() {
            let Some(i) = data
                .windows(BUILD_INFO_MAGIC.len())
                .position(|w| w == BUILD_INFO_MAGIC)
            else {
                break;
            };
            if remaining.wrapping_sub(i as u64) < BUILD_INFO_HEADER_SIZE {
                return Err(BinaryError::NotGo);
            }
            if !(i as u64).is_multiple_of(BUILD_INFO_ALIGN) {
                let next = (i + BUILD_INFO_ALIGN as usize - 1) & !(BUILD_INFO_ALIGN as usize - 1);
                if next > data.len() {
                    return Err(BinaryError::NotGo);
                }
                data = &data[next..];
                continue;
            }
            // The offset is relative to the remaining slice, as in the reference.
            return Ok(start + i as u64);
        }
        start += chunk;
    }
    Err(BinaryError::NotGo)
}

fn uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if byte < 0x80 {
            if i == 9 && byte > 1 {
                return None;
            }
            return Some((x | u64::from(byte) << s, i + 1));
        }
        x |= u64::from(byte & 0x7f) << s;
        s += 7;
    }
    None
}

fn decode_string(x: &Exe, addr: u64) -> Result<(Vec<u8>, u64), BinaryError> {
    let b = read_exact(x, addr, 10)?;
    if b.is_empty() {
        return Err(BinaryError::NotGo);
    }
    let (len, n) = uvarint(b).ok_or(BinaryError::NotGo)?;
    let addr = addr + n as u64;
    let b = read_exact(x, addr, len)?;
    if (b.len() as u64) < len {
        return Err(BinaryError::NotGo);
    }
    Ok((b.to_vec(), addr + len))
}

fn read_string(x: &Exe, ptr_size: usize, big: bool, addr: u64) -> Vec<u8> {
    let read_ptr = |b: &[u8]| -> u64 {
        match (ptr_size, big) {
            (4, false) => u64::from(u32::from_le_bytes(b[..4].try_into().unwrap_or_default())),
            (4, true) => u64::from(u32::from_be_bytes(b[..4].try_into().unwrap_or_default())),
            (_, false) => u64::from_le_bytes(b[..8].try_into().unwrap_or_default()),
            (_, true) => u64::from_be_bytes(b[..8].try_into().unwrap_or_default()),
        }
    };
    let Ok(hdr) = read_exact(x, addr, 2 * ptr_size as u64) else {
        return Vec::new();
    };
    if hdr.len() < 2 * ptr_size {
        return Vec::new();
    }
    let (data_addr, data_len) = (read_ptr(hdr), read_ptr(&hdr[ptr_size..]));
    match read_exact(x, data_addr, data_len) {
        Ok(d) if d.len() as u64 >= data_len => d.to_vec(),
        _ => Vec::new(),
    }
}

/// The parsed first architecture of a universal (fat) Mach-O file.
fn first_fat_arch(data: &[u8]) -> Option<&[u8]> {
    let be = |at: usize| -> Option<u64> {
        let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
        Some(u64::from(u32::from_be_bytes(b)))
    };
    let wide = data.starts_with(b"\xCA\xFE\xBA\xBF");
    if be(4)? == 0 {
        return None;
    }
    let (offset, size) = if wide {
        let b8 = |at: usize| -> Option<u64> {
            Some(u64::from_be_bytes(data.get(at..at + 8)?.try_into().ok()?))
        };
        (b8(8 + 8)?, b8(8 + 16)?)
    } else {
        (be(8 + 8)?, be(8 + 12)?)
    };
    data.get(offset as usize..offset.checked_add(size)? as usize)
}

/// The raw Go version and module text of a binary.
pub fn read_raw_build_info(data: &[u8]) -> Result<(String, String), BinaryError> {
    let head = data.get(..16).ok_or(BinaryError::UnrecognizedExe)?;
    let image = if head.starts_with(b"\xCA\xFE\xBA\xBE") || head.starts_with(b"\xCA\xFE\xBA\xBF") {
        first_fat_arch(data).ok_or(BinaryError::UnrecognizedExe)?
    } else {
        data
    };
    let x = exe::parse(image).ok_or(BinaryError::UnrecognizedExe)?;
    let (addr, size) = data_start(&x);
    if size == 0 {
        return Err(BinaryError::NotGo);
    }
    let addr = search_magic(&x, addr, size)?;
    let header = read_exact(&x, addr, BUILD_INFO_HEADER_SIZE)?;
    if (header.len() as u64) < BUILD_INFO_HEADER_SIZE {
        return Err(BinaryError::NotGo);
    }
    let flags = header[15];
    let (vers, module) = if flags & 0x2 == 0x2 {
        let (vers, next) = decode_string(&x, addr + BUILD_INFO_HEADER_SIZE)?;
        let (module, _) = decode_string(&x, next)?;
        (vers, module)
    } else {
        let ptr_size = header[14] as usize;
        if ptr_size != 4 && ptr_size != 8 {
            return Err(BinaryError::NotGo);
        }
        let big = flags & 0x1 == 0x1;
        let read_ptr = |b: &[u8]| -> u64 {
            match (ptr_size, big) {
                (4, false) => u64::from(u32::from_le_bytes(b[..4].try_into().unwrap_or_default())),
                (4, true) => u64::from(u32::from_be_bytes(b[..4].try_into().unwrap_or_default())),
                (_, false) => u64::from_le_bytes(b[..8].try_into().unwrap_or_default()),
                (_, true) => u64::from_be_bytes(b[..8].try_into().unwrap_or_default()),
            }
        };
        let vers = read_string(&x, ptr_size, big, read_ptr(&header[16..]));
        let module = read_string(&x, ptr_size, big, read_ptr(&header[16 + ptr_size..]));
        (vers, module)
    };
    if vers.is_empty() {
        return Err(BinaryError::NotGo);
    }
    // Module text is framed by 16-byte sentinels.
    let module = if module.len() >= 33 && module[module.len() - 17] == b'\n' {
        module[16..module.len() - 16].to_vec()
    } else {
        Vec::new()
    };
    Ok((
        String::from_utf8_lossy(&vers).into_owned(),
        String::from_utf8_lossy(&module).into_owned(),
    ))
}

/// A module line of the build information.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    pub path: String,
    pub version: String,
    pub sum: String,
    pub replace: Option<Box<Module>>,
}

/// Parsed build information.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildInfo {
    pub go_version: String,
    pub path: String,
    pub main: Module,
    pub deps: Vec<Module>,
    pub settings: Vec<(String, String)>,
}

fn module_line(elem: &[&str]) -> Result<Module, String> {
    if elem.len() != 2 && elem.len() != 3 {
        return Err(format!("expected 2 or 3 columns; got {}", elem.len()));
    }
    Ok(Module {
        path: elem[0].to_string(),
        version: elem[1].to_string(),
        sum: elem.get(2).map_or(String::new(), |s| s.to_string()),
        replace: None,
    })
}

/// Go's `strconv.QuotedPrefix` for a double-quoted or raw (backquoted) string.
fn quoted_prefix(s: &str) -> Option<&str> {
    let q = s.chars().next()?;
    let mut escaped = false;
    for (i, c) in s.char_indices().skip(1) {
        if q == '`' {
            if c == '`' {
                return Some(&s[..=i]);
            }
            continue;
        }
        if c == '\n' {
            return None;
        }
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(&s[..=i]);
        }
    }
    None
}

/// Go's `strconv.Unquote` for build settings.
fn unquote(s: &str) -> Option<String> {
    if let Some(raw) = s.strip_prefix('`').and_then(|r| r.strip_suffix('`')) {
        if s.len() < 2 || raw.contains('`') {
            return None;
        }
        return Some(raw.replace('\r', ""));
    }
    super::modfile_unquote(s)
}

/// Parses the module text (`path`, `mod`, `dep`, `=>` and `build` lines).
pub fn parse_build_info(data: &str) -> Result<BuildInfo, String> {
    let mut bi = BuildInfo::default();
    // Index of the module a `=>` line replaces: usize::MAX for the main module.
    let mut last: Option<usize> = None;
    let mut rest = data;
    let mut line_num = 1;
    let fail = |n: usize, e: String| format!("could not parse Go build info: line {n}: {e}");
    while !rest.is_empty() {
        let Some((line, tail)) = rest.split_once('\n') else {
            break;
        };
        rest = tail;
        if let Some(elem) = line.strip_prefix("path\t") {
            bi.path = elem.to_string();
        } else if let Some(elem) = line.strip_prefix("mod\t") {
            let cols: Vec<&str> = elem.split('\t').collect();
            bi.main = module_line(&cols).map_err(|e| fail(line_num, e))?;
            last = Some(usize::MAX);
        } else if let Some(elem) = line.strip_prefix("dep\t") {
            let cols: Vec<&str> = elem.split('\t').collect();
            bi.deps
                .push(module_line(&cols).map_err(|e| fail(line_num, e))?);
            last = Some(bi.deps.len() - 1);
        } else if let Some(elem) = line.strip_prefix("=>\t") {
            let cols: Vec<&str> = elem.split('\t').collect();
            if cols.len() != 3 {
                return Err(fail(
                    line_num,
                    format!("expected 3 columns for replacement; got {}", cols.len()),
                ));
            }
            let replacement = Box::new(Module {
                path: cols[0].to_string(),
                version: cols[1].to_string(),
                sum: cols[2].to_string(),
                replace: None,
            });
            match last.take() {
                Some(usize::MAX) => bi.main.replace = Some(replacement),
                Some(i) => bi.deps[i].replace = Some(replacement),
                None => {
                    return Err(fail(
                        line_num,
                        "replacement with no module on previous line".into(),
                    ));
                }
            }
        } else if let Some(kv) = line.strip_prefix("build\t") {
            let (key, raw_value) = parse_setting(kv).map_err(|e| fail(line_num, e))?;
            let value = if raw_value.starts_with(['`', '"']) {
                unquote(raw_value)
                    .ok_or_else(|| fail(line_num, "invalid quoted value in build line".into()))?
            } else {
                if raw_value.contains([' ', '\t', '\r', '\n', '"', '`']) {
                    return Err(fail(
                        line_num,
                        format!("unquoted value {raw_value:?} must be quoted"),
                    ));
                }
                raw_value.to_string()
            };
            bi.settings.push((key, value));
        }
        line_num += 1;
    }
    Ok(bi)
}

fn parse_setting(kv: &str) -> Result<(String, &str), String> {
    let first = kv.chars().next().ok_or("build line missing '='")?;
    match first {
        '=' => Err("build line with missing key".into()),
        '`' | '"' => {
            let raw_key = quoted_prefix(kv).ok_or("invalid quoted key in build line")?;
            let after = &kv[raw_key.len()..];
            match after.chars().next() {
                None => Err("build line missing '=' after quoted key".into()),
                Some('=') => Ok((unquote(raw_key).unwrap_or_default(), &after[1..])),
                Some(c) => Err(format!("unexpected character after quoted key: {c:?}")),
            }
        }
        _ => {
            let (key, value) = kv
                .split_once('=')
                .ok_or("build line missing '=' after key")?;
            if key.is_empty() || key.contains(['=', ' ', '\t', '\r', '\n', '"', '`']) {
                return Err(format!("unquoted key {key:?} must be quoted"));
            }
            Ok((key.to_string(), value))
        }
    }
}

// ---- Versions from -ldflags and symbols --------------------------------------------------

/// Splits a command line like `mattn/go-shellwords` (no environment, backtick or
/// comment handling). `None` for an invalid line.
pub fn shell_words(line: &str) -> Option<Vec<String>> {
    #[derive(PartialEq)]
    enum Got {
        No,
        Single,
        Quoted,
    }
    let mut args = Vec::new();
    let mut buf = String::new();
    let mut got = Got::No;
    let (mut escaped, mut dq, mut sq, mut bq, mut dollar_q) = (false, false, false, false, false);
    let mut after_dollar = false;
    let mut token_quoted = false;
    let flush = |args: &mut Vec<String>, buf: &mut String, got: &mut Got, tq: &mut bool| {
        if *got == Got::Quoted || (*got != Got::No && !buf.is_empty()) {
            args.push(std::mem::take(buf));
        }
        buf.clear();
        *got = Got::No;
        *tq = false;
    };
    for r in line.chars() {
        let prev_dollar = after_dollar;
        after_dollar = false;
        if escaped {
            escaped = false;
            token_quoted = true;
            if bq || dollar_q {
                buf.push('\\');
                buf.push(r);
                got = Got::Single;
                continue;
            }
            buf.push(match r {
                't' => '\t',
                'n' => '\n',
                c => c,
            });
            got = Got::Single;
            continue;
        }
        if r == '\\' {
            if sq {
                buf.push('\\');
            } else {
                escaped = true;
            }
            continue;
        }
        if matches!(r, ' ' | '\t' | '\r' | '\n') {
            if sq || dq || bq || dollar_q {
                buf.push(r);
            } else {
                flush(&mut args, &mut buf, &mut got, &mut token_quoted);
            }
            continue;
        }
        match r {
            '`' if !sq && !dq && !dollar_q => bq = !bq,
            ')' if !sq && !dq && !bq => {
                if !dollar_q {
                    return None;
                }
                buf.push(')');
                dollar_q = false;
                got = Got::Single;
                continue;
            }
            '(' if !sq && !dq && !bq => {
                if !dollar_q && prev_dollar {
                    dollar_q = true;
                    buf.push('(');
                    continue;
                }
                return None;
            }
            '"' if !sq && !dollar_q && !bq => {
                if dq {
                    got = Got::Quoted;
                }
                dq = !dq;
                token_quoted = true;
                continue;
            }
            '\'' if !dq && !dollar_q && !bq => {
                if sq {
                    got = Got::Quoted;
                }
                sq = !sq;
                token_quoted = true;
                continue;
            }
            ';' | '&' | '|' | '<' | '>' if !(sq || dq || bq || dollar_q) => {
                // A redirection like `2>` drops its file descriptor number.
                if r == '>'
                    && !buf.is_empty()
                    && !token_quoted
                    && buf.bytes().all(|c| c.is_ascii_digit())
                {
                    got = Got::No;
                }
                break;
            }
            _ => {}
        }
        got = Got::Single;
        buf.push(r);
        after_dollar = r == '$' && !(sq || dq || bq || dollar_q);
    }
    flush(&mut args, &mut buf, &mut got, &mut token_quoted);
    if escaped || sq || dq || bq || dollar_q {
        return None;
    }
    Some(args)
}

/// The values of `-X` flags, parsed like `spf13/pflag` with unknown flags ignored.
/// `None` on a parse error.
pub fn x_flags(args: &[String]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    fn strip_unknown_value(a: Vec<&str>) -> Vec<&str> {
        match a.first() {
            Some(f) if !f.starts_with('-') => a[1..].to_vec(),
            _ => a,
        }
    }
    while !args.is_empty() {
        let s = args.remove(0);
        if s.len() < 2 || !s.starts_with('-') {
            continue;
        }
        if let Some(name) = s.strip_prefix("--") {
            if name.is_empty() {
                break;
            }
            if name.starts_with(['-', '=']) {
                return None;
            }
            // Only `--help` is defined; any value form is accepted for it.
            let (n, has_value) = match name.split_once('=') {
                Some((n, _)) => (n, true),
                None => (name, false),
            };
            if n == "help" {
                continue;
            }
            if !has_value {
                args = strip_unknown_value(args);
            }
            continue;
        }
        // A cluster of shorthands; each is parsed against the arguments after the cluster.
        let original = args.clone();
        let mut shorthands = &s[1..];
        let mut outcome = original.clone();
        while !shorthands.is_empty() {
            if shorthands.starts_with("test.") {
                break;
            }
            let c = shorthands.as_bytes()[0];
            let rest = &shorthands[1..];
            match c {
                b'X' => {
                    let value;
                    if shorthands.len() > 2 && shorthands.as_bytes()[1] == b'=' {
                        value = shorthands[2..].to_string();
                        shorthands = "";
                        outcome = original.clone();
                    } else if shorthands.len() > 1 {
                        value = rest.to_string();
                        shorthands = "";
                        outcome = original.clone();
                    } else {
                        // A value is required; a missing one is a parse error.
                        value = original.first()?.to_string();
                        outcome = original[1..].to_vec();
                        shorthands = "";
                    }
                    out.push(value);
                }
                b'h' => {
                    // The boolean help flag; `-h=value` takes the value.
                    if shorthands.len() > 2 && shorthands.as_bytes()[1] == b'=' {
                        shorthands = "";
                    } else {
                        shorthands = rest;
                    }
                    outcome = original.clone();
                }
                _ => {
                    if shorthands.len() > 2 && shorthands.as_bytes()[1] == b'=' {
                        shorthands = "";
                        outcome = original.clone();
                    } else {
                        shorthands = rest;
                        outcome = strip_unknown_value(original.clone());
                    }
                }
            }
        }
        args = outcome;
    }
    Some(out)
}

const DEFAULT_VERSION_PREFIXES: [&str; 4] = ["main", "common", "version", "cmd"];

fn is_version_key(key: &str) -> bool {
    let k = key.to_lowercase();
    k.ends_with(".version") || k.ends_with(".ver")
}

fn is_valid_semver(v: &str) -> bool {
    semver::is_valid(v) || semver::is_valid(&format!("v{v}"))
}

fn version_prefix(key: &str) -> String {
    let base = key.rsplit_once('/').map_or(key, |(_, b)| b);
    base.split('.').next().unwrap_or(base).to_lowercase()
}

/// Buckets: `<module>/cmd/...` keys, well-known prefixes (`main.version`), others.
fn classify(found: &mut [Vec<String>; 3], key: &str, module: &str, value: &str) {
    let bucket = if key.starts_with(&format!("{module}/cmd/")) {
        0
    } else if DEFAULT_VERSION_PREFIXES.contains(&version_prefix(key).as_str()) {
        1
    } else {
        2
    };
    found[bucket].push(value.to_string());
}

/// The first non-empty bucket's version, if it holds exactly one.
fn choose_version(found: &[Vec<String>; 3]) -> String {
    for versions in found {
        match versions.len() {
            0 => continue,
            1 => return versions[0].clone(),
            _ => return String::new(),
        }
    }
    String::new()
}

/// The main module's version from `-X <pkg>.version=<v>` link flags.
pub fn ldflags_version(module: &str, flags: &[String]) -> String {
    let Some(xs) = x_flags(flags) else {
        return String::new();
    };
    let mut x: HashMap<String, String> = HashMap::new();
    for f in xs {
        let Some((key, val)) = f.split_once('=') else {
            continue;
        };
        x.insert(
            key.trim_start_matches(['\'', '"']).to_string(),
            val.trim_end_matches(['\'', '"']).to_string(),
        );
    }
    let mut found: [Vec<String>; 3] = Default::default();
    for (key, val) in &x {
        if is_version_key(key) && is_valid_semver(val) {
            classify(&mut found, key, module, val);
        }
    }
    choose_version(&found)
}

/// The main module's version from `<pkg>.version.str` string symbols of an ELF binary.
fn elf_symbol_version(data: &[u8], module: &str) -> String {
    let Some(x) = exe::parse(data).filter(|x| x.format == Format::Elf) else {
        return String::new();
    };
    let Some(symbols) = &x.symbols else {
        return String::new();
    };
    let mut found: [Vec<String>; 3] = Default::default();
    for sym in symbols {
        let Some(key) = sym.name.strip_suffix(".str") else {
            continue;
        };
        if sym.size == 0 || !is_version_key(key) {
            continue;
        }
        let Some(sec) = x.sections.get(sym.section as usize) else {
            continue;
        };
        let offset = sym.value.wrapping_sub(sec.addr);
        let bytes: Vec<u8> = if sec.kind == 8 {
            if offset.saturating_add(sym.size) > sec.mem_size {
                continue;
            }
            vec![0; sym.size as usize]
        } else {
            let data = x.region_bytes(sec);
            match offset
                .checked_add(sym.size)
                .and_then(|end| data.get(offset as usize..end as usize))
            {
                Some(b) => b.to_vec(),
                None => continue,
            }
        };
        let val = String::from_utf8_lossy(&bytes)
            .trim_end_matches('\0')
            .to_string();
        if val.is_empty() || !is_valid_semver(&val) {
            continue;
        }
        classify(&mut found, key, module, &val);
    }
    choose_version(&found)
}

static PSEUDO_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v[0-9]+\.(0\.0-|[0-9]+\.[0-9]+-([^+]*\.)?0\.)[0-9]{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
        .expect("valid regex")
});

/// Whether `v` is a pseudo-version such as `v0.0.0-20230101120000-abcdef123456`.
pub fn is_pseudo_version(v: &str) -> bool {
    v.matches('-').count() >= 2 && semver::is_valid(v) && PSEUDO_VERSION_RE.is_match(v)
}

fn check_version(version: &str) -> String {
    if version == "(devel)" {
        String::new()
    } else {
        version.to_string()
    }
}

/// `go1.22.3 X:boringcrypto` → `v1.22.3`.
fn stdlib_version(go_version: &str) -> String {
    let v = go_version.strip_prefix("go").unwrap_or(go_version);
    let v = v.split(' ').next().unwrap_or(v);
    let v = v.split("-X:").next().unwrap_or(v);
    format!("v{v}")
}

/// Reads the modules of a Go binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct GoBinaryParser;

impl GoBinaryParser {
    pub fn new() -> Self {
        GoBinaryParser
    }

    /// Like [`Parser::parse`], with the reason when there is no module list.
    pub fn parse_binary(&self, data: &[u8]) -> Result<ParseResult, BinaryError> {
        let (go_version, module_text) = read_raw_build_info(data)?;
        let mut info = parse_build_info(&module_text).map_err(BinaryError::Malformed)?;
        info.go_version = go_version;
        let id = |name: &str, version: &str| package_id(LangType::GoBinary, name, version);

        let stdlib = stdlib_version(&info.go_version);
        let mut pkgs = vec![Package {
            id: id("stdlib", &stdlib),
            name: "stdlib".into(),
            version: stdlib,
            relationship: Relationship::Direct,
            ..Package::default()
        }];
        for dep in &info.deps {
            if dep.path.is_empty() {
                continue;
            }
            let module = dep.replace.as_deref().unwrap_or(dep);
            let version = check_version(&module.version);
            pkgs.push(Package {
                id: id(&module.path, &version),
                name: module.path.clone(),
                version,
                relationship: Relationship::Unknown,
                ..Package::default()
            });
        }
        let mut deps = Vec::new();
        if !info.main.path.is_empty() {
            let path = &info.main.path;
            let version = check_version(&info.main.version);
            let ldflags: Vec<String> = info
                .settings
                .iter()
                .find(|(k, _)| k == "-ldflags")
                .and_then(|(_, v)| shell_words(v))
                .unwrap_or_default();
            let version = if !version.is_empty() && !is_pseudo_version(&version) {
                version
            } else {
                let from_flags = ldflags_version(path, &ldflags);
                if !from_flags.is_empty() {
                    from_flags
                } else {
                    let from_symbols = elf_symbol_version(data, path);
                    if from_symbols.is_empty() {
                        version
                    } else {
                        from_symbols
                    }
                }
            };
            let root = Package {
                id: id(path, &version),
                name: path.clone(),
                version,
                relationship: Relationship::Root,
                ..Package::default()
            };
            let mut depends_on: Vec<String> = pkgs.iter().map(|p| p.id.clone()).collect();
            depends_on.sort();
            deps.push(Dependency {
                id: root.id.clone(),
                depends_on,
            });
            pkgs.push(root);
        }
        sort_packages(&mut pkgs);
        Ok(ParseResult {
            packages: pkgs,
            dependencies: deps,
        })
    }
}

impl Parser for GoBinaryParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        self.parse_binary(input).map_err(err_of)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_words_like_the_reference() {
        let w = shell_words(r#"-s -w -X 'main.version=1.2.3' -X "a b=c" x\ y"#).unwrap();
        assert_eq!(
            w,
            ["-s", "-w", "-X", "main.version=1.2.3", "-X", "a b=c", "x y"]
        );
        assert_eq!(shell_words("a ; b").unwrap(), ["a"]);
        assert_eq!(shell_words("a 2> b").unwrap(), ["a"]);
        assert!(shell_words("a (b)").is_none());
        assert!(shell_words("'open").is_none());
        assert_eq!(shell_words("''").unwrap(), [""]);
    }

    #[test]
    fn x_flags_like_pflag() {
        let args = |s: &str| shell_words(s).unwrap();
        assert_eq!(
            x_flags(&args("-X a=1 -Xb=2 -X=c=3")).unwrap(),
            ["a=1", "b=2", "c=3"]
        );
        // An unknown flag takes the next argument unless it is a flag.
        assert_eq!(x_flags(&args("-s value -X a=1")).unwrap(), ["a=1"]);
        assert_eq!(
            x_flags(&args("--extldflags -static -X a=1")).unwrap(),
            ["a=1"]
        );
        assert!(x_flags(&args("-X")).is_none());
    }

    #[test]
    fn ldflags_versions() {
        let flags =
            shell_words("-s -w -X main.version=1.2.3 -X github.com/a/b/internal.Version=v2.0.0")
                .unwrap();
        assert_eq!(ldflags_version("github.com/a/b", &flags), "1.2.3");
        let flags =
            shell_words("-X github.com/a/b/cmd/tool.version=v3.0.0 -X main.version=1.0.0").unwrap();
        assert_eq!(ldflags_version("github.com/a/b", &flags), "v3.0.0");
        let two = shell_words("-X main.version=1.0.0 -X common.version=2.0.0").unwrap();
        assert_eq!(ldflags_version("x", &two), "");
    }

    #[test]
    fn pseudo_versions() {
        assert!(is_pseudo_version("v0.0.0-20230101120000-abcdef123456"));
        assert!(is_pseudo_version("v1.2.4-0.20230101120000-abcdef123456"));
        assert!(!is_pseudo_version("v1.2.3"));
    }

    #[test]
    fn build_info_text() {
        let bi = parse_build_info(
            "path\tgithub.com/a/b\nmod\tgithub.com/a/b\t(devel)\t\ndep\tgolang.org/x/net\tv0.1.0\th1:x=\n=>\tgolang.org/x/net\tv0.2.0\th1:y=\nbuild\t-ldflags=\"-s -w\"\nbuild\tCGO_ENABLED=0\n",
        )
        .unwrap();
        assert_eq!(bi.main.version, "(devel)");
        assert_eq!(bi.deps[0].replace.as_ref().unwrap().version, "v0.2.0");
        assert_eq!(
            bi.settings[0],
            ("-ldflags".to_string(), "-s -w".to_string())
        );
        assert!(parse_build_info("build\tbad key=x\n").is_err());
        assert!(parse_build_info("=>\ta\tb\tc\n").is_err());
    }
}
