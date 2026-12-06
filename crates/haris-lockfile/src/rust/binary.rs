//! Rust binaries built with `cargo auditable`: a zlib-compressed JSON dependency list in
//! a `.dep-v0` section (or a WebAssembly custom section of that name).

use std::io::Read;

use haris_types::{Dependency, LangType, Package, Relationship};

use crate::exe::{self, Format};
use crate::json::{self, Node, Value};
use crate::{Error, ParseResult, Parser, package_id};

const SECTION: &str = ".dep-v0";
const WASM_HEADER: &[u8] = b"\x00asm\x01\x00\x00\x00";

/// Why a file has no dependency list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryError {
    UnrecognizedExe,
    NotAuditable,
    Malformed(String),
}

fn wasm_section(data: &[u8]) -> Result<Vec<u8>, BinaryError> {
    // A LEB128 u32 of at most five bytes.
    let read_u32 = |at: usize| -> Option<(u64, usize)> {
        let mut x = 0u64;
        for i in 0..5 {
            let b = *data.get(at + i)?;
            x |= u64::from(b & 0x7f) << (7 * i);
            if b < 0x80 {
                return Some((x, i + 1));
            }
        }
        None
    };
    let mut offset = 8usize;
    loop {
        let Some(&id) = data.get(offset) else {
            return Err(BinaryError::NotAuditable);
        };
        offset += 1;
        let (size, n) = read_u32(offset).ok_or(BinaryError::UnrecognizedExe)?;
        offset += n;
        let next = offset
            .checked_add(size as usize)
            .ok_or(BinaryError::UnrecognizedExe)?;
        if id != 0 {
            offset = next;
            continue;
        }
        let (name_size, n) = read_u32(offset).ok_or(BinaryError::UnrecognizedExe)?;
        offset += n;
        let name = data
            .get(offset..offset + name_size as usize)
            .ok_or(BinaryError::UnrecognizedExe)?;
        offset += name_size as usize;
        if name != SECTION.as_bytes() {
            offset = next;
            continue;
        }
        return data
            .get(offset..next)
            .map(<[u8]>::to_vec)
            .ok_or(BinaryError::UnrecognizedExe);
    }
}

fn dependency_section(data: &[u8]) -> Result<Vec<u8>, BinaryError> {
    let head = data.get(..16).ok_or(BinaryError::UnrecognizedExe)?;
    if head.starts_with(WASM_HEADER) {
        return wasm_section(data);
    }
    let x = exe::parse(data).ok_or(BinaryError::UnrecognizedExe)?;
    let legacy = match x.format {
        Format::Elf => ".rust-deps-v0",
        Format::Pe { .. } => "rdep-v0",
        Format::MachO => "rust-deps-v0",
    };
    x.section_data(SECTION)
        .or_else(|| x.section_data(legacy))
        .ok_or(BinaryError::NotAuditable)
}

fn str_field(obj: &Node, key: &str) -> Result<Option<String>, BinaryError> {
    match obj.get_folded(key).map(|n| &n.value) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(BinaryError::Malformed(format!("{key} must be a string"))),
    }
}

struct AuditPackage {
    name: String,
    version: String,
    runtime: bool,
    root: bool,
    dependencies: Vec<usize>,
}

fn decode(json_bytes: &[u8]) -> Result<Vec<AuditPackage>, BinaryError> {
    let malformed = |m: &str| BinaryError::Malformed(format!("failed to unmarshall JSON: {m}"));
    let root = json::parse_lenient(json_bytes).map_err(|e| malformed(&e.to_string()))?;
    let packages = match root.get_folded("packages").map(|n| &n.value) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(malformed("packages must be an array")),
    };
    let mut out = Vec::new();
    for p in packages {
        if !matches!(p.value, Value::Object(_) | Value::Null) {
            return Err(malformed("package must be an object"));
        }
        let kind = str_field(p, "kind")?.unwrap_or_else(|| "runtime".to_string());
        let root = match p.get_folded("root").map(|n| &n.value) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(malformed("root must be a boolean")),
        };
        let dependencies = match p.get_folded("dependencies").map(|n| &n.value) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|i| match &i.value {
                    Value::Number(n) => n.parse::<usize>().map_err(|_| malformed("bad index")),
                    Value::Null => Ok(0),
                    _ => Err(malformed("dependency must be an index")),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(malformed("dependencies must be an array")),
        };
        out.push(AuditPackage {
            name: str_field(p, "name")?.unwrap_or_default(),
            version: str_field(p, "version")?.unwrap_or_default(),
            runtime: kind == "runtime",
            root,
            dependencies,
        });
    }
    Ok(out)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RustBinaryParser;

impl RustBinaryParser {
    pub fn new() -> Self {
        RustBinaryParser
    }

    /// Like [`Parser::parse`], with the reason when there is no dependency list.
    pub fn parse_binary(&self, data: &[u8]) -> Result<ParseResult, BinaryError> {
        let section = dependency_section(data)?;
        let mut json_bytes = Vec::new();
        flate2::read::ZlibDecoder::new(section.as_slice())
            .read_to_end(&mut json_bytes)
            .map_err(|e| BinaryError::Malformed(format!("section not compressed: {e}")))?;
        let all = decode(&json_bytes)?;
        let id = |name: &str, version: &str| package_id(LangType::RustBinary, name, version);
        let mut packages = Vec::new();
        let mut dependencies = Vec::new();
        for p in all.iter().filter(|p| p.runtime) {
            let pkg_id = id(&p.name, &p.version);
            packages.push(Package {
                id: pkg_id.clone(),
                name: p.name.clone(),
                version: p.version.clone(),
                relationship: if p.root {
                    Relationship::Root
                } else {
                    Relationship::Unknown
                },
                ..Package::default()
            });
            let children: Vec<String> = p
                .dependencies
                .iter()
                .filter_map(|&i| all.get(i))
                .filter(|d| d.runtime)
                .map(|d| id(&d.name, &d.version))
                .collect();
            if !children.is_empty() {
                dependencies.push(Dependency {
                    id: pkg_id,
                    depends_on: children,
                });
            }
        }
        Ok(ParseResult {
            packages,
            dependencies,
        })
    }
}

impl Parser for RustBinaryParser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error> {
        self.parse_binary(input).map_err(|e| Error::Format {
            line: 0,
            message: match e {
                BinaryError::UnrecognizedExe => "unrecognized executable format".into(),
                BinaryError::NotAuditable => "non Rust auditable binary".into(),
                BinaryError::Malformed(m) => m,
            },
        })
    }
}
