//! The package fields read from a header's tags.

use crate::Error;
use crate::header::{
    IndexEntry, RPM_BIN_TYPE, RPM_I18NSTRING_TYPE, RPM_INT16_TYPE, RPM_INT32_TYPE,
    RPM_STRING_ARRAY_TYPE, RPM_STRING_TYPE,
};

const RPMTAG_SIGMD5: i32 = 261;
const RPMTAG_PGP: i32 = 259;
const RPMTAG_NAME: i32 = 1000;
const RPMTAG_VERSION: i32 = 1001;
const RPMTAG_RELEASE: i32 = 1002;
const RPMTAG_EPOCH: i32 = 1003;
const RPMTAG_SUMMARY: i32 = 1004;
const RPMTAG_INSTALLTIME: i32 = 1008;
const RPMTAG_SIZE: i32 = 1009;
const RPMTAG_VENDOR: i32 = 1011;
const RPMTAG_LICENSE: i32 = 1014;
const RPMTAG_ARCH: i32 = 1022;
const RPMTAG_FILESIZES: i32 = 1028;
const RPMTAG_FILEMODES: i32 = 1030;
const RPMTAG_FILEDIGESTS: i32 = 1035;
const RPMTAG_FILEFLAGS: i32 = 1037;
const RPMTAG_FILEUSERNAME: i32 = 1039;
const RPMTAG_FILEGROUPNAME: i32 = 1040;
const RPMTAG_SOURCERPM: i32 = 1044;
const RPMTAG_PROVIDENAME: i32 = 1047;
const RPMTAG_REQUIRENAME: i32 = 1049;
const RPMTAG_DIRINDEXES: i32 = 1116;
const RPMTAG_BASENAMES: i32 = 1117;
const RPMTAG_DIRNAMES: i32 = 1118;
const RPMTAG_FILEDIGESTALGO: i32 = 5011;
const RPMTAG_MODULARITYLABEL: i32 = 5096;

/// An installed package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageInfo {
    /// `None` when the package has no epoch tag.
    pub epoch: Option<i32>,
    pub name: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// The source RPM file name, e.g. `curl-7.76.1-26.el9.src.rpm`; empty when absent.
    pub source_rpm: String,
    pub size: i32,
    pub license: String,
    pub vendor: String,
    pub modularity_label: String,
    pub summary: String,
    /// Hex MD5 of the header and payload.
    pub sig_md5: String,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
}

fn string(data: &[u8]) -> String {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// A string that rpm writes as `(none)` when unset.
fn optional_string(data: &[u8]) -> String {
    let s = string(data);
    if s == "(none)" { String::new() } else { s }
}

fn string_array(data: &[u8]) -> Vec<String> {
    string(data).split('\0').map(str::to_string).collect()
}

fn int32(data: &[u8]) -> Result<i32, Error> {
    data.get(..4)
        .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| Error("failed to read binary: unexpected EOF".into()))
}

fn check(entry: &IndexEntry, kinds: &[u32], what: &str) -> Result<(), Error> {
    if kinds.contains(&entry.kind) {
        Ok(())
    } else {
        Err(Error(format!("invalid tag {what}")))
    }
}

impl PackageInfo {
    /// The epoch, 0 when absent.
    pub fn epoch_num(&self) -> i32 {
        self.epoch.unwrap_or(0)
    }

    /// Reads the package fields. Tags that are present must have the expected type.
    pub fn from_entries(entries: &[IndexEntry]) -> Result<PackageInfo, Error> {
        let mut pkg = PackageInfo::default();
        for e in entries {
            let d = &e.data;
            match e.tag {
                RPMTAG_DIRINDEXES => {
                    check(e, &[RPM_INT32_TYPE], "dir indexes")?;
                    int32_array_len(d, e.length, "dir indexes")?;
                }
                RPMTAG_DIRNAMES => check(e, &[RPM_STRING_ARRAY_TYPE], "dir names")?,
                RPMTAG_BASENAMES => check(e, &[RPM_STRING_ARRAY_TYPE], "base names")?,
                RPMTAG_MODULARITYLABEL => {
                    check(e, &[RPM_STRING_TYPE], "modularitylabel")?;
                    pkg.modularity_label = string(d);
                }
                RPMTAG_NAME => {
                    check(e, &[RPM_STRING_TYPE], "name")?;
                    pkg.name = string(d);
                }
                RPMTAG_EPOCH => {
                    check(e, &[RPM_INT32_TYPE], "epoch")?;
                    pkg.epoch = Some(
                        int32(d).map_err(|err| Error(format!("failed to parse epoch: {err}")))?,
                    );
                }
                RPMTAG_VERSION => {
                    check(e, &[RPM_STRING_TYPE], "version")?;
                    pkg.version = string(d);
                }
                RPMTAG_RELEASE => {
                    check(e, &[RPM_STRING_TYPE], "release")?;
                    pkg.release = string(d);
                }
                RPMTAG_ARCH => {
                    check(e, &[RPM_STRING_TYPE], "arch")?;
                    pkg.arch = string(d);
                }
                RPMTAG_SOURCERPM => {
                    check(e, &[RPM_STRING_TYPE], "sourcerpm")?;
                    pkg.source_rpm = optional_string(d);
                }
                RPMTAG_PROVIDENAME => {
                    check(e, &[RPM_STRING_ARRAY_TYPE], "providename")?;
                    pkg.provides = string_array(d);
                }
                RPMTAG_REQUIRENAME => {
                    check(e, &[RPM_STRING_ARRAY_TYPE], "requirename")?;
                    pkg.requires = string_array(d);
                }
                RPMTAG_LICENSE => {
                    check(e, &[RPM_STRING_TYPE], "license")?;
                    pkg.license = optional_string(d);
                }
                RPMTAG_VENDOR => {
                    check(e, &[RPM_STRING_TYPE], "vendor")?;
                    pkg.vendor = optional_string(d);
                }
                RPMTAG_SIZE => {
                    check(e, &[RPM_INT32_TYPE], "size")?;
                    pkg.size =
                        int32(d).map_err(|err| Error(format!("failed to parse size: {err}")))?;
                }
                RPMTAG_FILEDIGESTALGO => {
                    check(e, &[RPM_INT32_TYPE], "digest algo")?;
                    int32(d).map_err(|err| Error(format!("failed to parse digest algo: {err}")))?;
                }
                RPMTAG_FILESIZES => {
                    check(e, &[RPM_INT32_TYPE], "file-sizes")?;
                    int32_array_len(d, e.length, "file-sizes")?;
                }
                RPMTAG_FILEDIGESTS => check(e, &[RPM_STRING_ARRAY_TYPE], "file-digests")?,
                RPMTAG_FILEMODES => {
                    check(e, &[RPM_INT16_TYPE], "file-modes")?;
                    if d.len() < e.length / 2 * 2 {
                        return Err(Error("failed to parse file-modes".into()));
                    }
                }
                RPMTAG_FILEFLAGS => {
                    check(e, &[RPM_INT32_TYPE], "file-flags")?;
                    int32_array_len(d, e.length, "file-flags")?;
                }
                RPMTAG_FILEUSERNAME => check(e, &[RPM_STRING_ARRAY_TYPE], "usernames")?,
                RPMTAG_FILEGROUPNAME => check(e, &[RPM_STRING_ARRAY_TYPE], "groupnames")?,
                RPMTAG_SUMMARY => {
                    check(e, &[RPM_I18NSTRING_TYPE, RPM_STRING_TYPE], "summary")?;
                    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                    pkg.summary = String::from_utf8_lossy(&d[..end]).into_owned();
                }
                RPMTAG_INSTALLTIME => {
                    check(e, &[RPM_INT32_TYPE], "installtime")?;
                    int32(d).map_err(|err| Error(format!("failed to parse installtime: {err}")))?;
                }
                RPMTAG_SIGMD5 => {
                    pkg.sig_md5 = d.iter().map(|b| format!("{b:02x}")).collect();
                }
                RPMTAG_PGP => {
                    if e.kind != RPM_BIN_TYPE {
                        return Err(Error("invalid PGP signature".into()));
                    }
                }
                _ => {}
            }
        }
        Ok(pkg)
    }
}

fn int32_array_len(data: &[u8], length: usize, what: &str) -> Result<(), Error> {
    if data.len() < length / 4 * 4 {
        return Err(Error(format!("failed to parse {what}")));
    }
    Ok(())
}
