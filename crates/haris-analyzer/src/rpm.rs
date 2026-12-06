//! Installed RPM packages (Red Hat, AlmaLinux, Rocky Linux, Fedora, Amazon Linux, SUSE).

use std::collections::HashMap;
use std::path::Path;

use haris_types::Package;

pub use haris_rpmdb::Error;

/// Where rpm keeps its database, relative to the file system root.
pub const DATABASE_FILES: [&str; 7] = [
    "usr/lib/sysimage/rpm/Packages",
    "var/lib/rpm/Packages",
    "usr/lib/sysimage/rpm/Packages.db",
    "var/lib/rpm/Packages.db",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "var/lib/rpm/rpmdb.sqlite",
    "usr/share/rpm/rpmdb.sqlite",
];

/// Splits a source RPM file name, `curl-7.76.1-26.el9.src.rpm` → (`curl`, `7.76.1`,
/// `26.el9`).
fn split_file_name(file_name: &str) -> Option<(&str, &str, &str)> {
    let file_name = file_name.strip_suffix(".rpm").unwrap_or(file_name);
    let (nvr, _arch) = file_name.rsplit_once('.')?;
    let (nv, release) = nvr.rsplit_once('-')?;
    let (name, version) = nv.rsplit_once('-')?;
    Some((name, version, release))
}

/// Reads the rpm database at `path` into packages, in database order.
///
/// Dependencies (`Requires`) are resolved to package IDs through each package's
/// `Provides`; unresolved ones are dropped.
pub fn parse_database(path: &Path) -> Result<Vec<Package>, Error> {
    to_packages(haris_rpmdb::list_packages(path)?)
}

/// Like [`parse_database`], for a database held in memory.
pub fn parse_database_bytes(data: &[u8]) -> Result<Vec<Package>, Error> {
    to_packages(haris_rpmdb::list_packages_from_bytes(data)?)
}

fn to_packages(infos: Vec<haris_rpmdb::PackageInfo>) -> Result<Vec<Package>, Error> {
    let mut pkgs = Vec::with_capacity(infos.len());
    let mut requires = Vec::with_capacity(infos.len());
    // Capability → ID of the package providing it (the last one wins).
    let mut provides: HashMap<String, String> = HashMap::new();
    for info in infos {
        let (src_name, src_version, src_release) =
            split_file_name(&info.source_rpm).unwrap_or_default();
        let epoch = i64::from(info.epoch_num());
        let pkg = Package {
            id: format!(
                "{}@{}-{}.{}",
                info.name, info.version, info.release, info.arch
            ),
            name: info.name.clone(),
            epoch,
            version: info.version.clone(),
            release: info.release.clone(),
            arch: if info.arch.is_empty() {
                "None".to_string()
            } else {
                info.arch.clone()
            },
            src_name: src_name.to_string(),
            // The binary package's epoch is used for the source package.
            src_epoch: epoch,
            src_version: src_version.to_string(),
            src_release: src_release.to_string(),
            modularity_label: info.modularity_label.clone(),
            licenses: if info.license.is_empty() {
                Vec::new()
            } else {
                vec![info.license.clone()]
            },
            maintainer: info.vendor.clone(),
            file_path: String::new(),
            ..Package::default()
        };
        for capability in &info.provides {
            provides.insert(capability.clone(), pkg.id.clone());
        }
        requires.push(info.requires);
        pkgs.push(pkg);
    }
    for (pkg, required) in pkgs.iter_mut().zip(requires) {
        let mut deps: Vec<String> = required
            .iter()
            .filter_map(|r| provides.get(r))
            .filter(|id| **id != pkg.id)
            .cloned()
            .collect();
        deps.sort();
        deps.dedup();
        pkg.depends_on = deps;
    }
    Ok(pkgs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_rpm_names() {
        assert_eq!(
            split_file_name("curl-7.76.1-26.el9.src.rpm"),
            Some(("curl", "7.76.1", "26.el9"))
        );
        assert_eq!(
            split_file_name("python-3.9-libs-3.9.18-1.el9.src.rpm"),
            Some(("python-3.9-libs", "3.9.18", "1.el9"))
        );
        assert_eq!(split_file_name("no-dots"), None);
        assert_eq!(split_file_name("name.src.rpm"), None);
    }
}
