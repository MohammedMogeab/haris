use std::cmp::Ordering;
use std::fmt;

/// How a package relates to the project that contains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Relationship {
    #[default]
    Unknown,
    Root,
    /// For Maven `modules`; Cargo and npm workspaces later.
    Workspace,
    Direct,
    Indirect,
}

impl Relationship {
    pub const ALL: [Relationship; 5] = [
        Relationship::Unknown,
        Relationship::Root,
        Relationship::Workspace,
        Relationship::Direct,
        Relationship::Indirect,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Relationship::Unknown => "unknown",
            Relationship::Root => "root",
            Relationship::Workspace => "workspace",
            Relationship::Direct => "direct",
            Relationship::Indirect => "indirect",
        }
    }

    /// Parses a relationship name; `None` if it is unknown.
    pub fn parse(s: &str) -> Option<Relationship> {
        Relationship::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

impl fmt::Display for Relationship {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A line range in the source file a package was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Location {
    pub start_line: usize,
    pub end_line: usize,
}

/// A package found in a lockfile, manifest or package database.
///
/// More fields are added as more package sources are supported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    /// OS packages: the release (Debian revision, RPM release, Alpine `-rN`).
    pub release: String,
    /// OS packages: the epoch, 0 when absent.
    pub epoch: i64,
    /// OS packages: the CPU architecture, e.g. `amd64`.
    pub arch: String,
    /// OS packages: the source package this binary package was built from.
    pub src_name: String,
    pub src_version: String,
    pub src_release: String,
    pub src_epoch: i64,
    /// OS packages: the maintainer, as recorded by the package manager.
    pub maintainer: String,
    /// RPM packages: the module stream they belong to, e.g. `nodejs:18:8090020240123:a75119d5`.
    pub modularity_label: String,
    pub dev: bool,
    pub licenses: Vec<String>,
    pub relationship: Relationship,
    /// IDs of packages this package depends on.
    pub depends_on: Vec<String>,
    pub locations: Vec<Location>,
    /// Where the package came from, such as a tarball URL or a git repository.
    pub external_references: Vec<ExternalRef>,
    /// Path of the file holding the package's metadata (package databases only).
    pub file_path: String,
}

/// The kind of an [`ExternalRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefType {
    /// A version control repository.
    Vcs,
    /// Anything else, such as a download URL.
    Other,
}

impl RefType {
    pub const fn as_str(self) -> &'static str {
        match self {
            RefType::Vcs => "vcs",
            RefType::Other => "other",
        }
    }
}

impl fmt::Display for RefType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A reference to where a package was obtained from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExternalRef {
    pub ref_type: RefType,
    pub url: String,
}

impl ExternalRef {
    pub fn new(ref_type: RefType, url: impl Into<String>) -> Self {
        ExternalRef {
            ref_type,
            url: url.into(),
        }
    }
}

/// Sorts references by type name, then URL.
pub fn sort_external_refs(refs: &mut [ExternalRef]) {
    refs.sort_by(|a, b| {
        a.ref_type
            .as_str()
            .cmp(b.ref_type.as_str())
            .then_with(|| a.url.cmp(&b.url))
    });
}

/// The dependencies of one package, by package ID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dependency {
    pub id: String,
    pub depends_on: Vec<String>,
}

/// Package order: known relationships first (in enum order), then name, version, ID
/// and file path.
fn compare_packages(a: &Package, b: &Package) -> Ordering {
    if a.relationship != b.relationship {
        return match (a.relationship, b.relationship) {
            (Relationship::Unknown, _) => Ordering::Greater,
            (_, Relationship::Unknown) => Ordering::Less,
            (x, y) => x.cmp(&y),
        };
    }
    a.name
        .cmp(&b.name)
        .then_with(|| a.version.cmp(&b.version))
        .then_with(|| a.id.cmp(&b.id))
        .then_with(|| a.file_path.cmp(&b.file_path))
}

/// Sorts packages in the standard order.
pub fn sort_packages(pkgs: &mut [Package]) {
    pkgs.sort_by(compare_packages);
}

/// Sorts dependencies by package ID.
pub fn sort_dependencies(deps: &mut [Dependency]) {
    deps.sort_by(|a, b| a.id.cmp(&b.id));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str, rel: Relationship) -> Package {
        Package {
            id: format!("{name}@{version}"),
            name: name.into(),
            version: version.into(),
            relationship: rel,
            ..Package::default()
        }
    }

    #[test]
    fn unknown_relationship_sorts_last() {
        let mut pkgs = vec![
            pkg("a", "1", Relationship::Unknown),
            pkg("z", "1", Relationship::Indirect),
            pkg("m", "1", Relationship::Direct),
            pkg("b", "1", Relationship::Root),
        ];
        sort_packages(&mut pkgs);
        let names: Vec<_> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["b", "m", "z", "a"]);
    }

    #[test]
    fn same_relationship_sorts_by_name_then_version() {
        let mut pkgs = vec![
            pkg("b", "2", Relationship::Direct),
            pkg("b", "1", Relationship::Direct),
            pkg("a", "9", Relationship::Direct),
        ];
        sort_packages(&mut pkgs);
        let ids: Vec<_> = pkgs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["a@9", "b@1", "b@2"]);
    }

    #[test]
    fn relationship_names_round_trip() {
        for r in Relationship::ALL {
            assert_eq!(Relationship::parse(r.as_str()), Some(r));
        }
        assert_eq!(Relationship::default().to_string(), "unknown");
    }

    #[test]
    fn dependencies_sort_by_id() {
        let mut deps = vec![
            Dependency {
                id: "b".into(),
                depends_on: vec![],
            },
            Dependency {
                id: "a".into(),
                depends_on: vec![],
            },
        ];
        sort_dependencies(&mut deps);
        assert_eq!(deps[0].id, "a");
    }
}
