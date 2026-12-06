//! Detects the operating system of a file system: family (e.g. `debian`, `ubuntu`, `rocky`,
//! `alpine`) and version.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

/// `CentOS Linux release 7.9.2009 (Core)` → (`CentOS Linux`, `7.9.2009`).
static RELEASE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(.*) release ([0-9][0-9.]*)").expect("valid regex"));

/// An operating system, e.g. family `debian`, name (version) `12.5`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Os {
    pub family: String,
    pub name: String,
}

impl Os {
    fn new(family: &str, name: &str) -> Os {
        Os {
            family: family.to_string(),
            name: name.to_string(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.family.is_empty() && self.name.is_empty()
    }

    /// Merges a result from another file.
    ///
    /// A Debian or Red Hat result can be replaced by a more specific one (Ubuntu also ships
    /// `/etc/debian_version`). Otherwise the first family is kept and the fullest version
    /// wins (`7` → `7.9.2009`).
    pub fn merge(&mut self, new: Os) {
        if new.is_empty() {
            return;
        }
        if (self.family == "redhat" || self.family == "debian") && !new.family.is_empty() {
            *self = new;
            return;
        }
        if self.family.is_empty() {
            self.family = new.family.clone();
        }
        if self.name.is_empty()
            || (self.family == new.family && new.name.starts_with(&format!("{}.", self.name)))
        {
            self.name = new.name;
        }
    }
}

/// The OS family for an `ID` in os-release, or `None` if unsupported.
fn family_from_id(id: &str) -> Option<&'static str> {
    Some(match id {
        "activestate" => "activestate",
        "rhel" => "redhat",
        "centos" => "centos",
        "rocky" => "rocky",
        "almalinux" => "alma",
        "ol" => "oracle",
        "fedora" => "fedora",
        "alpine" => "alpine",
        "ubuntu" => "ubuntu",
        "bottlerocket" => "bottlerocket",
        "opensuse-tumbleweed" => "opensuse-tumbleweed",
        "opensuse-leap" | "opensuse" => "opensuse-leap",
        "sles" => "sles",
        "sle-micro" | "sl-micro" | "sle-micro-rancher" => "slem",
        "photon" => "photon",
        "wolfi" => "wolfi",
        "chainguard" => "chainguard",
        "azurelinux" => "azurelinux",
        "mariner" => "cbl-mariner",
        "echo" => "echo",
        "minimos" => "minimos",
        "coreos" => "coreos",
        _ => return None,
    })
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l))
}

/// Parses `/etc/os-release`. Debian is not identified here; see [`parse_debian_version`].
pub fn parse_os_release(text: &str) -> Option<Os> {
    let (mut id, mut name, mut version_id) = ("", "", "");
    for line in lines(text) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']);
        match key.trim() {
            "NAME" => name = value,
            "ID" => id = value,
            "VERSION_ID" => version_id = value,
            _ => {}
        }
    }
    let family = family_from_id(id)?;
    if version_id.is_empty() {
        return None;
    }
    let family = if family == "centos" && name == "CentOS Stream" {
        "centos-stream"
    } else {
        family
    };
    Some(Os::new(family, version_id))
}

/// `/etc/debian_version`: the first line is the version (e.g. `12.5`, `bookworm/sid`).
pub fn parse_debian_version(text: &str) -> Option<Os> {
    first_line(text).map(|l| Os::new("debian", l))
}

/// `/etc/alpine-release`: the first line is the version (e.g. `3.19.1`).
pub fn parse_alpine_release(text: &str) -> Option<Os> {
    first_line(text).map(|l| Os::new("alpine", l))
}

/// `/etc/lsb-release` on Ubuntu: `DISTRIB_RELEASE` after `DISTRIB_ID=Ubuntu`.
pub fn parse_lsb_release(text: &str) -> Option<Os> {
    let mut is_ubuntu = false;
    for line in lines(text) {
        if line == "DISTRIB_ID=Ubuntu" {
            is_ubuntu = true;
        } else if is_ubuntu && let Some(v) = line.strip_prefix("DISTRIB_RELEASE=") {
            return Some(Os::new("ubuntu", v.trim()));
        }
    }
    None
}

fn first_line(text: &str) -> Option<&str> {
    if text.is_empty() {
        return None;
    }
    lines(text).next()
}

type ParseFn = fn(&str) -> Option<Os>;

/// Release files that identify the OS, relative to the root, with their parsers.
pub const RELEASE_FILES: [(&str, ParseFn); 14] = [
    ("etc/redhat-release", parse_redhat_release),
    ("etc/centos-release", parse_centos_release),
    ("etc/rocky-release", parse_rocky_release),
    ("etc/almalinux-release", parse_alma_release),
    ("etc/oracle-release", parse_oracle_release),
    ("etc/fedora-release", parse_fedora_release),
    ("usr/lib/fedora-release", parse_fedora_release),
    ("etc/system-release", parse_system_release),
    ("usr/lib/system-release", parse_system_release),
    ("etc/debian_version", parse_debian_version),
    ("etc/alpine-release", parse_alpine_release),
    ("etc/lsb-release", parse_lsb_release),
    ("etc/os-release", parse_os_release),
    ("usr/lib/os-release", parse_os_release),
];

/// Parses a release file found at `path` (relative to the root, `/`-separated).
/// `None` if the path is not a release file or its content does not identify an OS.
pub fn parse_release_file(path: &str, content: &[u8]) -> Option<Os> {
    let (_, parse) = RELEASE_FILES.iter().find(|(p, _)| *p == path)?;
    parse(&String::from_utf8_lossy(content))
}

/// Detects the OS of the file system rooted at `root`. Returns `None` if no supported
/// release file is found.
pub fn detect(root: &Path) -> Option<Os> {
    let mut os = Os::default();
    for (path, _) in RELEASE_FILES {
        if let Ok(bytes) = std::fs::read(root.join(path))
            && let Some(found) = parse_release_file(path, &bytes)
        {
            os.merge(found);
        }
    }
    (!os.family.is_empty()).then_some(os)
}

/// Parses a Red Hat style release file line by line. The first line that names an
/// accepted distribution wins; a line that is not `<name> release <version>` ends the
/// search.
fn parse_release(text: &str, family: fn(&str) -> Option<&'static str>) -> Option<Os> {
    let mut lines: Vec<&str> = lines(text).collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for line in lines {
        let caps = RELEASE_RE.captures(line.trim())?;
        if let Some(family) = family(&caps[1].to_lowercase()) {
            return Some(Os::new(family, &caps[2]));
        }
    }
    None
}

/// `/etc/redhat-release`, also present on CentOS, Rocky, AlmaLinux, Oracle and Fedora.
pub fn parse_redhat_release(text: &str) -> Option<Os> {
    parse_release(text, |name| {
        Some(match name {
            "centos" | "centos linux" => "centos",
            "rocky" | "rocky linux" => "rocky",
            "alma" | "almalinux" | "alma linux" => "alma",
            "oracle" | "oracle linux" | "oracle linux server" => "oracle",
            "fedora" | "fedora linux" => "fedora",
            _ => "redhat",
        })
    })
}

/// `/etc/centos-release`.
pub fn parse_centos_release(text: &str) -> Option<Os> {
    parse_release(text, |name| {
        matches!(name, "centos" | "centos linux").then_some("centos")
    })
}

/// `/etc/rocky-release`.
pub fn parse_rocky_release(text: &str) -> Option<Os> {
    parse_release(text, |name| {
        matches!(name, "rocky" | "rocky linux").then_some("rocky")
    })
}

/// `/etc/almalinux-release`.
pub fn parse_alma_release(text: &str) -> Option<Os> {
    parse_release(text, |name| {
        matches!(name, "alma" | "almalinux" | "alma linux").then_some("alma")
    })
}

/// `/etc/oracle-release`: any distribution name is accepted.
pub fn parse_oracle_release(text: &str) -> Option<Os> {
    parse_release(text, |_| Some("oracle"))
}

/// `/etc/fedora-release`.
pub fn parse_fedora_release(text: &str) -> Option<Os> {
    parse_release(text, |name| {
        matches!(name, "fedora" | "fedora linux").then_some("fedora")
    })
}

/// `/etc/system-release` on Amazon Linux: `Amazon Linux release 2 (Karoo)` → `2 (Karoo)`,
/// `Amazon Linux AMI release 2018.03` → `AMI release 2018.03`.
pub fn parse_system_release(text: &str) -> Option<Os> {
    for line in lines(text) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if line.starts_with("Amazon Linux release 2") {
            if fields.len() < 5 {
                continue;
            }
            return Some(Os::new("amazon", &fields[3..].join(" ")));
        } else if line.starts_with("Amazon Linux") {
            return Some(Os::new("amazon", &fields[2..].join(" ")));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release() {
        let ubuntu = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n";
        assert_eq!(parse_os_release(ubuntu), Some(Os::new("ubuntu", "22.04")));
        let stream = "NAME=\"CentOS Stream\"\nID=\"centos\"\nVERSION_ID='9'\n";
        assert_eq!(
            parse_os_release(stream),
            Some(Os::new("centos-stream", "9"))
        );
        assert_eq!(parse_os_release("ID=debian\nVERSION_ID=\"12\"\n"), None);
        assert_eq!(parse_os_release("ID=alpine\n"), None);
    }

    #[test]
    fn single_line_files() {
        assert_eq!(
            parse_debian_version("12.5\n"),
            Some(Os::new("debian", "12.5"))
        );
        assert_eq!(
            parse_alpine_release("3.19.1\n"),
            Some(Os::new("alpine", "3.19.1"))
        );
        assert_eq!(parse_alpine_release(""), None);
        let lsb = "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=20.04\n";
        assert_eq!(parse_lsb_release(lsb), Some(Os::new("ubuntu", "20.04")));
        assert_eq!(parse_lsb_release("DISTRIB_RELEASE=20.04\n"), None);
    }

    #[test]
    fn red_hat_release_files() {
        let rocky = "Rocky Linux release 9.3 (Blue Onyx)
";
        assert_eq!(parse_redhat_release(rocky), Some(Os::new("rocky", "9.3")));
        assert_eq!(parse_rocky_release(rocky), Some(Os::new("rocky", "9.3")));
        let rhel = "Red Hat Enterprise Linux release 9.4 (Plow)
";
        assert_eq!(parse_redhat_release(rhel), Some(Os::new("redhat", "9.4")));
        assert_eq!(parse_centos_release(rhel), None);
        assert_eq!(
            parse_redhat_release("CentOS Linux release 7.9.2009 (Core)"),
            Some(Os::new("centos", "7.9.2009"))
        );
        assert_eq!(
            parse_alma_release(
                "AlmaLinux release 8.10 (Cerulean Leopard)
"
            ),
            Some(Os::new("alma", "8.10"))
        );
        assert_eq!(
            parse_oracle_release(
                "Oracle Linux Server release 8.9
"
            ),
            Some(Os::new("oracle", "8.9"))
        );
        assert_eq!(
            parse_fedora_release(
                "Fedora release 39 (Thirty Nine)
"
            ),
            Some(Os::new("fedora", "39"))
        );
        // A line that is not a release line ends the search.
        assert_eq!(
            parse_redhat_release(
                "garbage
Rocky Linux release 9.3
"
            ),
            None
        );
        assert_eq!(parse_redhat_release(""), None);
    }

    #[test]
    fn amazon_system_release() {
        assert_eq!(
            parse_system_release(
                "Amazon Linux release 2 (Karoo)
"
            ),
            Some(Os::new("amazon", "2 (Karoo)"))
        );
        assert_eq!(
            parse_system_release(
                "Amazon Linux release 2023.4.20240401 (Amazon Linux)
"
            ),
            Some(Os::new("amazon", "2023.4.20240401 (Amazon Linux)"))
        );
        assert_eq!(
            parse_system_release(
                "Amazon Linux AMI release 2018.03
"
            ),
            Some(Os::new("amazon", "AMI release 2018.03"))
        );
        assert_eq!(
            parse_system_release(
                "Amazon Linux release 2
"
            ),
            None
        );
    }

    #[test]
    fn merge_rules() {
        // Ubuntu ships /etc/debian_version: the more specific result replaces Debian.
        let mut os = Os::new("debian", "bookworm/sid");
        os.merge(Os::new("ubuntu", "24.04"));
        assert_eq!(os, Os::new("ubuntu", "24.04"));
        // The fullest version wins within one family.
        let mut os = Os::new("centos", "7");
        os.merge(Os::new("centos", "7.9.2009"));
        assert_eq!(os.name, "7.9.2009");
        // Another family does not replace a non-Debian one.
        let mut os = Os::new("alpine", "3.19.1");
        os.merge(Os::new("ubuntu", "22.04"));
        assert_eq!(os, Os::new("alpine", "3.19.1"));
    }

    #[test]
    fn detects_from_a_file_system() {
        let root = std::env::temp_dir().join(format!("haris-os-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/debian_version"), "bookworm/sid\n").unwrap();
        std::fs::write(
            root.join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
        )
        .unwrap();
        let os = detect(&root);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(os, Some(Os::new("ubuntu", "24.04")));
    }
}
