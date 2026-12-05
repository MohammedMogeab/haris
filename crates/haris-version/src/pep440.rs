//! Python package versions and specifiers (PEP 440):
//! `1.0`, `1!2.0rc1.post2.dev3+local.7`, `>=1.0,<2.0`, `~=2.2`, `==1.*`, `!=1.5`, `===x`.
//!
//! See <https://peps.python.org/pep-0440/>. Ordering follows the reference `packaging`
//! implementation.

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use crate::part::{Part, Parts, parse_uint};

/// The version pattern (case-insensitive).
const VERSION_PATTERN: &str = concat!(
    r"v?",
    r"(?:",
    r"(?:(?P<epoch>[0-9]+)!)?",
    r"(?P<release>[0-9]+(?:\.[0-9]+)*)",
    r"(?P<pre>[-_\.]?(?P<pre_l>(a|b|c|rc|alpha|beta|pre|preview))[-_\.]?(?P<pre_n>[0-9]+)?)?",
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_\.]?(?P<post_l>post|rev|r)[-_\.]?(?P<post_n2>[0-9]+)?))?",
    r"(?P<dev>[-_\.]?(?P<dev_l>dev)[-_\.]?(?P<dev_n>[0-9]+)?)?)",
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?",
);

/// The same pattern without capture names, for use inside larger patterns.
fn unnamed(pattern: &str) -> String {
    Regex::new(r"\?P<[a-z_0-9]+>")
        .expect("valid regex")
        .replace_all(pattern, "")
        .into_owned()
}

/// Operators, longest first; a version must follow, so the order does not change matches.
const OPERATORS: &str = r"===|==|!=|>=|<=|~=|=|>|<|";

/// ASCII whitespace.
const WS: &str = r"[\t\n\x0C\r ]";

static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)^{WS}*{VERSION_PATTERN}{WS}*$")).expect("valid regex")
});
static SPECIFIER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(?P<operator>({OPERATORS})){WS}*(?P<version>{}(\.\*)?)",
        unnamed(VERSION_PATTERN)
    ))
    .expect("valid regex")
});
// Case-sensitive, unlike the specifier pattern.
static VALID_SPECIFIERS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^{WS}*({WS}*({OPERATORS}){WS}*({}(\.\*)?){WS}*,?)*{WS}*$",
        unnamed(VERSION_PATTERN)
    ))
    .expect("valid regex")
});
static PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]+)((?:a|b|c|rc)[0-9]+)$").expect("valid regex"));

/// The version or specifier is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LetterNumber {
    letter: String,
    number: u64,
}

impl LetterNumber {
    fn is_null(&self) -> bool {
        self.letter.is_empty() && self.number == 0
    }
}

/// A parsed PEP 440 version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    pre: LetterNumber,
    post: LetterNumber,
    dev: LetterNumber,
    local: String,
    key: Vec<Part>,
    /// Set by a specifier check that treats pre-releases as normal releases.
    pre_release_included: bool,
    original: String,
}

impl Version {
    pub fn parse(v: &str) -> Result<Version, Error> {
        let malformed = || Error(format!("malformed version: {v}"));
        let caps = VERSION_RE.captures(v).ok_or_else(malformed)?;
        let get = |name: &str| {
            caps.name(name)
                .map(|m| m.as_str())
                .filter(|s| !s.is_empty())
        };
        let num = |name: &str| match get(name) {
            None => Ok(0),
            Some(s) => parse_uint(s).ok_or_else(malformed),
        };

        let release = get("release")
            .unwrap_or_default()
            .split('.')
            .map(|s| parse_uint(s).ok_or_else(malformed))
            .collect::<Result<Vec<_>, _>>()?;
        let pre_letter = match get("pre_l").map(str::to_lowercase).as_deref() {
            Some("a" | "alpha") => "a",
            Some("b" | "beta") => "b",
            Some("rc" | "c" | "pre" | "preview") => "rc",
            _ => "",
        };
        let post_letter = match get("post_l").map(str::to_lowercase).as_deref() {
            Some("post" | "rev" | "r") => "post",
            _ if get("post_n1").is_some() || get("post_n2").is_some() => "post",
            _ => "",
        };
        let post_number = match get("post_n1") {
            Some(_) => num("post_n1")?,
            None => num("post_n2")?,
        };
        let pre = LetterNumber {
            letter: pre_letter.into(),
            number: num("pre_n")?,
        };
        let post = LetterNumber {
            letter: post_letter.into(),
            number: post_number,
        };
        let dev = LetterNumber {
            letter: get("dev_l").map(str::to_lowercase).unwrap_or_default(),
            number: num("dev_n")?,
        };
        let local = get("local").map(str::to_lowercase).unwrap_or_default();
        let epoch = num("epoch")?;
        let key = cmp_key(epoch, &release, &pre, &post, &dev, &local);
        Ok(Version {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
            key,
            pre_release_included: false,
            original: v.to_string(),
        })
    }

    /// The version as given.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// The local label, e.g. `ubuntu.1` in `1.0+ubuntu.1`.
    pub fn local(&self) -> &str {
        &self.local
    }

    /// The normalized version without the local label.
    pub fn public(&self) -> String {
        let s = self.to_string();
        s.split('+').next().unwrap_or_default().to_string()
    }

    /// Epoch and release only, e.g. `1!2.0` for `1!2.0rc1.post3`.
    pub fn base_version(&self) -> String {
        let mut s = String::new();
        if self.epoch != 0 {
            s.push_str(&format!("{}!", self.epoch));
        }
        s.push_str(&join(&self.release));
        s
    }

    pub fn is_pre_release(&self) -> bool {
        !self.pre_release_included && (!self.pre.is_null() || !self.dev.is_null())
    }

    pub fn is_post_release(&self) -> bool {
        !self.post.is_null()
    }

    /// Compares by epoch, release, pre-release, post-release, development release and
    /// local label, as PEP 440 orders them.
    pub fn compare(&self, other: &Version) -> Ordering {
        if self.to_string() == other.to_string() {
            return Ordering::Equal;
        }
        let mut k1 = self.key.clone();
        let k2 = &other.key;
        // Pad this release with zeros to the other's length.
        if let (Part::Parts(r1), Part::Parts(r2)) = (&k1[1], &k2[1]) {
            k1[1] = Part::Parts(r1.padding(r2.0.len(), &Part::Uint(0)));
        }
        Parts(k1).compare_parts(&Parts(k2.clone()))
    }
}

fn join(release: &[u64]) -> String {
    release
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The sort key from the reference implementation.
fn cmp_key(
    epoch: u64,
    release: &[u64],
    pre: &LetterNumber,
    post: &LetterNumber,
    dev: &LetterNumber,
    local: &str,
) -> Vec<Part> {
    let pair = |ln: &LetterNumber| {
        Part::Parts(Parts(vec![
            Part::Str(ln.letter.clone()),
            Part::Uint(ln.number),
        ]))
    };
    let release = Parts(release.iter().map(|&n| Part::Uint(n)).collect()).normalize();
    // A dev release with no pre or post release sorts before its pre-releases.
    let pre_key = if pre.is_null() && post.is_null() && !dev.is_null() {
        Part::NegativeInfinity
    } else if pre.is_null() {
        Part::Infinity
    } else {
        pair(pre)
    };
    // Without a post release, sort before those with one.
    let post_key = if post.is_null() {
        Part::NegativeInfinity
    } else {
        pair(post)
    };
    // Without a dev release, sort after those with one.
    let dev_key = if dev.is_null() {
        Part::Infinity
    } else {
        pair(dev)
    };
    // Local labels: alphanumeric before numeric segments, numeric compared as numbers,
    // shorter before longer when the prefix matches.
    let local_key = if local.is_empty() {
        Part::NegativeInfinity
    } else {
        Part::Parts(Parts(
            local
                .split('.')
                .map(|l| parse_uint(l).map_or_else(|| Part::PreStr(l.to_string()), Part::Uint))
                .collect(),
        ))
    };
    vec![
        Part::Uint(epoch),
        Part::Parts(release),
        pre_key,
        post_key,
        dev_key,
        local_key,
    ]
}

/// The normalized form, e.g. `1.0.dev0` for `1.0-DEV`.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 {
            write!(f, "{}!", self.epoch)?;
        }
        f.write_str(&join(&self.release))?;
        if !self.pre.is_null() {
            write!(f, "{}{}", self.pre.letter, self.pre.number)?;
        }
        if !self.post.is_null() {
            write!(f, ".post{}", self.post.number)?;
        }
        if !self.dev.is_null() {
            write!(f, ".dev{}", self.dev.number)?;
        }
        if !self.local.is_empty() {
            write!(f, "+{}", self.local)?;
        }
        Ok(())
    }
}

/// Options for checking specifiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Treat pre-release and development versions like normal releases.
    pub include_pre_release: bool,
    /// Allow local labels in specifiers (`>= 4.2.8+sp1`) and compare local labels strictly.
    /// PEP 440 forbids them; some advisories need them.
    pub allow_local_specifier: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Equal,
    NotEqual,
    GreaterThan,
    LessThan,
    GreaterThanEqual,
    LessThanEqual,
    Compatible,
    Arbitrary,
}

impl Op {
    fn parse(s: &str) -> Op {
        match s {
            "!=" => Op::NotEqual,
            ">" => Op::GreaterThan,
            "<" => Op::LessThan,
            ">=" => Op::GreaterThanEqual,
            "<=" => Op::LessThanEqual,
            "~=" => Op::Compatible,
            "===" => Op::Arbitrary,
            _ => Op::Equal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Specifier {
    version: String,
    op: Op,
    original: String,
}

/// Specifier sets joined by `||`; each set's terms are joined by commas or spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Specifiers {
    groups: Vec<Vec<Specifier>>,
    options: Options,
}

impl Specifiers {
    pub fn parse(s: &str) -> Result<Specifiers, Error> {
        Specifiers::parse_with(s, Options::default())
    }

    pub fn parse_with(s: &str, options: Options) -> Result<Specifiers, Error> {
        let groups = s
            .split("||")
            .map(|group| {
                let group = if group.trim() == "*" {
                    ">=0.0.0"
                } else {
                    group
                };
                if !VALID_SPECIFIERS_RE.is_match(group) {
                    return Err(Error(format!("improper constraint: {group}")));
                }
                let terms: Vec<&str> = SPECIFIER_RE.find_iter(group).map(|m| m.as_str()).collect();
                if terms.is_empty() {
                    return new_specifier(group.trim(), options).map(|s| vec![s]);
                }
                terms
                    .into_iter()
                    .map(|t| new_specifier(t, options))
                    .collect()
            })
            .collect::<Result<_, _>>()?;
        Ok(Specifiers { groups, options })
    }

    /// True if `v` satisfies every term of at least one set.
    pub fn check(&self, v: &Version) -> bool {
        let mut v = v.clone();
        if self.options.include_pre_release {
            v.pre_release_included = true;
        }
        self.groups.iter().any(|g| {
            g.iter().all(|s| {
                let candidate = if self.options.allow_local_specifier {
                    v.clone()
                } else {
                    strip_local(&v, s)
                };
                s.matches(&candidate)
            })
        })
    }
}

impl fmt::Display for Specifiers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, group) in self.groups.iter().enumerate() {
            if i > 0 {
                f.write_str("||")?;
            }
            for (j, s) in group.iter().enumerate() {
                if j > 0 {
                    f.write_str(",")?;
                }
                f.write_str(&s.original)?;
            }
        }
        Ok(())
    }
}

fn new_specifier(s: &str, options: Options) -> Result<Specifier, Error> {
    let caps = SPECIFIER_RE
        .captures(s)
        .ok_or_else(|| Error(format!("improper specifier: {s}")))?;
    let op = caps.name("operator").map_or("", |m| m.as_str());
    let version = caps.name("version").map_or("", |m| m.as_str());
    if op != "===" {
        validate(op, version, options)?;
    }
    Ok(Specifier {
        version: version.to_string(),
        op: Op::parse(op),
        original: s.to_string(),
    })
}

fn validate(op: &str, version: &str, options: Options) -> Result<(), Error> {
    let (version, wildcard) = match version.strip_suffix(".*") {
        Some(v) => (v, true),
        None => (version, false),
    };
    let v = Version::parse(version)?;
    let local_err = || Error("local versions cannot be specified".into());
    match op {
        "" | "=" | "==" | "!=" => {
            if wildcard && (!v.dev.is_null() || !v.local.is_empty()) {
                return Err(Error(
                    "the (non)equality operators don't allow to use a wild card and a dev or \
                     local version together"
                        .into(),
                ));
            }
        }
        "~=" => {
            if wildcard {
                return Err(Error("a wild card is not allowed".into()));
            } else if v.release.len() < 2 {
                return Err(Error(
                    "the compatible operator requires at least two digits in the release \
                     segment"
                        .into(),
                ));
            } else if !v.local.is_empty() && !options.allow_local_specifier {
                return Err(local_err());
            }
        }
        _ => {
            if wildcard {
                return Err(Error("a wild card is not allowed".into()));
            } else if !v.local.is_empty() && !options.allow_local_specifier {
                return Err(local_err());
            }
        }
    }
    Ok(())
}

/// Drops the candidate's local label where PEP 440 says it is ignored. A re-parsed
/// version no longer counts pre-releases as included.
fn strip_local(v: &Version, s: &Specifier) -> Version {
    if v.local.is_empty() {
        return v.clone();
    }
    let public = || Version::parse(&v.public()).unwrap_or_else(|_| v.clone());
    match s.op {
        Op::Equal | Op::NotEqual => {
            // Keep the local label when the specifier has one: then it must match exactly.
            let spec = s.version.strip_suffix(".*").unwrap_or(&s.version);
            if Version::parse(spec).is_ok_and(|p| !p.local.is_empty()) {
                v.clone()
            } else {
                public()
            }
        }
        Op::Arbitrary => v.clone(),
        _ => public(),
    }
}

impl Specifier {
    fn matches(&self, v: &Version) -> bool {
        let spec = self.version.as_str();
        match self.op {
            Op::Equal => equal(v, spec),
            Op::NotEqual => !equal(v, spec),
            Op::GreaterThan => greater_than(v, spec),
            Op::LessThan => less_than(v, spec),
            Op::GreaterThanEqual => with_spec(spec, |s| v.compare(&s).is_ge()),
            Op::LessThanEqual => with_spec(spec, |s| v.compare(&s).is_le()),
            Op::Compatible => compatible(v, spec),
            Op::Arbitrary => v.to_string().to_lowercase() == spec.to_lowercase(),
        }
    }
}

/// Parses the specifier version and applies `f`; an unparsable version matches nothing.
fn with_spec(spec: &str, f: impl FnOnce(Version) -> bool) -> bool {
    Version::parse(spec).is_ok_and(f)
}

fn same_base(a: &Version, b: &Version) -> bool {
    match (
        Version::parse(&a.base_version()),
        Version::parse(&b.base_version()),
    ) {
        (Ok(x), Ok(y)) => x.compare(&y).is_eq(),
        _ => false,
    }
}

/// `<V`: also excludes pre-releases of V itself unless V is a pre-release
/// (`<3.1` does not match `3.1.dev0` but matches `3.0.dev0`).
fn less_than(v: &Version, spec: &str) -> bool {
    with_spec(spec, |s| {
        if !v.compare(&s).is_lt() {
            return false;
        }
        !(!s.is_pre_release() && v.is_pre_release() && same_base(v, &s))
    })
}

/// `>V`: also excludes post-releases of V itself unless V is a post-release
/// (`>3.1` does not match `3.1.post0` but matches `3.2.post0`).
fn greater_than(v: &Version, spec: &str) -> bool {
    with_spec(spec, |s| {
        if !v.compare(&s).is_gt() {
            return false;
        }
        !(!s.is_post_release() && v.is_post_release() && same_base(v, &s))
    })
}

/// `~=2.2` means `>=2.2, ==2.*`.
fn compatible(v: &Version, spec: &str) -> bool {
    let Ok(spec_version) = Version::parse(spec) else {
        return false;
    };
    let prefix: Vec<String> = version_split(&spec_version.public())
        .into_iter()
        .take_while(|s| !s.starts_with("post") && !s.starts_with("dev"))
        .collect();
    let Some((_, head)) = prefix.split_last() else {
        return false;
    };
    let prefix = format!("{}.*", head.join("."));
    v.compare(&spec_version).is_ge() && equal(v, &prefix)
}

fn equal(v: &Version, spec: &str) -> bool {
    let Some(spec_prefix) = spec.strip_suffix(".*") else {
        return with_spec(spec, |s| s.compare(v).is_eq());
    };
    // Prefix matching ignores the local label, and treats a pre-release as its own segment.
    let Ok(prospective) = Version::parse(&v.public()) else {
        return false;
    };
    let split_spec = version_split(spec_prefix);
    let mut split_prospective = version_split(&prospective.to_string());
    split_prospective.truncate(split_spec.len());
    let (padded_spec, padded_prospective) = pad_version(&split_spec, &split_prospective);
    padded_spec == padded_prospective
}

/// Splits on dots, also splitting a release from an attached pre-release (`1rc2` → `1`, `rc2`).
fn version_split(version: &str) -> Vec<String> {
    let mut out = Vec::new();
    for v in version.split('.') {
        match PREFIX_RE.captures(v) {
            Some(c) => {
                out.push(c[1].to_string());
                out.push(c[2].to_string());
            }
            None => out.push(v.to_string()),
        }
    }
    out
}

/// Go's `strconv.Atoi` success: an optional sign and decimal digits fitting in 64 bits.
fn is_digits(s: &str) -> bool {
    s.parse::<i64>().is_ok()
}

/// Pads the numeric release parts of both sides with zeros.
///
/// This keeps two quirks of the reference implementation so results match: the right
/// side's remainder is taken from the left list, and each padding loop re-checks the
/// length difference as it grows, adding only about half of the missing zeros.
fn pad_version(left: &[String], right: &[String]) -> (Vec<String>, Vec<String>) {
    let mut left_release: Vec<String> = left.iter().filter(|s| is_digits(s)).cloned().collect();
    let mut right_release: Vec<String> = right.iter().filter(|s| is_digits(s)).cloned().collect();
    let left_rest = left.get(left_release.len()..).unwrap_or_default().to_vec();
    let right_rest = left.get(right_release.len()..).unwrap_or_default().to_vec();
    let diff = |a: &Vec<String>, b: &Vec<String>| a.len() as isize - b.len() as isize;
    let mut i = 0;
    while i < diff(&left_release, &right_release) {
        right_release.push("0".into());
        i += 1;
    }
    let mut i = 0;
    while i < diff(&right_release, &left_release) {
        left_release.push("0".into());
        i += 1;
    }
    left_release.extend(left_rest);
    right_release.extend(right_rest);
    (left_release, right_release)
}
