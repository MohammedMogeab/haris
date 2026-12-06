//! Maven versions and ranges.
//!
//! A version is split into items: numbers, qualifiers (`alpha < beta < milestone < rc <
//! snapshot < release < sp`, others after, by name) and nested lists started by `-` or by a
//! switch between digits and letters (`1.0-rc1` → `[1, 0, [rc, [1]]]`). Constraints are
//! either operator lists (`>= 1.0, < 2.0`) or Maven ranges (`[1.0,2.0)`, `(,1.5]`).

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
/// The index of the release qualifier (""), as text.
const RELEASE_INDEX: &str = "5";

/// One item of a version.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Int(i64),
    Str(String),
    List(Vec<Item>),
}

fn alias(value: &str) -> &str {
    match value {
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        v => v,
    }
}

fn string_item(value: &str, followed_by_digit: bool) -> Item {
    if followed_by_digit {
        match value {
            "a" => return Item::Str("alpha".into()),
            "b" => return Item::Str("beta".into()),
            "m" => return Item::Str("milestone".into()),
            _ => {}
        }
    }
    Item::Str(alias(value).to_string())
}

/// Digits as Go's `strconv.Atoi` reads them, clamped to the maximum on overflow.
fn int_item(digits: &str) -> Item {
    Item::Int(
        digits
            .parse()
            .unwrap_or(if digits.is_empty() { 0 } else { i64::MAX }),
    )
}

fn parse_item(is_digit: bool, s: &str) -> Item {
    if is_digit {
        int_item(s)
    } else {
        string_item(s, false)
    }
}

/// Qualifiers compare as text: their index, or `7-<name>` for unknown ones.
fn comparable_qualifier(s: &str) -> String {
    match QUALIFIERS.iter().position(|q| *q == s) {
        Some(i) => i.to_string(),
        None => format!("{}-{s}", QUALIFIERS.len()),
    }
}

impl Item {
    fn is_null(&self) -> bool {
        match self {
            Item::Int(n) => *n == 0,
            Item::Str(s) => s.is_empty(),
            Item::List(l) => l.is_empty(),
        }
    }

    /// Compares with `other`; `None` is a missing item.
    fn compare(&self, other: Option<&Item>) -> Ordering {
        match self {
            Item::Int(a) => match other {
                None => {
                    if *a == 0 {
                        Ordering::Equal
                    } else {
                        Ordering::Greater
                    }
                }
                Some(Item::Int(b)) => a.cmp(b),
                Some(Item::Str(_)) | Some(Item::List(_)) => Ordering::Greater,
            },
            Item::Str(a) => match other {
                None => comparable_qualifier(a).as_str().cmp(RELEASE_INDEX),
                Some(Item::Int(_)) | Some(Item::List(_)) => Ordering::Less,
                Some(Item::Str(b)) => comparable_qualifier(a).cmp(&comparable_qualifier(b)),
            },
            Item::List(a) => match other {
                None => a
                    .iter()
                    .map(|i| i.compare(None))
                    .find(|o| o.is_ne())
                    .unwrap_or(Ordering::Equal),
                Some(Item::Int(_)) => Ordering::Less,
                Some(Item::Str(_)) => Ordering::Greater,
                Some(Item::List(b)) => compare_lists(a, b),
            },
        }
    }
}

fn compare_lists(a: &[Item], b: &[Item]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let result = match (a.get(i), b.get(i)) {
            (None, Some(r)) => r.compare(None).reverse(),
            (Some(l), r) => l.compare(r),
            (None, None) => Ordering::Equal,
        };
        if result.is_ne() {
            return result;
        }
    }
    Ordering::Equal
}

/// Drops trailing null items. Going backwards, a null item truncates the list at its
/// position (also dropping later list items), a non-null list item is skipped over, and
/// any other non-null item stops the search.
fn normalize(items: Vec<Item>) -> Vec<Item> {
    let mut ret_len = items.len();
    for i in (0..items.len()).rev() {
        if items[i].is_null() {
            ret_len = i;
        } else if !matches!(items[i], Item::List(_)) {
            break;
        }
    }
    let mut items = items;
    items.truncate(ret_len);
    items
}

fn parse_version(v: &str) -> Vec<Item> {
    let lower = v.to_lowercase();
    let bytes = lower.as_bytes();
    // Positions count characters but slice bytes, as in the reference.
    let slice = |start: usize, end: usize| -> String {
        let end = end.min(bytes.len());
        let start = start.min(end);
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    let mut stack: Vec<Vec<Item>> = Vec::new();
    let mut list: Vec<Item> = Vec::new();
    let mut is_digit = false;
    let mut start = 0usize;
    for (i, c) in lower.chars().enumerate() {
        if c == '.' || c == '-' {
            if i == start {
                list.push(Item::Int(0));
            } else {
                list.push(parse_item(is_digit, &slice(start, i)));
            }
            start = i + 1;
            if c == '-' {
                stack.push(std::mem::take(&mut list));
            }
        } else if c.is_ascii_digit() {
            if !is_digit && i > start {
                list.push(string_item(&slice(start, i), true));
                start = i;
                stack.push(std::mem::take(&mut list));
            }
            is_digit = true;
        } else {
            if is_digit && i > start {
                list.push(parse_item(true, &slice(start, i)));
                start = i;
                stack.push(std::mem::take(&mut list));
            }
            is_digit = false;
        }
    }
    if v.len() > start {
        list.push(parse_item(is_digit, &slice(start, bytes.len())));
        stack.push(list);
    } else if stack.is_empty() {
        stack.push(list);
    }
    let mut ret = normalize(stack.pop().unwrap_or_default());
    while let Some(prev) = stack.pop() {
        let mut outer = normalize(prev);
        outer.push(Item::List(ret));
        ret = outer;
    }
    ret
}

/// A Maven version. Every string is a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    value: String,
    items: Vec<Item>,
}

impl Version {
    pub fn parse(v: &str) -> Version {
        Version {
            value: v.to_string(),
            items: parse_version(v),
        }
    }

    pub fn compare(&self, other: &Version) -> Ordering {
        compare_lists(&self.items, &other.items)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.value)
    }
}

/// An invalid constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    /// A soft requirement: any version.
    Any,
}

impl Op {
    fn check(self, v: &Version, c: &Version) -> bool {
        let ord = v.compare(c);
        match self {
            Op::Eq => ord.is_eq(),
            Op::Ne => ord.is_ne(),
            Op::Gt => ord.is_gt(),
            Op::Lt => ord.is_lt(),
            Op::Ge => ord.is_ge(),
            Op::Le => ord.is_le(),
            Op::Any => true,
        }
    }
}

/// Go's `\s`: ASCII whitespace.
const WS: &str = r"[\t\n\x0C\r ]";
const OPERATORS: &str = r"==|!=|>=|=>|<=|=<|=|>|<|";
const CONSTRAINT_VERSION: &str = r"([0-9A-Za-z\-~_\.\+]+)";

static CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("({OPERATORS}){WS}*{CONSTRAINT_VERSION}")).expect("valid regex")
});
static VALID_CONSTRAINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^{WS}*({WS}*({OPERATORS}){WS}*{CONSTRAINT_VERSION}{WS}*,?)*{WS}*$"
    ))
    .expect("valid regex")
});
static REQUIREMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([\[\(][0-9A-Za-z\-\.,]+[\]\)])").expect("valid regex"));
static SOFT_REQUIREMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9A-Za-z\-~\.]+$").expect("valid regex"));

const MIN_VERSION: &str = "-----1";
const MAX_VERSION: &str = "99999999999999999999";

fn op_from(s: &str) -> Op {
    match s {
        "" | "=" | "==" => Op::Eq,
        "!=" => Op::Ne,
        ">" => Op::Gt,
        "<" => Op::Lt,
        ">=" | "=>" => Op::Ge,
        _ => Op::Le,
    }
}

/// `||`-separated groups of conditions that must all hold.
#[derive(Debug, Clone)]
pub struct Constraints(Vec<Vec<(Op, Version)>>);

fn parse_constraints(s: &str) -> Result<Constraints, Error> {
    let mut groups = Vec::new();
    for group in s.split("||") {
        if !VALID_CONSTRAINT_RE.is_match(group) {
            return Err(Error(format!("improper constraint: {group}")));
        }
        let mut singles: Vec<&str> = CONSTRAINT_RE.find_iter(group).map(|m| m.as_str()).collect();
        let trimmed = group.trim();
        if singles.is_empty() {
            singles.push(trimmed);
        }
        let mut cs = Vec::new();
        for single in singles {
            let caps = CONSTRAINT_RE
                .captures(single)
                .ok_or_else(|| Error(format!("improper constraint: {single}")))?;
            cs.push((op_from(&caps[1]), Version::parse(&caps[2])));
        }
        groups.push(cs);
    }
    Ok(Constraints(groups))
}

fn is_closed(r: &str) -> bool {
    (r.starts_with('[') || r.starts_with('(')) && (r.ends_with(']') || r.ends_with(')'))
}

fn requirement(r: &str) -> (Op, Version) {
    if is_closed(r) {
        // The reference drops two characters at the end here (`[1.2.3]` reads `1.2.`).
        let end = r.len().saturating_sub(2).max(1);
        return (Op::Eq, Version::parse(r.get(1..end).unwrap_or("")));
    }
    if let Some(v) = r.strip_prefix('[') {
        return (Op::Ge, Version::parse(v));
    }
    if let Some(v) = r.strip_prefix('(') {
        return (Op::Gt, Version::parse(v));
    }
    if let Some(v) = r.strip_suffix(']') {
        return (Op::Le, Version::parse(v));
    }
    if let Some(v) = r.strip_suffix(')') {
        return (Op::Lt, Version::parse(v));
    }
    (Op::Any, Version::parse(r))
}

fn parse_requirements(s: &str) -> Result<Constraints, Error> {
    let v: String = s.split_whitespace().collect();
    if SOFT_REQUIREMENT_RE.is_match(&v) {
        return Ok(Constraints(vec![vec![requirement(&v)]]));
    }
    let found: Vec<&str> = REQUIREMENT_RE.find_iter(&v).map(|m| m.as_str()).collect();
    if found.is_empty() {
        return Err(Error("improper requirements".into()));
    }
    let mut groups = Vec::new();
    for r in found {
        let mut ss: Vec<String> = r.split(',').map(str::to_string).collect();
        if ss.len() > 2 {
            return Err(Error(format!("improper requirement length: {r}")));
        }
        if ss.len() == 1 && is_closed(&ss[0]) {
            groups.push(vec![requirement(&ss[0])]);
            continue;
        }
        if ss[0].len() == 1 {
            ss[0] = format!("{}{MIN_VERSION}", ss[0]);
        }
        if ss[1].len() == 1 {
            ss[1] = format!("{MAX_VERSION}{}", ss[1]);
        }
        groups.push(ss.iter().map(|x| requirement(x)).collect());
    }
    Ok(Constraints(groups))
}

impl Constraints {
    /// Parses operator constraints, or else Maven ranges.
    pub fn parse(s: &str) -> Result<Constraints, Error> {
        parse_constraints(s).or_else(|_| parse_requirements(s))
    }

    pub fn check(&self, v: &Version) -> bool {
        self.0
            .iter()
            .any(|g| g.iter().all(|(op, c)| op.check(v, c)))
    }
}
