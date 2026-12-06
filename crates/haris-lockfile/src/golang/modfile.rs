//! The `go.mod` file format: a line-oriented syntax of directives (`module`, `go`,
//! `require`, `replace`, ...), optionally grouped in `verb ( ... )` blocks, with `//`
//! comments. A `// indirect` comment after a requirement marks it as indirect.
//!
//! Only the information needed to list dependencies is kept, but files are accepted or
//! rejected by the same rules as the Go toolchain.

use std::sync::LazyLock;

use regex::Regex;

use haris_version::gosemver as semver;

/// A parsed `go.mod` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModFile {
    /// The `module` path, if present.
    pub module: Option<String>,
    /// The `go` version, e.g. `1.21` or `1.22.3`.
    pub go: Option<String>,
    /// The `toolchain` name, e.g. `go1.22.3`.
    pub toolchain: Option<String>,
    pub require: Vec<Require>,
    pub replace: Vec<Replace>,
    /// Byte ranges of `retract` lines (statement or block line), in file order.
    pub retract_spans: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Require {
    pub path: String,
    pub version: String,
    pub indirect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replace {
    pub old_path: String,
    /// Empty when every version is replaced.
    pub old_version: String,
    pub new_path: String,
    /// Empty when the replacement is a local directory.
    pub new_version: String,
}

/// Rewrites a version found in the file, or rejects it. Without one, versions must have
/// a canonical form ([`canonical_version`]) and are stored canonicalized.
pub type VersionFixer = fn(path: &str, version: &str) -> std::result::Result<String, String>;

/// A syntax or semantic error, with its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "go.mod:{}: {}", self.line, self.message)
    }
}

// ---------------------------------------------------------------------------------------
// Lexer

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Pos {
    line: usize,
    line_rune: usize,
    byte: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Eof,
    EolComment,
    Ident,
    Str,
    Comment,
    Char(u8),
}

impl Kind {
    fn is_eol(self) -> bool {
        matches!(self, Kind::Eof | Kind::EolComment | Kind::Char(b'\n'))
    }
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    pos: Pos,
    end: Pos,
    text: String,
}

#[derive(Debug, Clone)]
struct Comment {
    start: Pos,
    token: String,
}

/// Decodes one character; invalid UTF-8 yields U+FFFD with length 1.
fn decode(b: &[u8]) -> (char, usize) {
    let n = match b.first() {
        None => return ('\0', 0),
        Some(&c) if c < 0x80 => return (c as char, 1),
        Some(&c) if c >= 0xF0 => 4,
        Some(&c) if c >= 0xE0 => 3,
        Some(&c) if c >= 0xC0 => 2,
        _ => return ('\u{FFFD}', 1),
    };
    match b.get(..n).and_then(|s| std::str::from_utf8(s).ok()) {
        Some(s) => (s.chars().next().unwrap_or('\u{FFFD}'), n),
        None => ('\u{FFFD}', 1),
    }
}

/// Unicode format characters and other invisible code points that are not printable.
fn is_invisible(c: char) -> bool {
    matches!(c as u32,
        0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x180E | 0x200B..=0x200F
        | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0xE000..=0xF8FF | 0xF0000..=0x10FFFF)
}

fn is_print(c: char) -> bool {
    c == ' ' || !(c.is_control() || c.is_whitespace() || is_invisible(c))
}

fn is_ident(c: Option<char>) -> bool {
    match c {
        None => false,
        Some(' ' | '(' | ')' | '[' | ']' | '{' | '}' | ',') => false,
        Some(c) => !c.is_whitespace() && is_print(c),
    }
}

struct Lexer<'a> {
    data: &'a [u8],
    pos: Pos,
    token: Token,
    /// End-of-line comments, in file order.
    suffix_comments: Vec<Comment>,
}

type Result<T> = std::result::Result<T, Error>;

impl<'a> Lexer<'a> {
    fn new(data: &'a [u8]) -> Self {
        let start = Pos {
            line: 1,
            line_rune: 1,
            byte: 0,
        };
        Lexer {
            data,
            pos: start,
            token: Token {
                kind: Kind::Eof,
                pos: start,
                end: start,
                text: String::new(),
            },
            suffix_comments: Vec::new(),
        }
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(Error {
            line: self.pos.line,
            message: message.into(),
        })
    }

    fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos.byte..]
    }

    fn eof(&self) -> bool {
        self.pos.byte >= self.data.len()
    }

    fn peek_rune(&self) -> Option<char> {
        (!self.eof()).then(|| decode(self.remaining()).0)
    }

    fn peek_prefix(&self, prefix: &str) -> bool {
        self.remaining().starts_with(prefix.as_bytes())
    }

    fn read_rune(&mut self) -> char {
        let (c, size) = decode(self.remaining());
        if c == '\n' {
            self.pos.line += 1;
            self.pos.line_rune = 1;
        } else {
            self.pos.line_rune += 1;
        }
        self.pos.byte += size;
        c
    }

    fn start_token(&mut self) {
        self.token.pos = self.pos;
        self.token.text.clear();
    }

    fn end_token(&mut self, kind: Kind) {
        let mut text = &self.data[self.token.pos.byte..self.pos.byte];
        if matches!(kind, Kind::Comment | Kind::EolComment) {
            text = text
                .strip_suffix(b"\r\n")
                .or_else(|| text.strip_suffix(b"\n"))
                .unwrap_or(text);
        }
        self.token.kind = kind;
        self.token.text = String::from_utf8_lossy(text).into_owned();
        self.token.end = self.pos;
    }

    fn lex(&mut self) -> Result<Token> {
        let tok = self.token.clone();
        self.read_token()?;
        Ok(tok)
    }

    fn peek(&self) -> Kind {
        self.token.kind
    }

    fn read_token(&mut self) -> Result<()> {
        while !self.eof() {
            let c = self.peek_rune();
            if matches!(c, Some(' ' | '\t' | '\r')) {
                self.read_rune();
                continue;
            }
            if self.peek_prefix("//") {
                self.start_token();
                // A suffix comment follows other text on its line.
                let before = &self.data[..self.pos.byte];
                let line_start = before
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map_or(0, |i| i + 1);
                let suffix = !String::from_utf8_lossy(&before[line_start..])
                    .trim()
                    .is_empty();
                self.read_rune();
                self.read_rune();
                while !self.eof() && self.read_rune() != '\n' {}
                if !suffix {
                    self.end_token(Kind::Comment);
                    return Ok(());
                }
                self.end_token(Kind::EolComment);
                self.suffix_comments.push(Comment {
                    start: self.token.pos,
                    token: self.token.text.clone(),
                });
                return Ok(());
            }
            if self.peek_prefix("/*") {
                return self.err("mod files must use // comments (not /* */ comments)");
            }
            break;
        }
        self.start_token();
        if self.eof() {
            self.end_token(Kind::Eof);
            return Ok(());
        }
        let c = self.peek_rune().unwrap_or('\0');
        match c {
            '\n' | '(' | ')' | '[' | ']' | '{' | '}' | ',' => {
                self.read_rune();
                self.end_token(Kind::Char(c as u8));
                return Ok(());
            }
            '"' | '`' => {
                let quote = c;
                self.read_rune();
                loop {
                    if self.eof() {
                        self.pos = self.token.pos;
                        return self.err("unexpected EOF in string");
                    }
                    if self.peek_rune() == Some('\n') {
                        return self.err("unexpected newline in string");
                    }
                    let c = self.read_rune();
                    if c == quote {
                        break;
                    }
                    if c == '\\' && quote != '`' {
                        if self.eof() {
                            self.pos = self.token.pos;
                            return self.err("unexpected EOF in string");
                        }
                        self.read_rune();
                    }
                }
                self.end_token(Kind::Str);
                return Ok(());
            }
            _ => {}
        }
        if !is_ident(Some(c)) {
            return self.err(format!("unexpected input character {c:?}"));
        }
        while is_ident(self.peek_rune()) {
            if self.peek_prefix("//") {
                break;
            }
            if self.peek_prefix("/*") {
                return self.err("mod files must use // comments (not /* */ comments)");
            }
            self.read_rune();
        }
        self.end_token(Kind::Ident);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Syntax tree

#[derive(Debug, Clone)]
struct Line {
    start: Pos,
    end: Pos,
    tokens: Vec<String>,
    suffix: Vec<Comment>,
}

#[derive(Debug, Clone)]
enum Stmt {
    CommentBlock {
        start: Pos,
    },
    Line(Line),
    Block {
        start: Pos,
        tokens: Vec<String>,
        lparen: Pos,
        lines: Vec<Line>,
        rparen: Pos,
    },
}

fn after_paren(p: Pos) -> Pos {
    Pos {
        byte: p.byte + 1,
        line_rune: p.line_rune + 1,
        ..p
    }
}

fn parse_syntax(data: &[u8]) -> Result<Vec<Stmt>> {
    let mut lx = Lexer::new(data);
    lx.read_token()?;
    let mut stmts = Vec::new();
    let mut comment_block: Option<Pos> = None;
    loop {
        match lx.peek() {
            Kind::Char(b'\n') => {
                lx.lex()?;
                if let Some(start) = comment_block.take() {
                    stmts.push(Stmt::CommentBlock { start });
                }
            }
            Kind::Comment => {
                let tok = lx.lex()?;
                comment_block.get_or_insert(tok.pos);
            }
            Kind::Eof => {
                if let Some(start) = comment_block.take() {
                    stmts.push(Stmt::CommentBlock { start });
                }
                break;
            }
            _ => {
                parse_stmt(&mut lx, &mut stmts)?;
                // Leading comments attach to the statement.
                comment_block = None;
            }
        }
    }
    let suffix = std::mem::take(&mut lx.suffix_comments);
    assign_suffix_comments(&mut stmts, suffix);
    Ok(stmts)
}

fn parse_stmt(lx: &mut Lexer, stmts: &mut Vec<Stmt>) -> Result<()> {
    let tok = lx.lex()?;
    let start = tok.pos;
    let mut end = tok.end;
    let mut tokens = vec![tok.text];
    loop {
        let tok = lx.lex()?;
        if tok.kind.is_eol() {
            stmts.push(Stmt::Line(Line {
                start,
                end,
                tokens,
                suffix: Vec::new(),
            }));
            return Ok(());
        }
        if tok.kind == Kind::Char(b'(') {
            let next = lx.peek();
            if next.is_eol() {
                stmts.push(parse_line_block(lx, start, tokens, tok.pos)?);
                return Ok(());
            } else if next == Kind::Char(b')') {
                let rparen = lx.lex()?;
                if lx.peek().is_eol() {
                    lx.lex()?;
                    stmts.push(Stmt::Block {
                        start,
                        tokens,
                        lparen: tok.pos,
                        lines: Vec::new(),
                        rparen: rparen.pos,
                    });
                    return Ok(());
                }
                tokens.push(tok.text);
                tokens.push(rparen.text);
            } else {
                tokens.push(tok.text);
            }
            continue;
        }
        tokens.push(tok.text);
        end = tok.end;
    }
}

fn parse_line_block(lx: &mut Lexer, start: Pos, tokens: Vec<String>, lparen: Pos) -> Result<Stmt> {
    let mut lines = Vec::new();
    loop {
        match lx.peek() {
            Kind::EolComment | Kind::Char(b'\n') | Kind::Comment => {
                lx.lex()?;
            }
            Kind::Eof => {
                return lx.err(format!(
                    "syntax error (unterminated block started at go.mod:{}:{})",
                    start.line, start.line_rune
                ));
            }
            Kind::Char(b')') => {
                let rparen = lx.lex()?;
                if !lx.peek().is_eol() {
                    return lx.err("syntax error (expected newline after closing paren)");
                }
                lx.lex()?;
                return Ok(Stmt::Block {
                    start,
                    tokens,
                    lparen,
                    lines,
                    rparen: rparen.pos,
                });
            }
            _ => lines.push(parse_line(lx)?),
        }
    }
}

fn parse_line(lx: &mut Lexer) -> Result<Line> {
    let tok = lx.lex()?;
    let start = tok.pos;
    let mut end = tok.end;
    let mut tokens = vec![tok.text];
    loop {
        let tok = lx.lex()?;
        if tok.kind.is_eol() {
            return Ok(Line {
                start,
                end,
                tokens,
                suffix: Vec::new(),
            });
        }
        tokens.push(tok.text);
        end = tok.end;
    }
}

/// Which expression of the syntax tree a span belongs to.
#[derive(Clone, Copy)]
enum Node {
    Other,
    Line(usize, Option<usize>),
}

/// Gives each end-of-line comment to the last single-line expression (in post-order)
/// that ends before it.
fn assign_suffix_comments(stmts: &mut [Stmt], mut suffix: Vec<Comment>) {
    let mut post: Vec<(Pos, Pos, Node)> = Vec::new();
    for (i, stmt) in stmts.iter().enumerate() {
        match stmt {
            Stmt::CommentBlock { start } => post.push((*start, *start, Node::Other)),
            Stmt::Line(l) => post.push((l.start, l.end, Node::Line(i, None))),
            Stmt::Block {
                start,
                lparen,
                lines,
                rparen,
                ..
            } => {
                post.push((*lparen, after_paren(*lparen), Node::Other));
                for (j, l) in lines.iter().enumerate() {
                    post.push((l.start, l.end, Node::Line(i, Some(j))));
                }
                post.push((*rparen, after_paren(*rparen), Node::Other));
                post.push((*start, after_paren(*rparen), Node::Other));
            }
        }
    }
    for (start, end, node) in post.into_iter().rev() {
        if start.line != end.line {
            continue;
        }
        let mut taken = Vec::new();
        while suffix.last().is_some_and(|c| end.byte <= c.start.byte) {
            taken.push(suffix.pop().expect("checked"));
        }
        taken.reverse();
        let line = match node {
            Node::Other => continue,
            Node::Line(i, None) => match &mut stmts[i] {
                Stmt::Line(l) => l,
                _ => continue,
            },
            Node::Line(i, Some(j)) => match &mut stmts[i] {
                Stmt::Block { lines, .. } => &mut lines[j],
                _ => continue,
            },
        };
        line.suffix = taken;
    }
}

// ---------------------------------------------------------------------------------------
// Module paths and versions

/// Splits a module path into its prefix and major version suffix:
/// `example.com/m/v2` → (`example.com/m`, `/v2`), `gopkg.in/yaml.v3` → (`gopkg.in/yaml`,
/// `.v3`). `ok` is false for malformed suffixes such as `/v1` or `/v2.0`.
pub fn split_path_version(path: &str) -> (&str, &str, bool) {
    if path.starts_with("gopkg.in/") {
        return split_gopkg_in(path);
    }
    let b = path.as_bytes();
    let mut i = b.len();
    let mut dot = false;
    while i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.') {
        if b[i - 1] == b'.' {
            dot = true;
        }
        i -= 1;
    }
    if i <= 1 || i == b.len() || b[i - 1] != b'v' || b[i - 2] != b'/' {
        return (path, "", true);
    }
    let (prefix, major) = path.split_at(i - 2);
    if dot || major.len() <= 2 || major.as_bytes()[2] == b'0' || major == "/v1" {
        return (path, "", false);
    }
    (prefix, major, true)
}

fn split_gopkg_in(path: &str) -> (&str, &str, bool) {
    let b = path.as_bytes();
    let mut i = b.len();
    if path.ends_with("-unstable") {
        i -= "-unstable".len();
    }
    while i > 0 && b[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i <= 1 || b[i - 1] != b'v' || b[i - 2] != b'.' {
        return (path, "", false);
    }
    let (prefix, major) = path.split_at(i - 2);
    if major.len() <= 2 || (major.as_bytes()[2] == b'0' && major != ".v0") {
        return (path, "", false);
    }
    (prefix, major, true)
}

/// Checks that version `v` is allowed for a path with major suffix `path_major`.
pub fn check_path_major(v: &str, path_major: &str) -> std::result::Result<(), String> {
    let mut path_major = path_major;
    if path_major.starts_with(".v") && path_major.ends_with("-unstable") {
        path_major = &path_major[..path_major.len() - "-unstable".len()];
    }
    if v.starts_with("v0.0.0-") && path_major == ".v1" {
        return Ok(());
    }
    let m = semver::major(v);
    let want = if path_major.is_empty() {
        if m == "v0" || m == "v1" || semver::build(v) == "+incompatible" {
            return Ok(());
        }
        "v0 or v1"
    } else {
        if (path_major.starts_with('/') || path_major.starts_with('.')) && m == &path_major[1..] {
            return Ok(());
        }
        path_major.get(1..).unwrap_or("")
    };
    Err(format!(
        "version \"{v}\" invalid: should be {want}, not {m}"
    ))
}

/// The canonical form of a module version, keeping `+incompatible`. Empty if invalid.
pub fn canonical_version(v: &str) -> String {
    let mut cv = semver::canonical(v);
    if semver::build(v) == "+incompatible" {
        cv.push_str("+incompatible");
    }
    cv
}

// ---------------------------------------------------------------------------------------
// Directives

static GO_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$")
        .expect("valid regex")
});
static TOOLCHAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^default$|^go1($|\.)").expect("valid regex"));

/// Unquotes a Go double-quoted string literal.
pub(crate) fn unquote(s: &str) -> std::result::Result<String, String> {
    let invalid = || "invalid syntax".to_string();
    let body = s
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .filter(|_| s.len() >= 2)
        .ok_or_else(invalid)?;
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut chars = body.chars();
    let hex = |chars: &mut std::str::Chars, n: usize| -> std::result::Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..n {
            v = v * 16
                + chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or_else(invalid)?;
        }
        Ok(v)
    };
    while let Some(c) = chars.next() {
        match c {
            '"' | '\n' => return Err(invalid()),
            '\\' => {
                let e = chars.next().ok_or_else(invalid)?;
                let simple = match e {
                    'a' => Some(7u8),
                    'b' => Some(8),
                    'f' => Some(12),
                    'n' => Some(b'\n'),
                    'r' => Some(b'\r'),
                    't' => Some(b'\t'),
                    'v' => Some(11),
                    '\\' => Some(b'\\'),
                    '"' => Some(b'"'),
                    _ => None,
                };
                if let Some(b) = simple {
                    out.push(b);
                    continue;
                }
                match e {
                    'x' => out.push(hex(&mut chars, 2)? as u8),
                    '0'..='7' => {
                        let mut v = e.to_digit(8).unwrap_or(0);
                        for _ in 0..2 {
                            v = v * 8
                                + chars
                                    .next()
                                    .and_then(|c| c.to_digit(8))
                                    .ok_or_else(invalid)?;
                        }
                        if v > 255 {
                            return Err(invalid());
                        }
                        out.push(v as u8);
                    }
                    'u' | 'U' => {
                        let v = hex(&mut chars, if e == 'u' { 4 } else { 8 })?;
                        let c = char::from_u32(v).ok_or_else(invalid)?;
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    _ => return Err(invalid()),
                }
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn parse_string(s: &str) -> std::result::Result<String, String> {
    if s.starts_with('"') {
        unquote(s).map_err(|e| format!("invalid quoted string: {e}"))
    } else if s.contains(['"', '\'', '`']) {
        Err("invalid quoted string: unquoted string cannot contain quote".into())
    } else {
        Ok(s.to_string())
    }
}

fn parse_version(
    verb: &str,
    path: &str,
    s: &str,
    fix: Option<VersionFixer>,
) -> std::result::Result<String, String> {
    let t = parse_string(s).map_err(|e| format!("{verb} {path}: version {s:?} invalid: {e}"))?;
    if let Some(fix) = fix {
        return fix(path, &t);
    }
    let cv = canonical_version(&t);
    if cv.is_empty() {
        return Err(format!(
            "{verb} {path}: version {t:?} invalid: must be of the form v1.2.3"
        ));
    }
    Ok(cv)
}

fn path_major(path: &str) -> std::result::Result<&str, String> {
    let (_, major, ok) = split_path_version(path);
    if ok {
        Ok(major)
    } else {
        Err("invalid module path".into())
    }
}

/// A replacement target without version must be a local directory.
pub fn is_directory_path(ns: &str) -> bool {
    let b = ns.as_bytes();
    ns == "."
        || ns.starts_with("./")
        || ns.starts_with(".\\")
        || ns == ".."
        || ns.starts_with("../")
        || ns.starts_with("..\\")
        || ns.starts_with('/')
        || ns.starts_with('\\')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn parse_replace(
    verb: &str,
    args: &[String],
    fix: Option<VersionFixer>,
) -> std::result::Result<Replace, String> {
    let arrow = if args.len() >= 2 && args[1] == "=>" {
        1
    } else {
        2
    };
    if args.len() < arrow + 2 || args.len() > arrow + 3 || args[arrow] != "=>" {
        return Err(format!(
            "usage: {verb} module/path [v1.2.3] => other/module v1.4\n\t or {verb} module/path [v1.2.3] => ../local/directory"
        ));
    }
    let s = parse_string(&args[0])?;
    let major = path_major(&s).map_err(|e| format!("{verb} {s}: {e}"))?;
    let mut v = String::new();
    if arrow == 2 {
        v = parse_version(verb, &s, &args[1], fix)?;
        check_path_major(&v, major).map_err(|e| format!("{verb} {s}: {e}"))?;
    }
    let ns = parse_string(&args[arrow + 1])?;
    let mut nv = String::new();
    if args.len() == arrow + 2 {
        if !is_directory_path(&ns) {
            if ns.contains('@') {
                return Err(
                    "replacement module must match format 'path version', not 'path@version'"
                        .into(),
                );
            }
            return Err("replacement module without version must be directory path (rooted or starting with . or ..)".into());
        }
        // Replacement paths are read as they would be on Unix.
        if ns.contains('\\') {
            return Err(
                "replacement directory appears to be Windows path (on a non-windows system)".into(),
            );
        }
    }
    if args.len() == arrow + 3 {
        nv = parse_version(verb, &ns, &args[arrow + 2], fix)?;
        if is_directory_path(&ns) {
            return Err(format!(
                "replacement module directory path {ns:?} cannot have version"
            ));
        }
    }
    Ok(Replace {
        old_path: s,
        old_version: v,
        new_path: ns,
        new_version: nv,
    })
}

/// Parses a `retract` version or `[low, high]` interval, returning the unused arguments.
fn parse_version_interval<'a>(
    verb: &str,
    path: &str,
    args: &'a [String],
    fix: Option<VersionFixer>,
) -> std::result::Result<&'a [String], String> {
    let tok = |i: usize| args.get(i).map(String::as_str);
    match tok(0) {
        None | Some("(") => return Err("expected '[' or version".into()),
        Some("[") => {}
        Some(v) => {
            parse_version(verb, path, v, fix)?;
            return Ok(&args[1..]);
        }
    }
    let low = tok(1).ok_or("expected version after '['")?;
    parse_version(verb, path, low, fix)?;
    if tok(2) != Some(",") {
        return Err("expected ',' after version".into());
    }
    let high = tok(3).ok_or("expected version after ','")?;
    parse_version(verb, path, high, fix)?;
    if tok(4) != Some("]") {
        return Err("expected ']' after version".into());
    }
    Ok(&args[5..])
}

fn is_indirect(line: &Line) -> bool {
    let Some(c) = line.suffix.first() else {
        return false;
    };
    let text = c.token.strip_prefix("//").unwrap_or(&c.token);
    let f: Vec<&str> = text.split_whitespace().collect();
    (f.len() == 1 && f[0] == "indirect") || (f.len() > 1 && f[0] == "indirect;")
}

/// Retract versions are only validated when no fixer is in use.
fn dont_fix_retract(_path: &str, v: &str) -> std::result::Result<String, String> {
    Ok(v.to_string())
}

impl ModFile {
    fn add(
        &mut self,
        line: &Line,
        verb: &str,
        args: &[String],
        fix: Option<VersionFixer>,
    ) -> std::result::Result<(), String> {
        match verb {
            "go" => {
                if self.go.is_some() {
                    return Err("repeated go statement".into());
                }
                if args.len() != 1 {
                    return Err("go directive expects exactly one argument".into());
                }
                if !GO_VERSION_RE.is_match(&args[0]) {
                    return Err(format!(
                        "invalid go version '{}': must match format 1.23.0",
                        args[0]
                    ));
                }
                self.go = Some(args[0].clone());
            }
            "toolchain" => {
                if self.toolchain.is_some() {
                    return Err("repeated toolchain statement".into());
                }
                if args.len() != 1 {
                    return Err("toolchain directive expects exactly one argument".into());
                }
                if !TOOLCHAIN_RE.is_match(&args[0]) {
                    return Err(format!(
                        "invalid toolchain version '{}': must match format go1.23.0 or default",
                        args[0]
                    ));
                }
                self.toolchain = Some(args[0].clone());
            }
            "module" => {
                if self.module.is_some() {
                    return Err("repeated module statement".into());
                }
                self.module = Some(String::new());
                if args.len() != 1 {
                    return Err("usage: module module/path".into());
                }
                self.module = Some(parse_string(&args[0])?);
            }
            "godebug" => {
                if args.len() != 1
                    || args[0].contains(['"', '`', '\'', ','])
                    || !args[0].contains('=')
                {
                    return Err("usage: godebug key=value".into());
                }
            }
            "require" | "exclude" => {
                if args.len() != 2 {
                    return Err(format!("usage: {verb} module/path v1.2.3"));
                }
                let s = parse_string(&args[0])?;
                let v = parse_version(verb, &s, &args[1], fix)?;
                let major = path_major(&s)?;
                check_path_major(&v, major).map_err(|e| format!("{verb} {s}: {e}"))?;
                if verb == "require" {
                    self.require.push(Require {
                        path: s,
                        version: v,
                        indirect: is_indirect(line),
                    });
                }
            }
            "replace" => {
                let r = parse_replace(verb, args, fix)?;
                self.replace.push(r);
            }
            "retract" => {
                let rest = parse_version_interval(verb, "", args, Some(dont_fix_retract))?;
                if let Some(t) = rest.first() {
                    return Err(format!("unexpected token after version: {t:?}"));
                }
                self.retract_spans.push((line.start.byte, line.end.byte));
            }
            "tool" | "ignore" => {
                if args.len() != 1 {
                    return Err(format!("{verb} directive expects exactly one argument"));
                }
                parse_string(&args[0])?;
            }
            _ => return Err(format!("unknown directive: {verb}")),
        }
        Ok(())
    }

    /// Re-checks retracted versions with the fixer, as the Go toolchain does.
    fn fix_retract(&self, stmts: &[Stmt], fix: VersionFixer) -> Result<()> {
        let path = self.module.clone().unwrap_or_default();
        for stmt in stmts {
            let lines: Vec<&Line> = match stmt {
                Stmt::Line(l) if l.tokens[0] == "retract" => vec![l],
                Stmt::Block { tokens, lines, .. }
                    if tokens.len() == 1 && tokens[0] == "retract" =>
                {
                    lines.iter().collect()
                }
                _ => continue,
            };
            for l in lines {
                if path.is_empty() {
                    return Err(Error {
                        line: l.start.line,
                        message: "no module directive found, so retract cannot be used".into(),
                    });
                }
                let args = if l.tokens[0] == "retract" {
                    &l.tokens[1..]
                } else {
                    &l.tokens[..]
                };
                parse_version_interval("retract", &path, args, Some(fix)).map_err(|message| {
                    Error {
                        line: l.start.line,
                        message,
                    }
                })?;
            }
        }
        Ok(())
    }
}

fn note(first: &mut Option<Error>, line: &Line, r: std::result::Result<(), String>) {
    if let Err(message) = r {
        first.get_or_insert(Error {
            line: line.start.line,
            message,
        });
    }
}

/// Parses `go.mod` content strictly: unknown directives and malformed versions are errors.
pub fn parse(data: &[u8], fix: Option<VersionFixer>) -> Result<ModFile> {
    let stmts = parse_syntax(data)?;
    let mut f = ModFile::default();
    let mut first_error: Option<Error> = None;
    for stmt in &stmts {
        match stmt {
            Stmt::CommentBlock { .. } => {}
            Stmt::Line(l) => {
                let r = f.add(l, &l.tokens[0], &l.tokens[1..], fix);
                note(&mut first_error, l, r);
            }
            Stmt::Block {
                start,
                tokens,
                lines,
                ..
            } => {
                let known = matches!(
                    tokens[0].as_str(),
                    "module"
                        | "godebug"
                        | "require"
                        | "exclude"
                        | "replace"
                        | "retract"
                        | "tool"
                        | "ignore"
                );
                if tokens.len() > 1 || !known {
                    first_error.get_or_insert(Error {
                        line: start.line,
                        message: format!("unknown block type: {}", tokens.join(" ")),
                    });
                    continue;
                }
                for l in lines {
                    let r = f.add(l, &tokens[0], &l.tokens, fix);
                    note(&mut first_error, l, r);
                }
            }
        }
    }
    if let Some(fix) = fix {
        f.fix_retract(&stmts, fix)?;
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_versions() {
        assert_eq!(
            split_path_version("example.com/m/v2"),
            ("example.com/m", "/v2", true)
        );
        assert_eq!(
            split_path_version("example.com/m"),
            ("example.com/m", "", true)
        );
        assert_eq!(
            split_path_version("example.com/m/v1"),
            ("example.com/m/v1", "", false)
        );
        assert_eq!(
            split_path_version("gopkg.in/yaml.v3"),
            ("gopkg.in/yaml", ".v3", true)
        );
        assert_eq!(
            split_path_version("gopkg.in/yaml"),
            ("gopkg.in/yaml", "", false)
        );
        assert!(check_path_major("v2.0.0", "/v2").is_ok());
        assert!(check_path_major("v2.0.0", "").is_err());
        assert!(check_path_major("v2.0.0+incompatible", "").is_ok());
        assert!(check_path_major("v0.0.0-2020", ".v1").is_ok());
    }

    #[test]
    fn unquotes_go_strings() {
        assert_eq!(unquote(r#""a\tb\x41\101é""#).unwrap(), "a\tbAAé");
        assert!(unquote(r#""a"b""#).is_err());
        assert!(unquote(r#""\'""#).is_err());
        assert!(unquote("\"").is_err());
    }

    #[test]
    fn indirect_comments() {
        let f = parse(
            b"module m\n\nrequire (\n\ta v1.0.0 // indirect\n\tb v1.0.0 // indirect; why\n\tc v1.0.0 // not indirect\n)\nrequire d v1.0.0 //indirect\n",
            None,
        )
        .unwrap();
        let ind: Vec<bool> = f.require.iter().map(|r| r.indirect).collect();
        assert_eq!(ind, [true, true, false, true]);
    }

    #[test]
    fn replacement_directories_use_unix_rules() {
        let bad = br"module m
require a.com/b v1.0.0
replace a.com/b => C:\work\b
";
        let err = parse(bad, None).unwrap_err();
        assert!(err.message.contains("Windows path"), "{err}");
        assert!(parse(b"module m\nreplace a.com/b => ../b\n", None).is_ok());
    }
}
