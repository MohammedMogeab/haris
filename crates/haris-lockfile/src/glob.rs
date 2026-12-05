//! Shell-style path matching, used for workspace patterns such as `packages/*`.
//!
//! `*` matches any run of characters except `/`, `?` matches one character except `/`,
//! `[a-z]` and `[^a-z]` match character classes, and `\` escapes the next character.

/// The pattern is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadPattern;

/// Reports whether `name` matches the shell pattern `pattern`.
pub fn path_match(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    let mut pattern = pattern.as_bytes();
    let mut name = name.as_bytes();
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            // A trailing `*` matches the rest of the name unless it has a `/`.
            return Ok(!name.contains(&b'/'));
        }
        // Look for a match at the current position.
        let (t, ok) = match_chunk(chunk, name)?;
        // For the last chunk the name must be exhausted; otherwise the star may still help.
        if ok && (t.is_empty() || !pattern.is_empty()) {
            name = t;
            continue;
        }
        if star {
            // Look for a match skipping i+1 bytes; a star cannot skip `/`.
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                let (t, ok) = match_chunk(chunk, &name[i + 1..])?;
                if ok {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'pattern;
                }
                i += 1;
            }
        }
        // Before failing, check that the rest of the pattern is well formed.
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            match_chunk(chunk, b"")?;
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

/// Splits off the next chunk: optional leading stars, then everything up to the next
/// star outside a character class.
fn scan_chunk(pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut p = pattern;
    let mut star = false;
    while let [b'*', rest @ ..] = p {
        p = rest;
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'\\' => {
                if i + 1 < p.len() {
                    i += 1;
                }
            }
            b'[' => in_range = true,
            b']' => in_range = false,
            b'*' if !in_range => return (star, &p[..i], &p[i..]),
            _ => {}
        }
        i += 1;
    }
    (star, p, &[])
}

/// Matches a star-free chunk against the start of `s`. Returns the rest of `s` and
/// whether it matched. After a mismatch it keeps reading the chunk to validate it.
fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> Result<(&'a [u8], bool), BadPattern> {
    let mut failed = false;
    while !chunk.is_empty() {
        failed = failed || s.is_empty();
        match chunk[0] {
            b'[' => {
                let mut r = 0u32;
                if !failed {
                    let (c, n) = decode_rune(s);
                    r = c;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let mut negated = false;
                if chunk.first() == Some(&b'^') {
                    negated = true;
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = get_esc(chunk)?;
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == b'-' {
                        let (h, rest) = get_esc(&chunk[1..])?;
                        hi = h;
                        chunk = rest;
                    }
                    matched = matched || (lo <= r && r <= hi);
                    nrange += 1;
                }
                failed = failed || matched == negated;
            }
            b'?' => {
                if !failed {
                    failed = s[0] == b'/';
                    let (_, n) = decode_rune(s);
                    s = &s[n..];
                }
                chunk = &chunk[1..];
            }
            c => {
                let lit = if c == b'\\' {
                    chunk = &chunk[1..];
                    match chunk.first() {
                        Some(&b) => b,
                        None => return Err(BadPattern),
                    }
                } else {
                    c
                };
                if !failed {
                    failed = lit != s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    if failed {
        Ok((&[], false))
    } else {
        Ok((s, true))
    }
}

/// Reads a possibly escaped character inside a character class.
fn get_esc(chunk: &[u8]) -> Result<(u32, &[u8]), BadPattern> {
    let mut chunk = chunk;
    match chunk.first() {
        None | Some(b'-') | Some(b']') => return Err(BadPattern),
        Some(b'\\') => {
            chunk = &chunk[1..];
            if chunk.is_empty() {
                return Err(BadPattern);
            }
        }
        _ => {}
    }
    let (r, n) = decode_rune(chunk);
    if r == REPLACEMENT && n == 1 {
        return Err(BadPattern);
    }
    let rest = &chunk[n..];
    if rest.is_empty() {
        return Err(BadPattern);
    }
    Ok((r, rest))
}

const REPLACEMENT: u32 = 0xFFFD;

/// Decodes the first UTF-8 character. Invalid input yields (U+FFFD, 1); empty yields (U+FFFD, 0).
fn decode_rune(s: &[u8]) -> (u32, usize) {
    if s.is_empty() {
        return (REPLACEMENT, 0);
    }
    let len = match s[0] {
        0x00..=0x7F => return (u32::from(s[0]), 1),
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return (REPLACEMENT, 1),
    };
    match s.get(..len).and_then(|b| std::str::from_utf8(b).ok()) {
        Some(st) => (st.chars().next().map_or(REPLACEMENT, u32::from), len),
        None => (REPLACEMENT, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference cases for shell path matching.
    #[test]
    fn reference_cases() {
        let ok = |m| Ok(m);
        let bad = Err(BadPattern);
        let cases: &[(&str, &str, Result<bool, BadPattern>)] = &[
            ("abc", "abc", ok(true)),
            ("*", "abc", ok(true)),
            ("*c", "abc", ok(true)),
            ("a*", "a", ok(true)),
            ("a*", "abc", ok(true)),
            ("a*", "ab/c", ok(false)),
            ("a*/b", "abc/b", ok(true)),
            ("a*/b", "a/c/b", ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxe/f", ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f", ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/fff", ok(false)),
            ("a*b?c*x", "abxbbxdbxebxczzx", ok(true)),
            ("a*b?c*x", "abxbbxdbxebxczzy", ok(false)),
            ("ab[c]", "abc", ok(true)),
            ("ab[b-d]", "abc", ok(true)),
            ("ab[e-g]", "abc", ok(false)),
            ("ab[^c]", "abc", ok(false)),
            ("ab[^b-d]", "abc", ok(false)),
            ("ab[^e-g]", "abc", ok(true)),
            ("a\\*b", "a*b", ok(true)),
            ("a\\*b", "ab", ok(false)),
            ("a?b", "a☺b", ok(true)),
            ("a[^a]b", "a☺b", ok(true)),
            ("a???b", "a☺b", ok(false)),
            ("a[^a][^a][^a]b", "a☺b", ok(false)),
            ("[a-ζ]*", "α", ok(true)),
            ("*[a-ζ]", "A", ok(false)),
            ("a?b", "a/b", ok(false)),
            ("a*b", "a/b", ok(false)),
            ("[\\]a]", "]", ok(true)),
            ("[\\-]", "-", ok(true)),
            ("[x\\-]", "x", ok(true)),
            ("[x\\-]", "-", ok(true)),
            ("[x\\-]", "z", ok(false)),
            ("[\\-x]", "x", ok(true)),
            ("[\\-x]", "-", ok(true)),
            ("[\\-x]", "a", ok(false)),
            ("[]a]", "]", bad),
            ("[-]", "-", bad),
            ("[x-]", "x", bad),
            ("[x-]", "-", bad),
            ("[x-]", "z", bad),
            ("[-x]", "x", bad),
            ("[-x]", "-", bad),
            ("[-x]", "a", bad),
            ("\\", "a", bad),
            ("[a-b-c]", "a", bad),
            ("[", "a", bad),
            ("[^", "a", bad),
            ("[^bc", "a", bad),
            ("a[", "a", bad),
            ("a[", "ab", bad),
            ("a[", "x", bad),
            ("a/b[", "x", bad),
            ("*x", "xxx", ok(true)),
        ];
        for (pattern, name, want) in cases {
            assert_eq!(path_match(pattern, name), *want, "{pattern:?} vs {name:?}");
        }
    }
}
