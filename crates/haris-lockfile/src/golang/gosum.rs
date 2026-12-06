//! Module entries from `go.sum`: `<path> <version>[/go.mod] <hash>` lines.

/// One module listed in `go.sum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub version: String,
    /// The module hash, empty when only the `go.mod` hash is listed.
    pub module_sum: String,
}

/// Lists modules in file order, merging each module's `go.mod` and content lines.
pub fn parse(data: &[u8]) -> Vec<Entry> {
    let text = String::from_utf8_lossy(data);
    let mut entries: Vec<Entry> = Vec::new();
    let mut index: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let s: Vec<&str> = line.split_whitespace().collect();
        if s.len() < 2 {
            continue;
        }
        let (version, is_go_mod_sum) = match s[1].strip_suffix("/go.mod") {
            Some(v) => (v, true),
            None => (s[1], false),
        };
        let key = (s[0].to_string(), version.to_string());
        let i = *index.entry(key).or_insert_with(|| {
            entries.push(Entry {
                path: s[0].to_string(),
                version: version.to_string(),
                module_sum: String::new(),
            });
            entries.len() - 1
        });
        if !is_go_mod_sum && s.len() >= 3 {
            entries[i].module_sum = s[2].to_string();
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_go_mod_and_module_lines() {
        let data = b"golang.org/x/mod v0.1.0 h1:abc=\ngolang.org/x/mod v0.1.0/go.mod h1:def=\nexample.com/a v1.0.0/go.mod h1:x=\n\nshort\n";
        let got = parse(data);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].module_sum, "h1:abc=");
        assert_eq!(got[1].path, "example.com/a");
        assert_eq!(got[1].module_sum, "");
    }
}
