//! Shared handling of `package.json` fields that lockfiles copy.

use crate::json::{Node, Value};

/// Licence names from an npm `license` field, which has several historical shapes:
/// - `"MIT"`
/// - `{"type": "MIT", "url": "..."}` (legacy)
/// - `[{"type": "MIT"}, {"type": "Apache-2.0"}]` (legacy)
///
/// Any other shape yields no licences rather than an error.
/// See <https://docs.npmjs.com/cli/v11/configuring-npm/package-json#license>
pub fn license_names(node: Option<&Node>) -> Vec<String> {
    let Some(node) = node else { return Vec::new() };
    match &node.value {
        Value::Null => Vec::new(),
        Value::String(s) if s.is_empty() => Vec::new(),
        Value::String(s) => vec![s.clone()],
        Value::Object(_) => match license_type(node) {
            Some(t) if !t.is_empty() => vec![t],
            _ => Vec::new(),
        },
        Value::Array(items) => {
            let mut names = Vec::new();
            for item in items {
                match &item.value {
                    Value::Null => {}
                    Value::Object(_) => match license_type(item) {
                        Some(t) if !t.is_empty() => names.push(t),
                        Some(_) => {}
                        // A malformed element invalidates the whole array.
                        None => return Vec::new(),
                    },
                    _ => return Vec::new(),
                }
            }
            names
        }
        _ => Vec::new(),
    }
}

/// The `type` member of a licence object, matched case-insensitively; the last matching
/// member wins. `None` if a matching member is not a string or `null`.
fn license_type(obj: &Node) -> Option<String> {
    let mut found = String::new();
    for (key, value) in obj.as_object()? {
        if key.eq_ignore_ascii_case("type") {
            match &value.value {
                Value::String(s) => found = s.clone(),
                Value::Null => {}
                _ => return None,
            }
        }
    }
    Some(found)
}

/// Workspace patterns from a `workspaces` field: either an array of patterns, or an object
/// whose `packages` member is an array of patterns. Non-string entries are ignored.
pub fn parse_workspaces(node: Option<&Node>) -> Vec<String> {
    let list = match node.map(|n| &n.value) {
        Some(Value::Object(_)) => node.and_then(|n| n.get("packages")),
        Some(Value::Array(_)) => node,
        _ => None,
    };
    list.and_then(Node::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|n| n.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn names(src: &str) -> Vec<String> {
        license_names(Some(&parse(src.as_bytes()).unwrap()))
    }

    #[test]
    fn license_shapes() {
        assert_eq!(names(r#""MIT""#), ["MIT"]);
        assert!(names(r#""""#).is_empty());
        assert_eq!(names(r#"{"type":"MIT","url":"x"}"#), ["MIT"]);
        assert_eq!(names(r#"{"TYPE":"MIT"}"#), ["MIT"]);
        assert_eq!(
            names(r#"[{"type":"MIT"},{"type":"Apache-2.0"},null]"#),
            ["MIT", "Apache-2.0"]
        );
        assert!(names(r#"["MIT"]"#).is_empty());
        assert!(names(r#"{"type":1}"#).is_empty());
        assert!(names("42").is_empty());
    }

    #[test]
    fn workspace_shapes() {
        let ws = |s: &str| parse_workspaces(Some(&parse(s.as_bytes()).unwrap()));
        assert_eq!(ws(r#"["packages/*","backend"]"#), ["packages/*", "backend"]);
        assert_eq!(
            ws(r#"{"packages":["plugins/*"],"nohoist":["x"]}"#),
            ["plugins/*"]
        );
        assert!(ws(r#"{"nohoist":["x"]}"#).is_empty());
        assert!(ws(r#""packages/*""#).is_empty());
        assert!(parse_workspaces(None).is_empty());
    }
}
