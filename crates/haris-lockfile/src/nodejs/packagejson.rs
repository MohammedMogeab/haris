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

/// A project's `package.json`: the package and its declared dependencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageJson {
    /// `name@version` when both are set, else empty.
    pub id: String,
    pub name: String,
    pub version: String,
    pub licenses: Vec<String>,
    /// Name → version range, in file order (a later duplicate replaces an earlier one).
    pub dependencies: Vec<(String, String)>,
    pub optional_dependencies: Vec<(String, String)>,
    pub dev_dependencies: Vec<(String, String)>,
    pub workspaces: Vec<String>,
}

fn folded_map(obj: &Node, key: &str) -> Result<Vec<(String, String)>, crate::Error> {
    let mut out: Vec<(String, String)> = Vec::new();
    match obj.get_folded(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => {}
        Some((_, Value::Object(members))) => {
            for (k, v) in members {
                let value = match &v.value {
                    Value::String(s) => s.clone(),
                    Value::Null => String::new(),
                    _ => {
                        return Err(crate::Error::format(
                            v,
                            format!("\"{key}\" values must be strings"),
                        ));
                    }
                };
                match out.iter_mut().find(|(name, _)| name == k) {
                    Some(entry) => entry.1 = value,
                    None => out.push((k.clone(), value)),
                }
            }
        }
        Some((n, _)) => {
            return Err(crate::Error::format(
                n,
                format!("\"{key}\" must be an object"),
            ));
        }
    }
    Ok(out)
}

/// Parses a project `package.json` with Go `encoding/json` rules (see
/// [`InstalledPackageParser`]).
pub fn parse_package_json(input: &[u8]) -> Result<PackageJson, crate::Error> {
    let root = crate::json::parse_lenient(input)?;
    if !matches!(root.value, Value::Object(_) | Value::Null) {
        return Err(crate::Error::format(
            &root,
            "package.json must be an object",
        ));
    }
    let name = folded_str(&root, "name")?;
    let version = folded_str(&root, "version")?;
    let pkg = PackageJson {
        dependencies: folded_map(&root, "dependencies")?,
        optional_dependencies: folded_map(&root, "optionalDependencies")?,
        dev_dependencies: folded_map(&root, "devDependencies")?,
        workspaces: parse_workspaces(root.get_folded("workspaces")),
        licenses: license_names(root.get_folded("license")),
        id: if name.is_empty() || version.is_empty() {
            String::new()
        } else {
            crate::package_id(haris_types::LangType::NodePkg, &name, &version)
        },
        name,
        version,
    };
    if !is_valid_name(&pkg.name) {
        return Err(crate::Error::format(
            &root,
            "Name can only contain URL-friendly characters",
        ));
    }
    Ok(pkg)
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

/// Parses an installed package's `package.json` (e.g. under `node_modules`) into that one
/// package. Files without a name or version give no package. Decoding follows Go
/// `encoding/json`: field names match case-insensitively and the last duplicate wins.
#[derive(Debug, Default, Clone, Copy)]
pub struct InstalledPackageParser;

impl InstalledPackageParser {
    pub fn new() -> Self {
        InstalledPackageParser
    }
}

/// A string field that may be missing or `null`.
fn folded_str(obj: &Node, key: &str) -> Result<String, crate::Error> {
    match obj.get_folded(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(String::new()),
        Some((_, Value::String(s))) => Ok(s.clone()),
        Some((n, _)) => Err(crate::Error::format(
            n,
            format!("\"{key}\" must be a string"),
        )),
    }
}

/// A `name → version` map field; values must be strings or `null`.
fn check_string_map(obj: &Node, key: &str) -> Result<(), crate::Error> {
    match obj.get_folded(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(()),
        Some((_, Value::Object(members))) => {
            for (_, v) in members {
                if !matches!(v.value, Value::String(_) | Value::Null) {
                    return Err(crate::Error::format(
                        v,
                        format!("\"{key}\" values must be strings"),
                    ));
                }
            }
            Ok(())
        }
        Some((n, _)) => Err(crate::Error::format(
            n,
            format!("\"{key}\" must be an object"),
        )),
    }
}

/// npm package names: an optional `@scope/` and URL-friendly characters.
pub fn is_valid_name(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    };
    match name.strip_prefix('@') {
        Some(rest) => match rest.split_once('/') {
            Some((scope, pkg)) => ok(scope) && ok(pkg),
            None => false,
        },
        None => ok(name),
    }
}

impl crate::Parser for InstalledPackageParser {
    fn parse(&self, input: &[u8]) -> Result<crate::ParseResult, crate::Error> {
        let root = crate::json::parse_lenient(input)?;
        if !matches!(root.value, Value::Object(_) | Value::Null) {
            return Err(crate::Error::format(
                &root,
                "package.json must be an object",
            ));
        }
        let name = folded_str(&root, "name")?;
        let version = folded_str(&root, "version")?;
        for key in ["dependencies", "optionalDependencies", "devDependencies"] {
            check_string_map(&root, key)?;
        }
        if !is_valid_name(&name) {
            return Err(crate::Error::format(
                &root,
                "Name can only contain URL-friendly characters",
            ));
        }
        if name.is_empty() || version.is_empty() {
            return Ok(crate::ParseResult::default());
        }
        Ok(crate::ParseResult {
            packages: vec![haris_types::Package {
                id: crate::package_id(haris_types::LangType::NodePkg, &name, &version),
                licenses: license_names(root.get_folded("license")),
                name,
                version,
                ..haris_types::Package::default()
            }],
            dependencies: Vec::new(),
        })
    }
}
