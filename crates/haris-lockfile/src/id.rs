// Derived from Trivy (https://github.com/aquasecurity/trivy), pkg/dependency/id.go.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

use haris_types::LangType;

/// Builds the package ID Trivy uses for a dependency, e.g. `name@version`.
///
/// The separator depends on the ecosystem: `/` for Conan and .NET, `:` for Java build
/// tools, `@` otherwise. Go versions always get a `v` prefix. With no version, the ID is
/// the name.
pub fn package_id(ltype: LangType, name: &str, version: &str) -> String {
    if version.is_empty() {
        return name.to_string();
    }
    match ltype {
        LangType::Conan | LangType::DotNetCore => format!("{name}/{version}"),
        LangType::GoModule | LangType::GoBinary if !version.starts_with('v') => {
            format!("{name}@v{version}")
        }
        LangType::Jar | LangType::Pom | LangType::Gradle | LangType::Sbt => {
            format!("{name}:{version}")
        }
        _ => format!("{name}@{version}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cases from Trivy's pkg/dependency/id_test.go, plus the Go "v" prefix rule.
    #[test]
    fn matches_trivy() {
        let cases = [
            (LangType::Conan, "test", "1.0.0", "test/1.0.0"),
            (LangType::GoModule, "test", "v1.0.0", "test@v1.0.0"),
            (LangType::GoModule, "test", "1.0.0", "test@v1.0.0"),
            (LangType::GoBinary, "test", "1.0.0", "test@v1.0.0"),
            (LangType::DotNetCore, "test", "1.0.0", "test/1.0.0"),
            (LangType::Gradle, "test", "1.0.0", "test:1.0.0"),
            (LangType::Sbt, "test", "1.0.0", "test:1.0.0"),
            (LangType::Pip, "test", "1.0.0", "test@1.0.0"),
            (LangType::Composer, "guzzlehttp/guzzle", "6.5.8", "guzzlehttp/guzzle@6.5.8"),
            (LangType::Pom, "test", "", "test"),
        ];
        for (ltype, name, version, want) in cases {
            assert_eq!(package_id(ltype, name, version), want, "{ltype} {name} {version}");
        }
    }
}
