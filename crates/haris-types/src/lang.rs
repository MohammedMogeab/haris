// Derived from Trivy (https://github.com/aquasecurity/trivy), pkg/fanal/types/const.go.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

use std::fmt;

/// Language package ecosystems (Trivy `LangType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LangType {
    Bundler,
    GemSpec,
    Cargo,
    Composer,
    ComposerVendor,
    Npm,
    Bun,
    NuGet,
    DotNetCore,
    PackagesProps,
    Pip,
    Pipenv,
    Poetry,
    Uv,
    PyLock,
    CondaPkg,
    CondaEnv,
    PythonPkg,
    NodePkg,
    Yarn,
    Pnpm,
    Jar,
    Pom,
    Gradle,
    Sbt,
    GoBinary,
    GoModule,
    JavaScript,
    RustBinary,
    Conan,
    Cocoapods,
    Swift,
    Pub,
    Hex,
    Bitnami,
    Julia,
}

impl LangType {
    /// All variants, in declaration order.
    pub const ALL: [LangType; 36] = [
        LangType::Bundler,
        LangType::GemSpec,
        LangType::Cargo,
        LangType::Composer,
        LangType::ComposerVendor,
        LangType::Npm,
        LangType::Bun,
        LangType::NuGet,
        LangType::DotNetCore,
        LangType::PackagesProps,
        LangType::Pip,
        LangType::Pipenv,
        LangType::Poetry,
        LangType::Uv,
        LangType::PyLock,
        LangType::CondaPkg,
        LangType::CondaEnv,
        LangType::PythonPkg,
        LangType::NodePkg,
        LangType::Yarn,
        LangType::Pnpm,
        LangType::Jar,
        LangType::Pom,
        LangType::Gradle,
        LangType::Sbt,
        LangType::GoBinary,
        LangType::GoModule,
        LangType::JavaScript,
        LangType::RustBinary,
        LangType::Conan,
        LangType::Cocoapods,
        LangType::Swift,
        LangType::Pub,
        LangType::Hex,
        LangType::Bitnami,
        LangType::Julia,
    ];

    /// The identifier Trivy uses for this ecosystem.
    pub const fn as_str(self) -> &'static str {
        match self {
            LangType::Bundler => "bundler",
            LangType::GemSpec => "gemspec",
            LangType::Cargo => "cargo",
            LangType::Composer => "composer",
            LangType::ComposerVendor => "composer-vendor",
            LangType::Npm => "npm",
            LangType::Bun => "bun",
            LangType::NuGet => "nuget",
            LangType::DotNetCore => "dotnet-core",
            LangType::PackagesProps => "packages-props",
            LangType::Pip => "pip",
            LangType::Pipenv => "pipenv",
            LangType::Poetry => "poetry",
            LangType::Uv => "uv",
            LangType::PyLock => "pylock",
            LangType::CondaPkg => "conda-pkg",
            LangType::CondaEnv => "conda-environment",
            LangType::PythonPkg => "python-pkg",
            LangType::NodePkg => "node-pkg",
            LangType::Yarn => "yarn",
            LangType::Pnpm => "pnpm",
            LangType::Jar => "jar",
            LangType::Pom => "pom",
            LangType::Gradle => "gradle",
            LangType::Sbt => "sbt",
            LangType::GoBinary => "gobinary",
            LangType::GoModule => "gomod",
            LangType::JavaScript => "javascript",
            LangType::RustBinary => "rustbinary",
            LangType::Conan => "conan",
            LangType::Cocoapods => "cocoapods",
            LangType::Swift => "swift",
            LangType::Pub => "pub",
            LangType::Hex => "hex",
            LangType::Bitnami => "bitnami",
            LangType::Julia => "julia",
        }
    }

    /// Parses Trivy's identifier back into a [`LangType`].
    pub fn parse(s: &str) -> Option<LangType> {
        LangType::ALL.into_iter().find(|t| t.as_str() == s)
    }
}

impl fmt::Display for LangType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_variant() {
        for t in LangType::ALL {
            assert_eq!(LangType::parse(t.as_str()), Some(t));
        }
    }

    #[test]
    fn unknown_identifier_is_none() {
        assert_eq!(LangType::parse("not-a-type"), None);
    }
}
