//! Shared data model: packages, dependencies and their locations.
//!
//! Port of Trivy: pkg/fanal/types (package.go, const.go).
//! Upstream commit: 4670659 (aquasecurity/trivy, Apache-2.0). See crates/NOTICE.
//
// Derived from Trivy (https://github.com/aquasecurity/trivy), pkg/fanal/types/package.go
// and pkg/fanal/types/const.go.
// Copyright Aqua Security Software Ltd., licensed under the Apache License 2.0.
// Modified by Haris: ported to Rust.

mod lang;
mod package;

pub use lang::LangType;
pub use package::{Dependency, Location, Package, Relationship, sort_dependencies, sort_packages};
