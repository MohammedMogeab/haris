//! Lockfile and manifest parsers.
//!
//! Port of Trivy: pkg/dependency/parser/*.
//! Upstream commit: 4670659 (aquasecurity/trivy, Apache-2.0). See crates/NOTICE.
//! Port phase: P1 (php/composer, rust/cargo, nodejs/npm, pnpm, yarn), P4 (others).

mod id;
pub mod json;

pub use id::package_id;
