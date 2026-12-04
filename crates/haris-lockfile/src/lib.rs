//! Lockfile and manifest parsers.
//!
//! Port of Trivy: pkg/dependency/parser/*.
//! Upstream commit: 4670659 (aquasecurity/trivy, Apache-2.0). See crates/NOTICE.
//! Port phase: P1 (php/composer, rust/cargo, nodejs/npm, pnpm, yarn), P4 (others).

mod error;
mod id;
pub mod json;
pub mod php;
pub mod rust;

use haris_types::{Dependency, Package};

pub use error::Error;
pub use id::package_id;

/// Packages and their dependency edges read from one file, sorted in Trivy's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParseResult {
    pub packages: Vec<Package>,
    pub dependencies: Vec<Dependency>,
}

/// A parser for one lockfile or manifest format.
pub trait Parser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error>;
}
