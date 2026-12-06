//! Lockfile and manifest parsers.

mod decode;
pub mod dotnet;
mod error;
pub mod glob;
pub mod golang;
mod id;
pub mod java;
pub mod json;
pub mod nodejs;
pub mod php;
pub mod python;
pub mod ruby;
pub mod rust;

use haris_types::{Dependency, Package};

pub use error::Error;
pub use id::package_id;

/// Packages and their dependency edges read from one file, sorted in the standard order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParseResult {
    pub packages: Vec<Package>,
    pub dependencies: Vec<Dependency>,
}

/// A parser for one lockfile or manifest format.
pub trait Parser {
    fn parse(&self, input: &[u8]) -> Result<ParseResult, Error>;
}
