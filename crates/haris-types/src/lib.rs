//! Shared data model: packages, dependencies and their locations.

mod lang;
mod package;

pub use lang::LangType;
pub use package::{Dependency, Location, Package, Relationship, sort_dependencies, sort_packages};
