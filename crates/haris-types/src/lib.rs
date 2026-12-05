//! Shared data model: packages, dependencies and their locations.

mod lang;
mod package;

pub use lang::LangType;
pub use package::{
    Dependency, ExternalRef, Location, Package, RefType, Relationship, sort_dependencies,
    sort_external_refs, sort_packages,
};
