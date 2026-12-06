//! Container image artifacts: reading saved images, walking layers, merging layers.

use std::fmt;

pub mod apply;
pub mod archive;
pub mod layer;

/// Why an image could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
