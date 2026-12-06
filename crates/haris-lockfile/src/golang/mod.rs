//! Go modules: `go.mod` and `go.sum`.

pub mod gomod;
pub mod gosum;
pub mod modfile;

pub use gomod::{GoModParser, merge_go_sum};
