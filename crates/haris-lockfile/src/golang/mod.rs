//! Go modules: `go.mod` and `go.sum`.

pub mod binary;
pub mod gomod;
pub mod gosum;
pub mod modfile;

pub use gomod::{GoModParser, merge_go_sum};

/// Go's `strconv.Unquote` for double-quoted strings.
pub(crate) fn modfile_unquote(s: &str) -> Option<String> {
    modfile::unquote(s).ok()
}
