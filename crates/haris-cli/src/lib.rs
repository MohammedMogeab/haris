//! The `haris` scanner: finds lockfiles, matches packages against advisories, reports.

pub mod db;
pub mod discover;
pub mod osv;
pub mod report;
pub mod scan;
