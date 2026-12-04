//! Version parsing and comparison for every supported ecosystem.
//!
//! Port of Trivy: go-version, go-npm-version, go-pep440-version, go-gem-version; deb/rpm/apk comparators in pkg/detector/ospkg/version
//! Upstream commit: 4670659 (aquasecurity/trivy, Apache-2.0). See crates/NOTICE.
//! Port phase: P1 (npm, Composer, Cargo, PEP 440), P2 (deb, rpm, apk).
