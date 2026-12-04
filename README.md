# Haris scan engine

A vulnerability scanning engine written in Rust. It reads lockfiles, OS package databases and container images, turns them into a package inventory, and matches that inventory against vulnerability advisories.

The engine is a Rust port of [Trivy](https://github.com/aquasecurity/trivy) by Aqua Security, ported from commit `4670659`. See [NOTICE](crates/NOTICE).

## Crates

| Crate | Purpose | Status |
|---|---|---|
| `haris-version` | Version parsing and comparison per ecosystem | In progress |
| `haris-purl` | Package URLs | Not started |
| `haris-types` | Shared data model | In progress |
| `haris-lockfile` | Lockfile and manifest parsers | In progress |
| `haris-rpmdb` | RPM database reader | Not started |
| `haris-analyzer` | OS, package and language analyzers | Not started |
| `haris-artifact` | Filesystem, repository and image artifacts | Not started |
| `haris-detect` | Advisory matching | Not started |
| `haris-sbom` | CycloneDX and SPDX | Not started |

## Build

```sh
cargo build
cargo test
```

Requires Rust 1.85 or later.

## Licence

Code derived from Trivy is licensed under the Apache License 2.0 ([crates/LICENSE-APACHE-TRIVY](crates/LICENSE-APACHE-TRIVY)). Files derived from Trivy carry a header naming their source.
