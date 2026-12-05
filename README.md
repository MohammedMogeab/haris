# Haris

Haris is a vulnerability scanning engine written in Rust. It reads lockfiles, OS package databases and container images, builds an inventory of what a project runs, and checks each package against vulnerability advisories.

This repository holds the core of the engine. It is in early development.

## Crates

| Crate | Purpose | Status |
|---|---|---|
| `haris-types` | Shared data model: packages, dependencies, locations | Usable |
| `haris-version` | Version parsing and constraint checks per ecosystem | Generic (Composer, Cargo, Go, NuGet), npm and semver done |
| `haris-lockfile` | Lockfile and manifest parsers | `composer.lock`, `Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` done |
| `haris-detect` | Decides whether a package version is affected by an advisory | Generic and npm comparers done |
| `haris-licensing` | Licence string handling | Licence splitting done |
| `haris-purl` | Package URLs | Planned |
| `haris-rpmdb` | RPM database reader | Planned |
| `haris-analyzer` | OS, package and language analyzers | Planned |
| `haris-artifact` | Filesystem, repository and image scanning | Planned |
| `haris-sbom` | CycloneDX and SPDX | Planned |

## Build

```sh
cargo build
cargo test
```

Requires Rust 1.85 or later.

## Licence

Licensed under the Apache License 2.0 ([crates/LICENSE-APACHE-2.0](crates/LICENSE-APACHE-2.0)). See [crates/NOTICE](crates/NOTICE).
