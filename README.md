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
| `haris-cli` | The `haris` command | `scan` with OSV advisories done |

## Usage

```sh
haris scan <path> --advisories <osv-file-or-dir> [--format table|json]
```

`<path>` is a project directory (searched recursively, skipping `node_modules`, `vendor`, `target` and `.git`) or a single lockfile. Supported lockfiles: `composer.lock`, `Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`.

Advisories are read in the [OSV format](https://ossf.github.io/osv-schema/): one JSON file, a JSON array, or a directory of files. For example, [osv.dev](https://osv.dev) publishes a ZIP of every advisory per ecosystem, such as `npm`, `Packagist` and `crates.io`.

```text
$ haris scan . --advisories advisories/
Scanned 3 lockfiles and 50 packages. Found 4 vulnerable packages with 4 vulnerabilities.

api/Cargo.lock (cargo)
  PACKAGE  INSTALLED  ADVISORY         SEVERITY  FIXED IN  LINE
  regex    1.7.3      HARIS-TEST-0002  HIGH      1.7.4     44
```

Exit status: `0` nothing found, `1` vulnerable packages found, `2` a lockfile or the advisories could not be read.

## Build

```sh
cargo build
cargo test
```

Requires Rust 1.88 or later.

## Licence

Licensed under the Apache License 2.0 ([crates/LICENSE-APACHE-2.0](crates/LICENSE-APACHE-2.0)). See [crates/NOTICE](crates/NOTICE).
