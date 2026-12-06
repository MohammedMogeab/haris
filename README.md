# Haris

Haris is a vulnerability scanning engine written in Rust. It reads lockfiles and the installed packages of Linux systems, builds an inventory of what a project or server runs, and checks each package against vulnerability advisories.

This repository holds the core of the engine. It is in early development.

## Crates

| Crate | Purpose | Status |
|---|---|---|
| `haris-types` | Shared data model: packages, dependencies, locations | Usable |
| `haris-version` | Version parsing and constraint checks per ecosystem | Generic (Composer, Cargo, Go, NuGet), npm, PEP 440 (Python), RubyGems, Maven, Go semver, semver, Debian, RPM and Alpine done |
| `haris-lockfile` | Lockfile and manifest parsers | `composer.lock`, `Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `go.mod`, `go.sum`, `Gemfile.lock`, `.gemspec`, NuGet, `.deps.json`, Gradle and sbt lockfiles, Dart, Swift, CocoaPods, Elixir, Conan, Julia, pylock done |
| `haris-detect` | Decides whether a package version is affected by an advisory | Generic, npm and PEP 440 comparers done |
| `haris-licensing` | Licence string handling | Licence splitting done |
| `haris-purl` | Package URLs | Planned |
| `haris-rpmdb` | RPM database reader | SQLite, NDB and BerkeleyDB (both byte orders) done |
| `haris-analyzer` | OS detection and installed OS packages | Debian/Ubuntu (dpkg), Alpine (apk) and RPM package databases, OS detection done |
| `haris-artifact` | Container images | Docker archives and OCI layouts, layer walking with whiteouts, layer merge done |
| `haris-sbom` | CycloneDX and SPDX | Planned |
| `haris-cli` | The `haris` command | `scan`, `db update`, `db status` done |

## Usage

```sh
haris db update          # download advisories from osv.dev (npm, Packagist, crates.io, PyPI, Go, RubyGems, NuGet, Maven, Pub, SwiftURL, Hex, Julia, Debian, Alpine, Red Hat, AlmaLinux, Rocky Linux)
haris db update -e Ubuntu   # Ubuntu advisories too (about 1 GB, so not downloaded by default)
haris db update --for .  # only the ecosystems this project (or file system) needs
haris db update --force  # download again even if osv.dev reports no change
haris image app.tar      # scan a saved container image (docker save app -o app.tar)
haris scan [path]        # scan a project directory, one lockfile, or a Linux root file system (e.g. /)
```

`haris image` scans a container image saved with `docker save` (plain or gzipped) or an OCI image layout directory. Layers are merged as the container runtime would (deleted and replaced files are honoured), and the OS packages, installed packages (npm `node_modules`, Python `site-packages`, Composer `vendor`, Ruby gems), Go binaries (their embedded module list), Rust binaries built with `cargo auditable`, .NET manifests and `Cargo.lock` files of the final image are checked; build lockfiles such as `package-lock.json` are not read in images.

`haris db update` downloads the [osv.dev](https://osv.dev) export for each ecosystem and stores a compact copy in the user cache directory (or `$HARIS_DB_DIR`, or `--db-dir`). Choose ecosystems with `-e npm -e Packagist`; point `--source` at a mirror for offline networks. Each export's ETag is remembered, so later updates skip exports osv.dev has not changed. `haris db status` shows what is stored and when it was last checked.

`haris scan` searches the path recursively, skipping `node_modules`, `vendor`, `target`, virtual environments (`.venv`, `venv`) and `.git`. Supported lockfiles: `composer.lock`, `Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `requirements.txt` (pinned `==` versions), `Pipfile.lock`, `poetry.lock`, `uv.lock`, `go.mod` (with `go.sum` for Go 1.16 and earlier), `Gemfile.lock`, `packages.lock.json`, `packages.config`, `Directory.Packages.props`, `*.deps.json`, `gradle.lockfile`, `build.sbt.lock`, `pubspec.lock`, `Package.resolved`, `mix.lock`, `Manifest.toml` (Julia, with `Project.toml`), `pylock.toml`, and `Podfile.lock` and `conan.lock` (listed as not checked: no advisory source covers CocoaPods or Conan yet). When the path is the root of a Debian, Ubuntu, Alpine, Red Hat Enterprise Linux, AlmaLinux or Rocky Linux file system (`/` on a server, or an unpacked container image), Haris detects the OS and also scans the installed packages in `var/lib/dpkg/status`, `lib/apk/db/installed` or the rpm database (SQLite, NDB or BerkeleyDB). Other RPM systems (Amazon Linux, Oracle, CentOS, Fedora, SUSE) are detected and their packages listed, but reported as not checked until an advisory source is added. Use `--format json` for machine-readable output, or `--advisories <file-or-dir>` to scan against your own [OSV](https://ossf.github.io/osv-schema/) files instead of the database.

```text
$ haris scan .
Scanned 3 lockfiles and 50 packages. Found 8 vulnerable packages with 25 vulnerabilities.

web/package-lock.json (npm)
  PACKAGE      INSTALLED  ADVISORY             SEVERITY  FIXED IN  LINE
  body-parser  1.18.3     GHSA-qwcr-r2fm-qrc7  HIGH      1.20.3    38
  ms           1.0.0      GHSA-w9mr-4mfr-499f  MODERATE  2.0.0     215
  qs           6.5.2      GHSA-hrpp-h998-j3pp  HIGH      6.5.3     248
```

Exit status: `0` nothing found, `1` vulnerable packages found, `2` a lockfile, the advisories or the database could not be read.

## Build

```sh
cargo build
cargo test
```

Requires Rust 1.89 or later.

## Licence

Licensed under the Apache License 2.0 ([crates/LICENSE-APACHE-2.0](crates/LICENSE-APACHE-2.0)). See [crates/NOTICE](crates/NOTICE).
