//! `haris`: scans lockfiles for vulnerable packages.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use haris_cli::{db, osv, report, scan};

#[derive(Parser)]
#[command(
    name = "haris",
    version,
    about = "Finds vulnerable packages in your lockfiles."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory (or one lockfile) for vulnerable packages.
    ///
    /// Uses the local advisory database (see `haris db update`) unless `--advisories`
    /// is given. Exit status: 0 if nothing was found, 1 if vulnerable packages were
    /// found, 2 if a lockfile or the advisories could not be read.
    Scan {
        /// Directory or lockfile to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Advisories in OSV format (a JSON file or a directory), instead of the database.
        #[arg(short, long)]
        advisories: Option<PathBuf>,
        /// Database directory. Defaults to $HARIS_DB_DIR or the user cache directory.
        #[arg(long)]
        db_dir: Option<PathBuf>,
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = Format::Table)]
        format: Format,
    },
    /// Manage the local advisory database.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
}

#[derive(Subcommand)]
enum DbCommand {
    /// Download the latest advisories from osv.dev.
    Update {
        /// Ecosystem to update (repeatable): npm, Packagist, crates.io, PyPI, Go, Debian, Alpine,
        /// "Red Hat", AlmaLinux, "Rocky Linux",
        /// Ubuntu. Defaults to all except Ubuntu (about 1 GB), which must be named.
        #[arg(short, long = "ecosystem", conflicts_with = "for_path")]
        ecosystems: Vec<String>,
        /// Update only the ecosystems needed to scan this path (a project directory,
        /// lockfile, or file system root). Includes Ubuntu when the path is an Ubuntu system.
        #[arg(long = "for", value_name = "PATH")]
        for_path: Option<PathBuf>,
        /// Download every export even if it has not changed since the last update.
        #[arg(long)]
        force: bool,
        /// Database directory. Defaults to $HARIS_DB_DIR or the user cache directory.
        #[arg(long)]
        db_dir: Option<PathBuf>,
        /// Base URL of the OSV exports, e.g. an internal mirror.
        #[arg(long, default_value = db::DEFAULT_SOURCE)]
        source: String,
    },
    /// Show what the local database holds.
    Status {
        /// Database directory. Defaults to $HARIS_DB_DIR or the user cache directory.
        #[arg(long)]
        db_dir: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(2)
}

fn resolve_db_dir(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    arg.or_else(db::default_dir)
        .ok_or_else(|| "no database directory: set HARIS_DB_DIR or pass --db-dir".to_string())
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Scan {
            path,
            advisories,
            db_dir,
            format,
        } => run_scan(&path, advisories.as_deref(), db_dir, format),
        Command::Db {
            command:
                DbCommand::Update {
                    ecosystems,
                    for_path,
                    force,
                    db_dir,
                    source,
                },
        } => run_update(ecosystems, for_path.as_deref(), force, db_dir, &source),
        Command::Db {
            command: DbCommand::Status { db_dir },
        } => run_status(db_dir),
    }
}

fn run_scan(
    path: &Path,
    advisories: Option<&Path>,
    db_dir: Option<PathBuf>,
    format: Format,
) -> ExitCode {
    if let Err(e) = scan::check_root(path) {
        return fail(format!("cannot scan {}: {e}", path.display()));
    }
    let (os, lockfiles) = match scan::discover_all(path) {
        Ok(found) => found,
        Err(e) => return fail(format!("cannot scan {}: {e}", path.display())),
    };
    let advisories = match advisories {
        Some(file) => match osv::load(file) {
            Ok(a) => a,
            Err(e) => return fail(format!("cannot read advisories: {e}")),
        },
        None => {
            let dir = match resolve_db_dir(db_dir) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            let ecosystems = scan::ecosystems(&lockfiles, os.as_ref());
            let mut needed: Vec<&str> = ecosystems.iter().map(|e| scan::database_name(e)).collect();
            needed.sort();
            needed.dedup();
            match db::load(&dir, &needed) {
                Ok((_, missing)) if !missing.is_empty() => {
                    return fail(format!(
                        "no advisories for {} in {}; run `haris db update --for {}` first",
                        missing.join(", "),
                        dir.display(),
                        path.display()
                    ));
                }
                Ok((a, _)) => a,
                Err(e) => return fail(format!("cannot read the database: {e}")),
            }
        }
    };

    let result = scan::scan_lockfiles(lockfiles, os, &advisories);
    let output = match format {
        Format::Table => report::table(&result, path),
        Format::Json => report::json(&result, path),
    };
    print!("{output}");
    if !result.errors.is_empty() {
        ExitCode::from(2)
    } else if !result.findings.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// The advisory databases needed to scan `path`.
fn databases_for(path: &Path) -> Result<Vec<String>, String> {
    scan::check_root(path).map_err(|e| format!("cannot scan {}: {e}", path.display()))?;
    let (os, lockfiles) =
        scan::discover_all(path).map_err(|e| format!("cannot scan {}: {e}", path.display()))?;
    let mut names: Vec<String> = scan::ecosystems(&lockfiles, os.as_ref())
        .iter()
        .map(|e| scan::database_name(e).to_string())
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

fn run_update(
    ecosystems: Vec<String>,
    for_path: Option<&Path>,
    force: bool,
    db_dir: Option<PathBuf>,
    source: &str,
) -> ExitCode {
    let dir = match resolve_db_dir(db_dir) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let needed = match for_path.map(databases_for).transpose() {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    let selected: Vec<&str> = match &needed {
        Some(names) => names.iter().map(String::as_str).collect(),
        None if ecosystems.is_empty() => db::DEFAULT_ECOSYSTEMS.to_vec(),
        None => ecosystems.iter().map(String::as_str).collect(),
    };
    if selected.is_empty() {
        println!("Nothing to update: no supported lockfiles or OS packages found.");
        return ExitCode::SUCCESS;
    }
    let result = db::update(&dir, &selected, source, force, db::download, |eco, url| {
        eprintln!("Checking {eco} advisories at {url}");
    });
    match result {
        Ok(updated) => {
            for eco in &selected {
                let info = &updated.metadata.ecosystems[*eco];
                let note = if updated.unchanged.iter().any(|u| u == eco) {
                    " (unchanged)"
                } else {
                    ""
                };
                println!("{eco}: {} advisories{note}", info.advisories);
            }
            println!("Database: {}", dir.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn run_status(db_dir: Option<PathBuf>) -> ExitCode {
    let dir = match resolve_db_dir(db_dir) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let meta = match db::read_metadata(&dir) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    println!("Database: {}", dir.display());
    if meta.ecosystems.is_empty() {
        println!("Empty. Run `haris db update` to download advisories.");
        return ExitCode::SUCCESS;
    }
    for (eco, info) in &meta.ecosystems {
        let checked = if info.checked_at > info.updated_at {
            format!(", checked {}", db::format_time(info.checked_at))
        } else {
            String::new()
        };
        println!(
            "{eco}: {} advisories, updated {}{checked}",
            info.advisories,
            db::format_time(info.updated_at)
        );
    }
    ExitCode::SUCCESS
}
