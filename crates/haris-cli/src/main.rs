//! `haris`: scans lockfiles for vulnerable packages.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use haris_cli::{osv, report, scan};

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
    /// Exit status: 0 if nothing was found, 1 if vulnerable packages were found,
    /// 2 if a lockfile or the advisories could not be read.
    Scan {
        /// Directory or lockfile to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Advisories in OSV format: a JSON file, or a directory of them.
        #[arg(short, long)]
        advisories: PathBuf,
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = Format::Table)]
        format: Format,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            path,
            advisories,
            format,
        } => {
            let advisories = match osv::load(&advisories) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("error: cannot read advisories: {e}");
                    return ExitCode::from(2);
                }
            };
            let result = match scan::scan(&path, &advisories) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: cannot scan {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            };
            let output = match format {
                Format::Table => report::table(&result, &path),
                Format::Json => report::json(&result, &path),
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
    }
}
