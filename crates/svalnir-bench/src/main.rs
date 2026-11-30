//! `svalnir-bench`: the development-only scan benchmark and parity tool.
//!
//! ```text
//! svalnir-bench scan   [FIXTURE OPTIONS] [--method NAME] [--runs N]
//! svalnir-bench parity [FIXTURE OPTIONS] [--first NAME] [--second NAME]
//! svalnir-bench methods
//! ```
//!
//! Fixture options: `--seed N`, `--files N`, `--files-per-folder N`,
//! `--fan-out N`, `--hard-links PER_MILLE`, `--symlinks N`, `--clones N`,
//! `--max-file-bytes N`, `--no-unreadable`, and `--parent DIR` (default: the
//! temporary directory of the process). The program makes a new directory
//! below the parent, scans it, prints one JSON document on standard output,
//! and deletes the directory.
//!
//! Exit status: 0 on success, 1 when the parity digests differ, 2 for a
//! usage error, and 3 when the fixture or a scan failed.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use svalnir_bench::fixture::{Fixture, FixtureSpec, FixtureSummary};
use svalnir_bench::measure::{Measurement, Parity, ScanMethod, measure, parity};

const USAGE: &str = "usage: svalnir-bench scan|parity|methods [--seed N] [--files N] [--files-per-folder N] [--fan-out N] [--hard-links PER_MILLE] [--symlinks N] [--clones N] [--max-file-bytes N] [--no-unreadable] [--parent DIR] [--method NAME] [--runs N] [--first NAME] [--second NAME]";

/// The largest number of runs of one `scan` command.
const MAX_RUNS: u32 = 1_000;

#[derive(Debug)]
enum Command {
    Scan {
        method: ScanMethod,
        runs: u32,
    },
    Parity {
        first: ScanMethod,
        second: ScanMethod,
    },
    Methods,
}

#[derive(Debug)]
struct Arguments {
    command: Command,
    spec: FixtureSpec,
    parent: PathBuf,
}

fn number<T: std::str::FromStr>(name: &str, value: Option<&str>) -> Result<T, String> {
    value
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("`{name}` needs a number"))
}

fn method(name: &str, value: Option<String>) -> Result<ScanMethod, String> {
    let text: String = value.ok_or_else(|| format!("`{name}` needs a method name"))?;
    ScanMethod::parse(&text).ok_or_else(|| format!("`{text}` is not a scan method"))
}

fn parse(mut words: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let verb: String = words.next().ok_or("a command is necessary")?;
    let mut spec = FixtureSpec::default();
    let mut parent: PathBuf = std::env::temp_dir();
    let mut scan_method = ScanMethod::Fstatat;
    let mut runs: u32 = 1;
    let mut first = ScanMethod::Fstatat;
    let mut second = ScanMethod::Fstatat;
    while let Some(word) = words.next() {
        match word.as_str() {
            "--seed" => spec.seed = number(&word, words.next().as_deref())?,
            "--files" => spec.files = number(&word, words.next().as_deref())?,
            "--files-per-folder" => spec.files_per_folder = number(&word, words.next().as_deref())?,
            "--fan-out" => spec.fan_out = number(&word, words.next().as_deref())?,
            "--hard-links" => spec.hard_link_per_mille = number(&word, words.next().as_deref())?,
            "--symlinks" => spec.symlinks = number(&word, words.next().as_deref())?,
            "--clones" => spec.clones = number(&word, words.next().as_deref())?,
            "--max-file-bytes" => spec.max_file_bytes = number(&word, words.next().as_deref())?,
            "--no-unreadable" => spec.unreadable_folder = false,
            "--parent" => {
                parent = words
                    .next()
                    .map(PathBuf::from)
                    .ok_or("`--parent` needs a path")?;
            }
            "--method" => scan_method = method(&word, words.next())?,
            "--runs" => runs = number(&word, words.next().as_deref())?,
            "--first" => first = method(&word, words.next())?,
            "--second" => second = method(&word, words.next())?,
            other => return Err(format!("`{other}` is not an option")),
        }
    }
    if runs == 0 || runs > MAX_RUNS {
        return Err("`--runs` must be 1 to 1,000".to_owned());
    }
    spec.validate().map_err(|error| error.to_string())?;
    let command: Command = match verb.as_str() {
        "scan" => Command::Scan {
            method: scan_method,
            runs,
        },
        "parity" => Command::Parity { first, second },
        "methods" => Command::Methods,
        other => return Err(format!("`{other}` is not a command")),
    };
    Ok(Arguments {
        command,
        spec,
        parent,
    })
}

#[derive(Serialize)]
struct ScanReport<'a> {
    spec: &'a FixtureSpec,
    fixture: &'a FixtureSummary,
    runs: Vec<Measurement>,
    /// Whether each run has the digest of the first run.
    digests_equal: bool,
}

#[derive(Serialize)]
struct ParityReport<'a> {
    spec: &'a FixtureSpec,
    fixture: &'a FixtureSummary,
    parity: Parity,
}

fn print<T: Serialize>(value: &T) -> Result<(), ExitCode> {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            eprintln!("svalnir-bench: the report cannot be encoded: {error}");
            Err(ExitCode::from(3))
        }
    }
}

fn run(arguments: &Arguments) -> Result<ExitCode, ExitCode> {
    if matches!(arguments.command, Command::Methods) {
        let names: Vec<&str> = ScanMethod::ALL.iter().map(|method| method.name()).collect();
        print(&names)?;
        return Ok(ExitCode::SUCCESS);
    }
    let fixture: Fixture =
        Fixture::generate(&arguments.spec, &arguments.parent).map_err(|error| {
            eprintln!("svalnir-bench: the fixture failed: {error}");
            ExitCode::from(3)
        })?;
    let failed = |error: svalnir_bench::measure::MeasureError| {
        eprintln!("svalnir-bench: {error}");
        ExitCode::from(3)
    };
    match arguments.command {
        Command::Scan { method, runs } => {
            let mut measurements: Vec<Measurement> = Vec::new();
            for _ in 0..runs {
                measurements.push(measure(method, fixture.root()).map_err(failed)?);
            }
            let digests_equal: bool = measurements
                .windows(2)
                .all(|pair| pair[0].digest == pair[1].digest);
            print(&ScanReport {
                spec: &arguments.spec,
                fixture: fixture.summary(),
                runs: measurements,
                digests_equal,
            })?;
            Ok(if digests_equal {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Parity { first, second } => {
            let result: Parity = parity(first, second, fixture.root()).map_err(failed)?;
            let equal: bool = result.equal;
            print(&ParityReport {
                spec: &arguments.spec,
                fixture: fixture.summary(),
                parity: result,
            })?;
            Ok(if equal {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Methods => Ok(ExitCode::SUCCESS),
    }
}

fn main() -> ExitCode {
    let arguments: Arguments = match parse(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("svalnir-bench: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    run(&arguments).unwrap_or_else(|code| code)
}
