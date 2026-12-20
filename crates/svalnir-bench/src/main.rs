//! `svalnir-bench`: the development-only scan benchmark and parity tool.
//!
//! ```text
//! svalnir-bench scan   [FIXTURE OPTIONS] [--method NAME] [--runs N]
//! svalnir-bench parity [FIXTURE OPTIONS] [--first NAME] [--second NAME]
//! svalnir-bench methods
//! svalnir-bench suites [FIXTURE OPTIONS] [--suite NAME]... [--method NAME] [--runs N]
//!                      [--budgets FILE] [--removal-entries N] [--slow MEASURE:MILLISECONDS]
//! svalnir-bench sample --pid PID [--interval SECONDS] [--samples N]
//! ```
//!
//! Fixture options: `--seed N`, `--files N`, `--files-per-folder N`,
//! `--fan-out N`, `--hard-links PER_MILLE`, `--symlinks N`, `--clones N`,
//! `--max-file-bytes N`, `--no-unreadable`, and `--parent DIR` (default: the
//! temporary directory of the process). `--root DIR` makes `scan` and
//! `parity` read an existing tree, read only, in place of a fixture. The
//! program makes a new directory
//! below the parent, scans it, prints one JSON document on standard output,
//! and deletes the directory.
//!
//! `suites` runs the suites of `docs/VALIDATION.md` section 10 (`scan`,
//! `policy`, `journal`, and `removal`; default: each) and checks each
//! measure against the budgets file (default: the tracked
//! `crates/svalnir-bench/budgets.toml`). `--slow` adds a delay to each
//! measured interval of one measure, to show that the check finds a slow
//! path.
//!
//! `sample` reads the usage of the running process PID of the same user
//! every SECONDS (default 60) for N intervals (default 60) and prints the CPU
//! time, the wakes, the bytes written, and the memory of each interval, with
//! their mean, 99th percentile, and maximum. It changes nothing.
//!
//! Exit status: 0 on success, 1 when the parity digests differ or a measure
//! is not within its budget, 2 for a usage error, and 3 when the fixture, a
//! scan, or a suite failed.

mod endurance;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;
use svalnir_bench::budget::{Budgets, DEFAULT_BUDGETS};
use svalnir_bench::compare::{Finding, Results, compare};
use svalnir_bench::fixture::{Fixture, FixtureSpec, FixtureSummary};
use svalnir_bench::measure::{Measurement, Parity, ScanMethod, measure, parity};
use svalnir_bench::suites::{MEASURES, SlowPath, Suite, SuiteConfig, SuiteReport, run_suites};

const USAGE: &str = "usage: svalnir-bench endurance --state-dir DIR (--probe | --days 7..14)\n       svalnir-bench scan|parity|methods|suites|sample|compare [--base FILE] [--head FILE] [--pid PID] [--interval SECONDS] [--samples N] [--seed N] [--files N] [--files-per-folder N] [--fan-out N] [--hard-links PER_MILLE] [--symlinks N] [--clones N] [--max-file-bytes N] [--no-unreadable] [--parent DIR] [--root DIR] [--method NAME] [--runs N] [--first NAME] [--second NAME] [--suite NAME] [--budgets FILE] [--removal-entries N] [--slow MEASURE:MILLISECONDS]";

/// The largest number of entries of the tree of the removal suite.
const MAX_REMOVAL_ENTRIES: u32 = 1_000_000;

/// The largest number of runs of one `scan` command.
const MAX_RUNS: u32 = 1_000;

/// The largest number of intervals of one `sample` command.
const MAX_SAMPLES: u32 = 10_000;

/// The largest interval of one `sample` command, in seconds.
const MAX_INTERVAL_SECONDS: u64 = 3_600;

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
    Endurance(endurance::Request),
    Compare {
        base: PathBuf,
        head: PathBuf,
        budgets: Vec<PathBuf>,
    },
    Sample {
        pid: i32,
        interval: Duration,
        samples: u32,
    },
    Suites {
        method: ScanMethod,
        suites: Vec<Suite>,
        runs: Option<u32>,
        budgets: Option<PathBuf>,
        removal_entries: Option<u32>,
        slow: Option<SlowPath>,
    },
}

fn slow_path(value: Option<String>) -> Result<SlowPath, String> {
    let text: String = value.ok_or("`--slow` needs MEASURE:MILLISECONDS")?;
    let (name, milliseconds) = text
        .split_once(':')
        .ok_or("`--slow` needs MEASURE:MILLISECONDS")?;
    let measure: &'static str = MEASURES
        .iter()
        .map(|(measure, _, _)| *measure)
        .find(|measure| *measure == name && *measure != svalnir_bench::suites::SCAN_PEAK_FOOTPRINT)
        .ok_or_else(|| format!("`{name}` is not a measure with a time"))?;
    let milliseconds: u64 = number("--slow", Some(milliseconds))?;
    Ok(SlowPath {
        measure,
        delay: Duration::from_millis(milliseconds),
    })
}

#[derive(Debug)]
struct Arguments {
    command: Command,
    spec: FixtureSpec,
    parent: PathBuf,
    /// An existing tree that `scan` and `parity` read in place of a fixture.
    root: Option<PathBuf>,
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

fn check_counts(runs: Option<u32>, removal_entries: Option<u32>) -> Result<(), String> {
    if runs.is_some_and(|runs| runs == 0 || runs > MAX_RUNS) {
        return Err("`--runs` must be 1 to 1,000".to_owned());
    }
    if removal_entries.is_some_and(|entries| entries == 0 || entries > MAX_REMOVAL_ENTRIES) {
        return Err("`--removal-entries` must be 1 to 1,000,000".to_owned());
    }
    Ok(())
}

fn sample_command(
    pid: Option<i32>,
    interval_seconds: u64,
    samples: u32,
) -> Result<Command, String> {
    if interval_seconds == 0 || interval_seconds > MAX_INTERVAL_SECONDS {
        return Err("`--interval` must be 1 to 3,600 seconds".to_owned());
    }
    if samples == 0 || samples > MAX_SAMPLES {
        return Err("`--samples` must be 1 to 10,000".to_owned());
    }
    Ok(Command::Sample {
        pid: pid
            .filter(|pid| *pid > 0)
            .ok_or("`sample` needs `--pid PID`")?,
        interval: Duration::from_secs(interval_seconds),
        samples,
    })
}

fn path_argument(flag: &str, value: Option<String>) -> Result<PathBuf, String> {
    value
        .map(PathBuf::from)
        .ok_or_else(|| format!("`{flag}` needs a path"))
}

fn parse(mut words: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let verb: String = words.next().ok_or("a command is necessary")?;
    if verb == "endurance" {
        return Ok(Arguments {
            command: Command::Endurance(endurance::Request::parse(words)?),
            spec: FixtureSpec::default(),
            parent: std::env::temp_dir(),
            root: None,
        });
    }
    let mut spec = FixtureSpec::default();
    let mut parent: PathBuf = std::env::temp_dir();
    let mut root: Option<PathBuf> = None;
    let mut scan_method = ScanMethod::Fstatat;
    let mut runs: Option<u32> = None;
    let mut suites: Vec<Suite> = Vec::new();
    let mut budgets: Option<PathBuf> = None;
    let mut budget_files: Vec<PathBuf> = Vec::new();
    let mut base: Option<PathBuf> = None;
    let mut head: Option<PathBuf> = None;
    let mut removal_entries: Option<u32> = None;
    let mut slow: Option<SlowPath> = None;
    let mut first = ScanMethod::Fstatat;
    let mut second = ScanMethod::Fstatat;
    let mut pid: Option<i32> = None;
    let mut interval_seconds: u64 = 60;
    let mut samples: u32 = 60;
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
            "--root" => root = Some(path_argument(&word, words.next())?),
            "--parent" => parent = path_argument(&word, words.next())?,
            "--method" => scan_method = method(&word, words.next())?,
            "--runs" => runs = Some(number(&word, words.next().as_deref())?),
            "--suite" => {
                let name: String = words.next().ok_or("`--suite` needs a suite name")?;
                suites.push(Suite::parse(&name).ok_or_else(|| format!("`{name}` is not a suite"))?);
            }
            "--budgets" => {
                let path: PathBuf = path_argument(&word, words.next())?;
                budget_files.push(path.clone());
                budgets = Some(path);
            }
            "--base" => base = Some(path_argument(&word, words.next())?),
            "--head" => head = Some(path_argument(&word, words.next())?),
            "--removal-entries" => {
                removal_entries = Some(number(&word, words.next().as_deref())?);
            }
            "--slow" => slow = Some(slow_path(words.next())?),
            "--first" => first = method(&word, words.next())?,
            "--second" => second = method(&word, words.next())?,
            "--pid" => pid = Some(number(&word, words.next().as_deref())?),
            "--interval" => interval_seconds = number(&word, words.next().as_deref())?,
            "--samples" => samples = number(&word, words.next().as_deref())?,
            other => return Err(format!("`{other}` is not an option")),
        }
    }
    check_counts(runs, removal_entries)?;
    spec.validate().map_err(|error| error.to_string())?;
    let command: Command = match verb.as_str() {
        "scan" => Command::Scan {
            method: scan_method,
            runs: runs.unwrap_or(1),
        },
        "suites" => Command::Suites {
            method: scan_method,
            suites: if suites.is_empty() {
                Suite::ALL.to_vec()
            } else {
                suites
            },
            runs,
            budgets,
            removal_entries,
            slow,
        },
        "parity" => Command::Parity { first, second },
        "methods" => Command::Methods,
        "compare" => Command::Compare {
            base: base.ok_or("`compare` needs `--base FILE`")?,
            head: head.ok_or("`compare` needs `--head FILE`")?,
            budgets: budget_files,
        },
        "sample" => sample_command(pid, interval_seconds, samples)?,
        other => return Err(format!("`{other}` is not a command")),
    };
    Ok(Arguments {
        command,
        spec,
        parent,
        root,
    })
}

#[derive(Serialize)]
struct ScanReport<'a> {
    spec: &'a FixtureSpec,
    /// The fixture, or `null` for a run with `--root`.
    fixture: Option<&'a FixtureSummary>,
    runs: Vec<Measurement>,
    /// Whether each run has the digest of the first run.
    digests_equal: bool,
}

#[derive(Serialize)]
struct ParityReport<'a> {
    spec: &'a FixtureSpec,
    /// The fixture, or `null` for a run with `--root`.
    fixture: Option<&'a FixtureSummary>,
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
    if let Command::Endurance(request) = &arguments.command {
        return request.run().map_err(|error| {
            eprintln!("svalnir-bench: {error}");
            ExitCode::from(3)
        });
    }
    if matches!(arguments.command, Command::Suites { .. }) {
        return run_suite_command(arguments);
    }
    if let Command::Compare {
        base,
        head,
        budgets,
    } = &arguments.command
    {
        return run_compare(base, head, budgets);
    }
    if let Command::Sample {
        pid,
        interval,
        samples,
    } = arguments.command
    {
        let report = svalnir_bench::sample::run(pid, interval, samples).map_err(|error| {
            eprintln!("svalnir-bench: {error}");
            ExitCode::from(3)
        })?;
        print(&report)?;
        return Ok(ExitCode::from(u8::from(report.exited_early)));
    }
    if matches!(arguments.command, Command::Methods) {
        let names: Vec<&str> = ScanMethod::ALL.iter().map(|method| method.name()).collect();
        print(&names)?;
        return Ok(ExitCode::SUCCESS);
    }
    // With `--root`, the program reads the existing tree and makes no
    // fixture: a scan changes nothing.
    let fixture: Option<Fixture> = match &arguments.root {
        Some(_) => None,
        None => Some(
            Fixture::generate(&arguments.spec, &arguments.parent).map_err(|error| {
                eprintln!("svalnir-bench: the fixture failed: {error}");
                ExitCode::from(3)
            })?,
        ),
    };
    let root: &std::path::Path = match (&fixture, &arguments.root) {
        (Some(fixture), _) => fixture.root(),
        (None, Some(root)) => root,
        (None, None) => return Err(ExitCode::from(3)),
    };
    let failed = |error: svalnir_bench::measure::MeasureError| {
        eprintln!("svalnir-bench: {error}");
        ExitCode::from(3)
    };
    match arguments.command {
        Command::Scan { method, runs } => {
            let mut measurements: Vec<Measurement> = Vec::new();
            for _ in 0..runs {
                measurements.push(measure(method, root).map_err(failed)?);
            }
            let digests_equal: bool = measurements
                .windows(2)
                .all(|pair| pair[0].digest == pair[1].digest);
            print(&ScanReport {
                spec: &arguments.spec,
                fixture: fixture.as_ref().map(Fixture::summary),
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
            let result: Parity = parity(first, second, root).map_err(failed)?;
            let equal: bool = result.equal;
            print(&ParityReport {
                spec: &arguments.spec,
                fixture: fixture.as_ref().map(Fixture::summary),
                parity: result,
            })?;
            Ok(if equal {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        // Each of the three commands returned above.
        Command::Methods
        | Command::Endurance(_)
        | Command::Sample { .. }
        | Command::Suites { .. }
        | Command::Compare { .. } => Ok(ExitCode::SUCCESS),
    }
}

fn read_text(path: &std::path::Path) -> Result<String, ExitCode> {
    std::fs::read_to_string(path).map_err(|error| {
        eprintln!(
            "svalnir-bench: `{}` cannot be read: {error}",
            path.display()
        );
        ExitCode::from(2)
    })
}

fn run_compare(
    base: &std::path::Path,
    head: &std::path::Path,
    budget_files: &[PathBuf],
) -> Result<ExitCode, ExitCode> {
    let usage = |message: String| {
        eprintln!("svalnir-bench: {message}");
        ExitCode::from(2)
    };
    let base: Results = Results::parse(&read_text(base)?).map_err(usage)?;
    let head: Results = Results::parse(&read_text(head)?).map_err(usage)?;
    let mut budgets: Budgets =
        Budgets::parse(DEFAULT_BUDGETS).map_err(|error| usage(error.to_string()))?;
    if !budget_files.is_empty() {
        budgets.budget.clear();
        for file in budget_files {
            let more: Budgets =
                Budgets::parse(&read_text(file)?).map_err(|error| usage(error.to_string()))?;
            budgets.budget.extend(more.budget);
        }
    }
    let findings: Vec<Finding> = compare(&base, &head, &budgets);
    for finding in &findings {
        println!("{finding}");
    }
    Ok(if findings.iter().any(Finding::is_failure) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Runs the suites and prints the report.
fn run_suite_command(arguments: &Arguments) -> Result<ExitCode, ExitCode> {
    let Command::Suites {
        method,
        suites,
        runs,
        budgets,
        removal_entries,
        slow,
    } = &arguments.command
    else {
        return Ok(ExitCode::SUCCESS);
    };
    let text: String = match budgets {
        Some(path) => std::fs::read_to_string(path).map_err(|error| {
            eprintln!("svalnir-bench: the budgets file cannot be read: {error}");
            ExitCode::from(2)
        })?,
        None => DEFAULT_BUDGETS.to_owned(),
    };
    let budgets: Budgets = Budgets::parse(&text).map_err(|error| {
        eprintln!("svalnir-bench: {error}");
        ExitCode::from(2)
    })?;
    let standard: SuiteConfig = SuiteConfig::standard(arguments.parent.clone());
    let config = SuiteConfig {
        suites: suites.clone(),
        runs: runs.unwrap_or(standard.runs),
        scan_spec: arguments.spec.clone(),
        method: *method,
        removal_entries: removal_entries.unwrap_or(standard.removal_entries),
        slow: *slow,
        ..standard
    };
    let report: SuiteReport = run_suites(&config, &budgets).map_err(|error| {
        eprintln!("svalnir-bench: a suite failed: {error}");
        ExitCode::from(3)
    })?;
    print(&report)?;
    Ok(if report.within_budgets {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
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
