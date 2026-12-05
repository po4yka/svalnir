//! The usage report of a container engine for `container.build-cache`
//! revisions `r2` and `r3` (`docs/CLEANUP_RULES.md` section 12, `container.build-cache`).
//!
//! The report runs one fixed read query of the engine, `docker system df
//! --format json`, and reports the totals and the reclaimable figures that
//! the engine gives for its images, containers, volumes, and build cache.
//! Each figure is a figure of the engine: Svalnir cannot see or measure the
//! data in the virtual machine of the engine.
//!
//! The executable must pass the trust rule of the owner-operation
//! executables ([`examine_program`]) with no relaxation (owner decision of
//! 2026-11-30). An executable that fails it gives `tool_not_trusted`, and
//! no command runs. The query starts as an owner command starts
//! ([`run_read_query`]): with the responsibility disclaim, suspended, and
//! only after its main text is the bound file. It has a short deadline and
//! does not start an engine: an engine that does not run makes the command
//! end with a status other than 0, which gives `engine_not_running`.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use svalnir_core::action::{ExecutableBinding, InterpreterBinding};
use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;

use crate::executor::owner::{
    ExecutableProblem, QueryFailure, QueryOutput, ReadQuery, examine_program, run_read_query,
};

/// The documented locations of the `docker` command-line tool, relative to
/// the home directory when they do not start with `/`, in the sequence in
/// which the report examines them. A symbolic link is resolved first, so
/// the tool of Docker Desktop is examined at its place in the application.
pub const DOCKER_LOCATIONS: [&str; 4] = [
    "/opt/homebrew/bin/docker",
    "/usr/local/bin/docker",
    ".docker/bin/docker",
    "/Applications/Docker.app/Contents/Resources/bin/docker",
];

/// The arguments of the query after the name of the executable.
pub const USAGE_ARGUMENTS: [&str; 4] = ["system", "df", "--format", "json"];

/// The deadline of the query.
pub const USAGE_DEADLINE: Duration = Duration::from_secs(5);

/// The largest output of the query that the report reads.
pub const MAX_USAGE_OUTPUT: usize = 64 * 1024;

/// The largest executable that the trust rule reads for its digest.
const MAX_TOOL_BYTES: u64 = 512 * 1024 * 1024;

/// The search path of the query: the system directories only.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// The executables that the report examines, and the interpreters that a
/// script may name. A released build has no interpreter, so a script is
/// not trusted; a test gives `/bin/sh` for a fixture script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineTool {
    /// The absolute paths, in sequence.
    pub executables: Vec<PathBuf>,
    /// The interpreters with their permitted interpreter arguments.
    pub interpreters: Vec<(PathBuf, Vec<String>)>,
    /// The deadline of the query.
    pub deadline: Duration,
}

impl EngineTool {
    /// The documented locations for the home directory `home`.
    #[must_use]
    pub fn of_host(home: &Path) -> Self {
        Self {
            executables: DOCKER_LOCATIONS
                .iter()
                .map(|location| {
                    if location.starts_with('/') {
                        PathBuf::from(location)
                    } else {
                        home.join(location)
                    }
                })
                .collect(),
            interpreters: Vec::new(),
            deadline: USAGE_DEADLINE,
        }
    }
}

/// The kind of the objects of one figure of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineObjects {
    /// The images.
    Images,
    /// The containers.
    Containers,
    /// The volumes.
    Volumes,
    /// The build cache.
    BuildCache,
}

impl EngineObjects {
    fn of_type(text: &str) -> Option<Self> {
        match text {
            "Images" => Some(Self::Images),
            "Containers" => Some(Self::Containers),
            "Local Volumes" => Some(Self::Volumes),
            "Build Cache" => Some(Self::BuildCache),
            _ => None,
        }
    }
}

/// One line of the report: the figures that the engine gives for one kind
/// of objects. Each figure is a figure of the engine, which rounds it to a
/// few significant digits; it is not a measurement of Svalnir and not a
/// reclaim figure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineFigure {
    /// The kind of the objects.
    pub objects: EngineObjects,
    /// The number of objects, as the engine reports it.
    pub total: Option<u64>,
    /// The number of objects that a container uses, as the engine reports
    /// it.
    pub active: Option<u64>,
    /// The size as the engine writes it, for example `2.377GB`.
    pub size_text: String,
    /// The size in bytes, from the text with the decimal units of the
    /// engine. `None` when the text has another form.
    pub size_bytes: Option<Bytes>,
    /// The reclaimable size as the engine writes it, for example
    /// `2.064GB (86%)`.
    pub reclaimable_text: String,
    /// The reclaimable size in bytes, from the text. `None` when the text
    /// has another form.
    pub reclaimable_bytes: Option<Bytes>,
}

/// The source label of each figure of the report.
pub const ENGINE_FIGURE_SOURCE: &str = "container_engine";

/// The usage report of the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EngineUsage {
    /// The engine answered.
    Reported {
        /// The executable that ran, with its symbolic links resolved.
        executable: PathBuf,
        /// `container_engine`: each figure is a figure of the engine.
        source: &'static str,
        /// One figure for each kind of objects that the engine reported,
        /// in the sequence of its output.
        figures: Vec<EngineFigure>,
    },
    /// No report. The reason is a stable name: `home_unknown`,
    /// `tool_not_installed`, `tool_not_trusted`, `engine_not_running`,
    /// `query_timeout`, `query_failed`, or `output_malformed`.
    Unavailable {
        /// The reason.
        reason: &'static str,
    },
}

/// The first executable of `tool` that passes the trust rule of the
/// owner-operation executables for `principal`.
///
/// # Errors
///
/// Returns `tool_not_installed` when no path has a file, and
/// `tool_not_trusted` when each file fails the rule.
fn trusted(
    tool: &EngineTool,
    principal: Uid,
) -> Result<(ExecutableBinding, Option<InterpreterBinding>), &'static str> {
    let mut reason: &'static str = "tool_not_installed";
    for location in &tool.executables {
        let path: PathBuf = match fs::canonicalize(location) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            // A location that cannot be examined is not trusted.
            Err(_) => {
                reason = "tool_not_trusted";
                continue;
            }
        };
        match examine_program(&path, &tool.interpreters, principal, MAX_TOOL_BYTES) {
            Ok(program) => return Ok(program),
            Err(ExecutableProblem::NotFound) => {}
            Err(_) => reason = "tool_not_trusted",
        }
    }
    Err(reason)
}

pub(crate) fn run_trusted_query(
    tool: &EngineTool,
    home: &Path,
    principal: Uid,
    (query_arguments, max_output): (&[&str], usize),
) -> Result<(PathBuf, QueryOutput), &'static str> {
    let (executable, interpreter) = trusted(tool, principal)?;
    run_bound_query(
        &executable,
        interpreter.as_ref(),
        home,
        tool.deadline,
        (query_arguments, max_output),
    )
}

pub(crate) fn run_bound_query(
    executable: &ExecutableBinding,
    interpreter: Option<&InterpreterBinding>,
    home: &Path,
    deadline: Duration,
    (query_arguments, max_output): (&[&str], usize),
) -> Result<(PathBuf, QueryOutput), &'static str> {
    let executable_path: PathBuf = executable.path.to_path_buf();
    // A script starts with its bound interpreter, as the owner executor
    // starts it, and the main text of the process is the interpreter.
    let (program, object, mut arguments): (PathBuf, _, Vec<std::ffi::OsString>) = match interpreter
    {
        Some(interpreter) => {
            let path: PathBuf = interpreter.executable.path.to_path_buf();
            let mut arguments: Vec<std::ffi::OsString> = vec![path.clone().into_os_string()];
            arguments.extend(interpreter.arguments.iter().map(Into::into));
            arguments.push(executable_path.clone().into_os_string());
            (path, interpreter.executable.object, arguments)
        }
        None => (
            executable_path.clone(),
            executable.object,
            vec![executable_path.clone().into_os_string()],
        ),
    };
    arguments.extend(query_arguments.iter().map(Into::into));
    let argument_refs: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let environment: Vec<String> = vec![
        format!("HOME={}", home.display()),
        format!("PATH={SYSTEM_PATH}"),
    ];
    let query = ReadQuery {
        program: &program,
        object: &object,
        arguments: &argument_refs,
        environment: &environment,
        directory: home,
        max_output,
        deadline,
    };
    match run_read_query(&query) {
        Ok(output) => Ok((executable_path, output)),
        Err(QueryFailure::Timeout) => Err("query_timeout"),
        Err(QueryFailure::ExecutableChanged) => Err("tool_not_trusted"),
        Err(_) => Err("query_failed"),
    }
}

pub(crate) fn reported_size(
    executable: &ExecutableBinding,
    interpreter: Option<&InterpreterBinding>,
    home: &Path,
    objects: EngineObjects,
) -> Option<Bytes> {
    let (_, output) = run_bound_query(
        executable,
        interpreter,
        home,
        USAGE_DEADLINE,
        (&USAGE_ARGUMENTS, MAX_USAGE_OUTPUT),
    )
    .ok()?;
    if output.code != 0 || output.truncated {
        return None;
    }
    parse_usage(&output.stdout)?
        .into_iter()
        .find(|figure| figure.objects == objects)?
        .size_bytes
}

#[must_use]
/// Runs the usage query of the engine with the first trusted executable of
/// `tool`, with `home` as the home directory and the working directory.
pub fn engine_usage(tool: &EngineTool, home: &Path, principal: Uid) -> EngineUsage {
    let unavailable = |reason: &'static str| EngineUsage::Unavailable { reason };
    let (executable_path, output) =
        match run_trusted_query(tool, home, principal, (&USAGE_ARGUMENTS, MAX_USAGE_OUTPUT)) {
            Ok(result) => result,
            Err(reason) => return unavailable(reason),
        };
    if output.code != 0 {
        return unavailable("engine_not_running");
    }
    if output.truncated {
        return unavailable("output_malformed");
    }
    match parse_usage(&output.stdout) {
        Some(figures) => EngineUsage::Reported {
            executable: executable_path,
            source: ENGINE_FIGURE_SOURCE,
            figures,
        },
        None => unavailable("output_malformed"),
    }
}

/// The figures of the output of `docker system df --format json`: one JSON
/// object on each line, with the text values `Type`, `TotalCount`,
/// `Active`, `Size`, and `Reclaimable`. A line of a type that the report
/// does not know is left out. `None` when a line is not such an object or
/// when no line has a known type.
#[must_use]
pub fn parse_usage(output: &[u8]) -> Option<Vec<EngineFigure>> {
    let text: &str = std::str::from_utf8(output).ok()?;
    let mut figures: Vec<EngineFigure> = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let value: serde_json::Value = serde_json::from_str(line).ok()?;
        let object = value.as_object()?;
        let kind: &str = object.get("Type")?.as_str()?;
        // A line of another type can have another form: it is left out.
        let Some(objects) = EngineObjects::of_type(kind) else {
            continue;
        };
        let size_text: String = object.get("Size")?.as_str()?.to_owned();
        let reclaimable_text: String = object.get("Reclaimable")?.as_str()?.to_owned();
        figures.push(EngineFigure {
            objects,
            total: object.get("TotalCount").and_then(count),
            active: object.get("Active").and_then(count),
            size_bytes: decimal_bytes(&size_text),
            reclaimable_bytes: decimal_bytes(&reclaimable_text),
            size_text,
            reclaimable_text,
        });
    }
    (!figures.is_empty()).then_some(figures)
}

/// A count that the engine writes as a number or as the text of a number.
fn count(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

/// The bytes of a size that the engine writes with a decimal unit, as
/// `2.377GB`, `512B`, or `1.2kB (86%)`: the first part, between spaces, is
/// a decimal number and a unit of `B`, `kB`, `KB`, `MB`, `GB`, `TB`, or
/// `PB`. `None` for another form or a value that does not fit.
#[must_use]
pub fn decimal_bytes(text: &str) -> Option<Bytes> {
    let first: &str = text.split_whitespace().next()?;
    let split: usize = first.find(|character: char| character.is_ascii_alphabetic())?;
    let (number, unit) = first.split_at(split);
    let scale: f64 = match unit {
        "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    let valid: bool = !number.is_empty()
        && number
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && number.bytes().filter(|byte| *byte == b'.').count() <= 1;
    if !valid {
        return None;
    }
    let value: f64 = number.parse::<f64>().ok()? * scale;
    // `u64::MAX` as a float is 2^64; a value at or above it does not fit.
    #[expect(
        clippy::cast_precision_loss,
        reason = "the bound is a comparison of the order of magnitude"
    )]
    let limit: f64 = u64::MAX as f64;
    if !value.is_finite() || value < 0.0 || value >= limit {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the value is finite, not negative, and below the limit of u64"
    )]
    let bytes: u64 = value.round() as u64;
    Some(Bytes::new(bytes))
}
