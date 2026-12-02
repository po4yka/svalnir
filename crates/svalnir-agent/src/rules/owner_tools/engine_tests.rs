//! Tests of the usage report of a container engine. The engine of each
//! test is a shell script that the test writes in a temporary directory,
//! with `/bin/sh` as its declared test interpreter: no test runs `docker`
//! or talks to an engine of the host.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;
use tempfile::TempDir;

use super::engine::{
    DOCKER_LOCATIONS, ENGINE_FIGURE_SOURCE, EngineObjects, EngineTool, EngineUsage, decimal_bytes,
    engine_usage, parse_usage,
};
use crate::rules::fixture::write_owner_script;

/// A recorded output of `docker system df --format json`.
const RECORDED: &str = r#"{"Active":"2","Reclaimable":"2.064GB (86%)","Size":"2.377GB","TotalCount":"5","Type":"Images"}
{"Active":"1","Reclaimable":"0B (0%)","Size":"12.3kB","TotalCount":"3","Type":"Containers"}
{"Active":"1","Reclaimable":"512MB (50%)","Size":"1.024GB","TotalCount":"2","Type":"Local Volumes"}
{"Active":"0","Reclaimable":"4.1GB","Size":"4.1GB","TotalCount":"118","Type":"Build Cache"}
"#;

struct Fixture {
    _directory: TempDir,
    home: PathBuf,
    tools: PathBuf,
    principal: Uid,
}

impl Fixture {
    fn new() -> Self {
        let directory: TempDir = TempDir::new().unwrap();
        let base: PathBuf = fs::canonicalize(directory.path()).unwrap();
        let home: PathBuf = base.join("home");
        let tools: PathBuf = base.join("tools");
        fs::create_dir(&home).unwrap();
        fs::create_dir(&tools).unwrap();
        let principal: Uid = Uid::new(fs::metadata(&home).unwrap().uid());
        Self {
            _directory: directory,
            home,
            tools,
            principal,
        }
    }

    /// The tool of the fake engine `docker` with the body `body`.
    fn tool(&self, body: &str) -> EngineTool {
        let script: PathBuf = write_owner_script(&self.tools, "docker", body).unwrap();
        EngineTool {
            executables: vec![self.tools.join("absent"), script],
            interpreters: vec![(PathBuf::from("/bin/sh"), Vec::new())],
            deadline: Duration::from_secs(5),
        }
    }

    fn usage(&self, tool: &EngineTool) -> EngineUsage {
        engine_usage(tool, &self.home, self.principal)
    }

    fn ran(&self) -> bool {
        self.home.join("ran").exists()
    }
}

fn reason(usage: &EngineUsage) -> &'static str {
    match usage {
        EngineUsage::Unavailable { reason } => reason,
        EngineUsage::Reported { .. } => panic!("a report: {usage:?}"),
    }
}

/// A script body that records its run and its arguments, then prints
/// `output` and exits with `status`.
fn body(output: &str, status: i32) -> String {
    format!("echo \"$@\" > \"$HOME/ran\"\ncat <<'EOF'\n{output}EOF\nexit {status}")
}

#[test]
fn a_recorded_output_gives_the_figures_of_the_engine() {
    let fixture = Fixture::new();
    let tool: EngineTool = fixture.tool(&body(RECORDED, 0));
    let EngineUsage::Reported {
        executable,
        source,
        figures,
    } = fixture.usage(&tool)
    else {
        panic!("no report");
    };
    assert_eq!(executable, fixture.tools.join("docker"));
    assert_eq!(source, ENGINE_FIGURE_SOURCE);
    let objects: Vec<EngineObjects> = figures.iter().map(|figure| figure.objects).collect();
    assert_eq!(
        objects,
        [
            EngineObjects::Images,
            EngineObjects::Containers,
            EngineObjects::Volumes,
            EngineObjects::BuildCache
        ]
    );
    assert_eq!(figures[0].total, Some(5));
    assert_eq!(figures[0].active, Some(2));
    assert_eq!(figures[0].size_bytes, Some(Bytes::new(2_377_000_000)));
    assert_eq!(
        figures[0].reclaimable_bytes,
        Some(Bytes::new(2_064_000_000))
    );
    assert_eq!(figures[0].reclaimable_text, "2.064GB (86%)");
    assert_eq!(figures[3].total, Some(118));
    assert_eq!(figures[3].size_bytes, Some(Bytes::new(4_100_000_000)));
    // The command is the fixed read query, in the home directory.
    let arguments: String = fs::read_to_string(fixture.home.join("ran")).unwrap();
    assert_eq!(arguments.trim(), "system df --format json");
}

#[test]
fn a_stopped_engine_a_timeout_and_a_malformed_output_are_unavailable() {
    let fixture = Fixture::new();
    // The engine does not run: the tool ends with the status 1.
    let tool: EngineTool = fixture.tool(&body("", 1));
    assert_eq!(reason(&fixture.usage(&tool)), "engine_not_running");
    // The query passes its deadline.
    let mut tool: EngineTool = fixture.tool("sleep 5");
    tool.deadline = Duration::from_millis(300);
    assert_eq!(reason(&fixture.usage(&tool)), "query_timeout");
    // Output that is not the JSON lines of the query.
    for output in [
        "Cannot read the engine\n",
        "{\"Type\":\"Images\"}\n",
        "{\"Type\":\"Other\",\"Size\":\"1B\",\"Reclaimable\":\"0B\"}\n",
        "[1, 2]\n",
        "",
    ] {
        let tool: EngineTool = fixture.tool(&body(output, 0));
        assert_eq!(
            reason(&fixture.usage(&tool)),
            "output_malformed",
            "{output:?}"
        );
    }
}

#[test]
fn an_executable_that_fails_the_trust_rule_runs_no_command() {
    let fixture = Fixture::new();
    // No file at any location.
    let tool = EngineTool {
        executables: vec![fixture.tools.join("absent")],
        interpreters: Vec::new(),
        deadline: Duration::from_secs(5),
    };
    assert_eq!(reason(&fixture.usage(&tool)), "tool_not_installed");
    // A file that the group can change.
    let tool: EngineTool = fixture.tool(&body(RECORDED, 0));
    let script: PathBuf = fixture.tools.join("docker");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(reason(&fixture.usage(&tool)), "tool_not_trusted");
    assert!(!fixture.ran());
    // A script whose interpreter is not declared: a released build
    // declares none.
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let released = EngineTool {
        interpreters: Vec::new(),
        ..tool
    };
    assert_eq!(reason(&fixture.usage(&released)), "tool_not_trusted");
    assert!(!fixture.ran());
}

#[test]
fn the_locations_of_a_released_build_are_fixed_and_have_no_interpreter() {
    let tool: EngineTool = EngineTool::of_host(Path::new("/Users/test"));
    assert_eq!(tool.interpreters.len(), 0);
    assert_eq!(tool.executables.len(), DOCKER_LOCATIONS.len());
    assert_eq!(
        tool.executables[2],
        PathBuf::from("/Users/test/.docker/bin/docker")
    );
    assert!(tool.deadline <= Duration::from_secs(5));
}

#[test]
fn the_sizes_of_the_engine_are_decimal() {
    assert_eq!(decimal_bytes("0B"), Some(Bytes::new(0)));
    assert_eq!(decimal_bytes("512B"), Some(Bytes::new(512)));
    assert_eq!(decimal_bytes("12.3kB"), Some(Bytes::new(12_300)));
    assert_eq!(decimal_bytes("1.5MB (40%)"), Some(Bytes::new(1_500_000)));
    assert_eq!(decimal_bytes("2TB"), Some(Bytes::new(2_000_000_000_000)));
    for text in [
        "",
        "GB",
        "1.2.3GB",
        "-1GB",
        "1GiB",
        "1e3GB",
        "99999999999PB",
        "N/A",
    ] {
        assert_eq!(decimal_bytes(text), None, "{text:?}");
    }
    // A line of an unknown type is left out when another line is known.
    let figures = parse_usage(
        b"{\"Type\":\"Other\",\"Size\":\"1B\",\"Reclaimable\":\"0B\"}\n{\"Type\":\"Images\",\"Size\":\"1B\",\"Reclaimable\":\"0B\",\"TotalCount\":3,\"Active\":\"x\"}\n",
    )
    .unwrap();
    assert_eq!(figures.len(), 1);
    assert_eq!(figures[0].total, Some(3));
    assert_eq!(figures[0].active, None);
}

#[test]
fn the_query_has_a_fixed_environment_and_a_bounded_output() {
    let fixture = Fixture::new();
    // The environment has `HOME` and `PATH` only, and the working
    // directory is the home directory. Much output on the standard error
    // does not block the query.
    let tool: EngineTool = fixture.tool(&format!(
        "env | sort > \"$HOME/env\"\npwd > \"$HOME/pwd\"\nhead -c 200000 /dev/zero >&2\n{}",
        body(RECORDED, 0)
    ));
    assert!(matches!(fixture.usage(&tool), EngineUsage::Reported { .. }));
    let environment: String = fs::read_to_string(fixture.home.join("env")).unwrap();
    let names: Vec<&str> = environment
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .filter(|name| *name != "PWD" && *name != "SHLVL" && *name != "_" && *name != "OLDPWD")
        .collect();
    assert_eq!(names, ["HOME", "PATH"]);
    assert_eq!(
        fs::read_to_string(fixture.home.join("pwd")).unwrap().trim(),
        fixture.home.to_str().unwrap()
    );
    // An output larger than the bound is cut, so it is not a report.
    let tool: EngineTool = fixture.tool("head -c 100000 /dev/zero | tr '\\0' 'x'");
    assert_eq!(reason(&fixture.usage(&tool)), "output_malformed");
    // A process that ends with a signal gives no report.
    let tool: EngineTool = fixture.tool("kill -9 $$");
    assert_eq!(reason(&fixture.usage(&tool)), "query_failed");
}
