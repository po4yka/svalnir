//! Tests of `disk` and of the MCP server of `svalnir mcp`.
//!
//! `disk` reads the volume of a temporary home directory of the host. The
//! server reads a scripted stdin. The round trip of a plan uses the
//! fixture of `evict_tests`: a `DerivedData` root below a temporary home
//! directory, and a rule lifecycle state that only a test build can give.
//! A removal is only below the temporary directory.

use std::io::Cursor;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::environment;

struct Outcome {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn run(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new(format!(
        "request_mcp_{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
    .unwrap();
    let status = run_in(
        std::iter::once("svalnir").chain(arguments.iter().copied()),
        request_id,
        environment,
        &mut stdout,
        &mut stderr,
    );
    Outcome {
        status,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

// `disk`

#[test]
fn disk_reports_the_volume_of_the_home_directory_in_text_and_json() {
    let (environment, _directory) = environment();
    let text = run(&environment, &["disk"]);
    assert!(
        matches!(text.status, ExitStatus::Success | ExitStatus::Partial),
        "{}",
        text.stderr
    );
    assert!(
        text.stdout.contains("Disk (volume of the home directory"),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("Available"), "{}", text.stdout);
    let json = run(&environment, &["disk", "--format", "json"]);
    let envelope: Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(envelope["kind"], "snapshot");
    let result = &envelope["result"];
    assert_eq!(result["disk"]["selector"], "home");
    assert!(result["disk"]["available"].is_object(), "{result}");
    assert!(result["threshold"].is_null());
    assert!(result["below_threshold"].is_null());
}

#[test]
fn disk_warns_only_below_the_threshold() {
    let (environment, _directory) = environment();
    // Each volume has more than one byte available: no output.
    let quiet = run(&environment, &["disk", "--warn-below", "1B"]);
    assert_eq!(quiet.status, ExitStatus::Success);
    assert_eq!(quiet.stdout, "");
    assert_eq!(quiet.stderr, "");
    // No volume has 8000000 TiB available: one warning line.
    let loud = run(&environment, &["disk", "--warn-below", "8000000TiB"]);
    assert_eq!(loud.status, ExitStatus::Success);
    assert_eq!(loud.stdout.lines().count(), 1, "{}", loud.stdout);
    assert!(
        loud.stdout.starts_with("Warning: only ") && loud.stdout.contains("below 7.6 EiB"),
        "{}",
        loud.stdout
    );
    // A machine format always has the report.
    let json = run(
        &environment,
        &["disk", "--warn-below", "1B", "--format", "json"],
    );
    let envelope: Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(envelope["result"]["below_threshold"], false);
    assert_eq!(envelope["result"]["threshold"], "1");
}

#[test]
fn an_error_of_the_warning_mode_goes_to_stderr_with_exit_status_zero() {
    let (mut environment, _directory) = environment();
    // A decimal unit is not in the grammar of a size.
    let size = run(&environment, &["disk", "--warn-below", "20GB"]);
    assert_eq!(size.status, ExitStatus::Success);
    assert_eq!(size.stdout, "");
    assert!(
        size.stderr.starts_with("error: the value `20GB`"),
        "{}",
        size.stderr
    );
    let json = run(
        &environment,
        &["disk", "--warn-below", "20GB", "--format", "json"],
    );
    assert_eq!(json.status, ExitStatus::Success);
    assert_eq!(json.stdout, "");
    // With no home directory, the mode also ends with status 0; without
    // the mode, the error has its exit status.
    environment.home = None;
    let no_home = run(&environment, &["disk", "--warn-below", "20GiB"]);
    assert_eq!(no_home.status, ExitStatus::Success);
    assert_eq!(no_home.stdout, "");
    assert!(
        no_home.stderr.contains("`HOME` is not set"),
        "{}",
        no_home.stderr
    );
    let plain = run(&environment, &["disk", "--format", "json"]);
    assert_eq!(plain.status, ExitStatus::Unavailable);
    let envelope: Value = serde_json::from_str(&plain.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "home_not_set");
}

// The MCP server

struct Session {
    status: ExitStatus,
    responses: Vec<Value>,
    stderr: String,
}

fn serve_bytes(environment: &Environment, input: Vec<u8>) -> Session {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let status = crate::mcp::serve(
        environment,
        Box::new(Cursor::new(input)),
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    let stdout = String::from_utf8(stdout).unwrap();
    // Each line of stdout is one JSON-RPC response, and nothing else.
    let responses: Vec<Value> = stdout
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("not JSON ({error}): {line}"));
            assert_eq!(value["jsonrpc"], "2.0", "{line}");
            assert!(
                value.get("result").is_some() != value.get("error").is_some(),
                "{line}"
            );
            value
        })
        .collect();
    assert!(stdout.is_empty() || stdout.ends_with('\n'));
    Session {
        status,
        responses,
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

fn serve(environment: &Environment, messages: &[Value]) -> Session {
    let mut input: Vec<u8> = Vec::new();
    for message in messages {
        input.extend(serde_json::to_vec(message).unwrap());
        input.push(b'\n');
    }
    serve_bytes(environment, input)
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    }})
}

fn initialized() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
}

fn call(id: u64, name: &str, arguments: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": name,
        "arguments": arguments,
    }})
}

/// The response with the identity `id`.
fn response(session: &Session, id: u64) -> &Value {
    session
        .responses
        .iter()
        .find(|response| response["id"] == id)
        .unwrap_or_else(|| panic!("no response {id}: {:?}", session.responses))
}

#[test]
fn the_handshake_lists_each_tool_with_a_closed_schema() {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[
            initialize(),
            initialized(),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ],
    );
    assert_eq!(session.status, ExitStatus::Success);
    // The notification has no response.
    assert_eq!(session.responses.len(), 3, "{:?}", session.responses);
    let init = &response(&session, 0)["result"];
    assert_eq!(init["protocolVersion"], "2025-06-18");
    assert_eq!(init["serverInfo"]["name"], "svalnir");
    assert!(init["capabilities"]["tools"].is_object());
    assert!(
        init["instructions"]
            .as_str()
            .unwrap()
            .contains("cannot verify the approval")
    );
    let tools = response(&session, 1)["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "disk",
            "scan",
            "report",
            "duplicates",
            "inspect",
            "plan",
            "show",
            "apply",
            "operations"
        ]
    );
    for tool in tools {
        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object", "{tool}");
        assert_eq!(schema["additionalProperties"], false, "{tool}");
        for required in schema["required"].as_array().unwrap() {
            assert!(
                schema["properties"][required.as_str().unwrap()].is_object(),
                "{tool}"
            );
        }
        assert!(tool["description"].as_str().unwrap().len() > 40, "{tool}");
    }
    let apply = tools.iter().find(|tool| tool["name"] == "apply").unwrap();
    assert_eq!(
        apply["inputSchema"]["required"],
        json!(["plan_id", "digest"])
    );
    assert_eq!(apply["annotations"]["destructiveHint"], true);
    assert_eq!(apply["annotations"]["idempotentHint"], false);
    let annotation = |name: &str, hint: &str| {
        tools.iter().find(|tool| tool["name"] == name).unwrap()["annotations"][hint].clone()
    };
    assert_eq!(annotation("scan", "readOnlyHint"), false);
    assert_eq!(annotation("plan", "idempotentHint"), false);
    assert_eq!(annotation("disk", "readOnlyHint"), true);
    let description = apply["description"].as_str().unwrap();
    assert!(description.contains("the user approved this plan"));
    assert!(description.contains("cannot verify that approval"));
    assert!(description.contains("agent_not_running"));
    let plan = tools.iter().find(|tool| tool["name"] == "plan").unwrap();
    assert_eq!(
        plan["inputSchema"]["properties"]["mode"]["enum"],
        json!(["evict", "trash"])
    );
    assert!(
        plan["description"]
            .as_str()
            .unwrap()
            .contains("ask the user to approve it")
    );
    assert_eq!(response(&session, 2)["result"], json!({}));
    // An unknown requested version gets the newest version with the
    // handshake.
    let other = serve(
        &environment,
        &[
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2024-01-01"}}),
        ],
    );
    assert_eq!(
        response(&other, 0)["result"]["protocolVersion"],
        "2025-11-25"
    );
}

#[test]
fn a_modern_request_has_its_version_in_meta() {
    let (environment, _directory) = environment();
    let meta = |version: &str| json!({"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {}});
    let session = serve(
        &environment,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta("2026-07-28")}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": meta("2026-07-28")}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": meta("1900-01-01")}}),
            // No version and no handshake.
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
            // No client capabilities, and `ping`, which the revision does not have.
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "ping", "params": {"_meta": meta("2026-07-28")}}),
        ],
    );
    assert_eq!(response(&session, 5)["error"]["code"], -32_602);
    assert_eq!(response(&session, 6)["error"]["code"], -32_601);
    let discover = &response(&session, 1)["result"];
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(
        discover["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "svalnir"
    );
    let list = &response(&session, 2)["result"];
    assert_eq!(list["resultType"], "complete");
    assert_eq!(list["tools"].as_array().unwrap().len(), 9);
    for (id, requested) in [(3, json!("1900-01-01")), (4, Value::Null)] {
        let error = &response(&session, id)["error"];
        assert_eq!(error["code"], -32_022, "{error}");
        assert_eq!(error["data"]["requested"], requested);
        assert_eq!(error["data"]["supported"][0], "2026-07-28");
    }
}

#[test]
fn a_message_that_is_not_a_valid_request_gets_the_error_of_the_specification() {
    let (environment, _directory) = environment();
    let mut input: Vec<u8> = Vec::new();
    let mut line = |value: &[u8]| {
        input.extend_from_slice(value);
        input.push(b'\n');
    };
    line(&serde_json::to_vec(&initialize()).unwrap());
    line(b"{not json");
    line(b"[]");
    line(br#"{"jsonrpc": "2.0", "id": 5, "method": "resources/list"}"#);
    line(br#"{"jsonrpc": "2.0", "method": "notifications/unknown"}"#);
    line(br#"{"jsonrpc": "1.0", "id": 6, "method": "ping"}"#);
    line(br#"{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rm"}}"#);
    line(br#"{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "disk", "arguments": {"path": "/"}}}"#);
    // A line longer than the limit, then a request that is answered.
    let mut long: Vec<u8> =
        br#"{"jsonrpc": "2.0", "id": 9, "method": "ping", "params": {"x": ""#.to_vec();
    long.resize(crate::mcp::MAX_LINE_BYTES + 10, b'a');
    long.extend_from_slice(br#""}}"#);
    line(&long);
    line(br#"{"jsonrpc": "2.0", "id": 10, "method": "ping"}"#);
    line(b"");
    let session = serve_bytes(&environment, input);
    assert_eq!(session.status, ExitStatus::Success);
    let codes: Vec<(Value, Value)> = session
        .responses
        .iter()
        .skip(1)
        .map(|response| (response["id"].clone(), response["error"]["code"].clone()))
        .collect();
    assert_eq!(
        codes,
        [
            (Value::Null, json!(-32_700)),
            (Value::Null, json!(-32_600)),
            (json!(5), json!(-32_601)),
            (json!(6), json!(-32_600)),
            (json!(7), json!(-32_602)),
            // An unknown argument is an error of the tool.
            (json!(8), Value::Null),
            (Value::Null, json!(-32_600)),
            (json!(10), Value::Null),
        ]
    );
    let unknown_argument = &response(&session, 8)["result"];
    assert_eq!(unknown_argument["isError"], true);
    assert!(
        unknown_argument["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("has no argument `path`")
    );
    assert!(session.stderr.contains("longer than"), "{}", session.stderr);
}

#[test]
fn the_plan_tool_cannot_give_the_consent_to_a_clear_rule() {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[
            initialize(),
            initialized(),
            call(
                2,
                "plan",
                &json!({"mode": "evict", "rule": "cargo.registry-cache", "include_clear": true}),
            ),
        ],
    );
    let result = &response(&session, 2)["result"];
    assert_eq!(result["isError"], true, "{result}");
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("has no argument `include_clear`"),
        "{result}"
    );
}

/// The text of the tool error of a `plan` call with `arguments`.
fn plan_tool_error(arguments: &Value) -> String {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[initialize(), initialized(), call(2, "plan", arguments)],
    );
    let result = &response(&session, 2)["result"];
    assert_eq!(result["isError"], true, "{result}");
    // A tool error of the arguments has no envelope: no command ran.
    assert!(
        result["structuredContent"]["response"].is_null(),
        "{result}"
    );
    result["content"][0]["text"].as_str().unwrap().to_owned()
}

#[test]
fn the_worktree_argument_of_the_plan_tool_has_one_valid_form() {
    const RULE: &str = "git.linked-worktree";
    let path: &str = "/tmp/never-read/feature";
    for other in [
        json!({"scan": "scan-1"}),
        json!({"entries": ["/tmp/a"]}),
        json!({"profile": "developer"}),
        json!({"roots": ["/tmp/a"]}),
        json!({"no_mise": true}),
        json!({"include_active": true}),
        json!({"allow_unmarked": true}),
        json!({"min_size": "1MiB"}),
    ] {
        let mut arguments = json!({"mode": "trash", "rule": RULE, "worktree": path});
        arguments
            .as_object_mut()
            .unwrap()
            .extend(other.as_object().unwrap().clone());
        let text = plan_tool_error(&arguments);
        assert!(text.contains("`worktree` takes no"), "{other}: {text}");
    }
    // Another mode or another rule.
    for arguments in [
        json!({"mode": "evict", "rule": RULE, "worktree": path}),
        json!({"mode": "trash", "rule": "project.dependency-directory", "worktree": path}),
        json!({"mode": "trash", "worktree": path}),
    ] {
        let text = plan_tool_error(&arguments);
        assert!(text.contains("`worktree` is valid only with"), "{text}");
    }
    // The rule in the mode `trash` needs the path, and the path is absolute.
    let text = plan_tool_error(&json!({"mode": "trash", "rule": RULE}));
    assert!(text.contains("needs `worktree`"), "{text}");
    let text = plan_tool_error(&json!({"mode": "trash", "rule": RULE, "worktree": "feature"}));
    assert!(text.contains("absolute path"), "{text}");
    // The tool has no option for a worktree with work.
    let text = plan_tool_error(
        &json!({"mode": "trash", "rule": RULE, "worktree": path, "with_work": true}),
    );
    assert!(text.contains("has no argument `with_work`"), "{text}");
}

#[test]
fn the_plan_tool_makes_no_duplicate_plan() {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[
            initialize(),
            initialized(),
            call(
                2,
                "plan",
                &json!({"mode": "trash", "duplicates": "dup-1", "entries": ["/tmp/a"]}),
            ),
        ],
    );
    let result = &response(&session, 2)["result"];
    assert_eq!(result["isError"], true, "{result}");
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("has no argument `duplicates`"),
        "{result}"
    );
}

#[test]
fn the_duplicates_tool_finds_the_groups_and_refuses_a_mixed_request() {
    let (environment, directory) = environment();
    let root: PathBuf = std::fs::canonicalize(directory.path())
        .unwrap()
        .join("copies");
    std::fs::create_dir_all(&root).unwrap();
    for name in ["one.bin", "two.bin"] {
        std::fs::write(root.join(name), vec![7_u8; 4096]).unwrap();
    }
    let session = serve(
        &environment,
        &[
            initialize(),
            initialized(),
            call(
                2,
                "duplicates",
                &json!({"path": root.to_str().unwrap(), "min_size": "1KiB"}),
            ),
            call(
                3,
                "duplicates",
                &json!({"path": root.to_str().unwrap(), "result_id": "dup-1"}),
            ),
            call(
                4,
                "duplicates",
                &json!({"result_id": "dup-1", "save": true}),
            ),
        ],
    );
    let found = &response(&session, 2)["result"];
    assert_eq!(found["isError"], false, "{found}");
    let groups = &found["structuredContent"]["response"]["result"]["groups"];
    assert_eq!(groups.as_array().unwrap().len(), 1, "{found}");
    assert_eq!(groups[0]["members"].as_array().unwrap().len(), 2);
    for id in [3, 4] {
        let refused = &response(&session, id)["result"];
        assert_eq!(refused["isError"], true, "{refused}");
    }
    // Both copies stay: the tool moves nothing.
    assert!(root.join("one.bin").exists() && root.join("two.bin").exists());
}

#[test]
fn the_inspect_tool_gives_the_summary_of_each_rule_with_all() {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[
            initialize(),
            call(1, "inspect", &json!({"all": true})),
            call(
                2,
                "inspect",
                &json!({"all": true, "rule": "go.build-cache"}),
            ),
            call(3, "inspect", &json!({})),
        ],
    );
    let summary = &response(&session, 1)["result"];
    assert_eq!(summary["isError"], false, "{summary}");
    let result = &summary["structuredContent"]["response"]["result"];
    assert_eq!(result["all"], true, "{result}");
    assert_ne!(result["rows"].as_array().unwrap().len(), 0);
    for id in [2, 3] {
        assert_eq!(response(&session, id)["result"]["isError"], true, "{id}");
    }
}

#[test]
fn the_disk_tool_has_the_result_of_the_command() {
    let (environment, _directory) = environment();
    let session = serve(
        &environment,
        &[
            initialize(),
            call(1, "disk", &json!({})),
            call(2, "disk", &json!({"warn_below": "1B"})),
            call(3, "disk", &json!({"warn_below": "20GB"})),
            call(4, "plan", &json!({"mode": "permanent"})),
            call(5, "scan", &json!({"path": "relative/dir"})),
            call(6, "scan", &json!({"path": "/", "max_duration": "0s"})),
            call(7, "scan", &json!({"path": "/", "max_duration": "soon"})),
        ],
    );
    let plain = &response(&session, 1)["result"];
    assert_eq!(plain["isError"], false, "{plain}");
    let structured = &plain["structuredContent"];
    assert_eq!(structured["response"]["result"]["disk"]["selector"], "home");
    // The text block is the serialized structured content.
    let text: Value = serde_json::from_str(plain["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(&text, structured);
    let threshold = &response(&session, 2)["result"]["structuredContent"];
    assert_eq!(threshold["response"]["result"]["below_threshold"], false);
    for id in [3, 4, 5, 6, 7] {
        assert_eq!(response(&session, id)["result"]["isError"], true);
    }
}

#[cfg(debug_assertions)]
mod round_trip {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use serde_json::{Value, json};
    use svalnir_agent::journal::{CoordinatorLock, CoordinatorRole};
    use svalnir_agent::rules::fixture::{
        FixtureEnvironment, derived_data_root, manual_action_validated, write_project,
        write_workspace,
    };

    use super::{call, initialize, response, run, serve};
    use crate::environment::Environment;
    use crate::output::ExitStatus;
    use crate::seams::TestEnvironment;
    use crate::test_support::{TempDirectory, environment};

    const RULE: &str = "xcode.inactive-derived-data";
    const UNITS: [&str; 3] = [
        "Build/Intermediates.noindex",
        "Build/Products",
        "Index.noindex",
    ];

    fn world() -> (Environment, TempDirectory, PathBuf) {
        world_with("schema_version = 1\n")
    }

    /// The fixture with the configuration `text` in effect.
    fn world_with(text: &str) -> (Environment, TempDirectory, PathBuf) {
        let (mut environment, directory) = environment();
        let evidence = FixtureEnvironment::days_later(30);
        environment.seams.test.rule_lifecycle = Some(manual_action_validated());
        environment.seams.test.discovery_environment = Some(TestEnvironment(Arc::new(evidence)));
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        let root: PathBuf = derived_data_root(&home);
        std::fs::create_dir_all(&root).unwrap();
        let workspace: PathBuf = write_workspace(&directory.path().join("src"), "App").unwrap();
        let project: PathBuf =
            write_project(&root, "App-abcdefghijklmnopqrstuvwxyzab", &workspace).unwrap();
        let config: PathBuf = directory.path().join("config.toml");
        std::fs::write(&config, text).unwrap();
        let activated = run(
            &environment,
            &[
                "config",
                "apply",
                "--config",
                config.to_str().unwrap(),
                "--expected-revision",
                "none",
                "--format",
                "json",
            ],
        );
        assert_eq!(
            activated.status,
            ExitStatus::Success,
            "{}",
            activated.stdout
        );
        (environment, directory, project)
    }

    fn remaining(project: &Path) -> usize {
        UNITS
            .iter()
            .filter(|unit| project.join(unit).exists())
            .count()
    }

    /// The apply tool with no agent, and with a holder of the lock that
    /// serves no request.
    fn queue_only(
        environment: &Environment,
        base: &Path,
        plan_id: &str,
        digest: &str,
        project: &Path,
    ) {
        // With no agent, the server is not a transient coordinator.
        let alone = serve(
            environment,
            &[
                initialize(),
                call(1, "apply", &json!({"plan_id": plan_id, "digest": digest})),
            ],
        );
        let refused = &response(&alone, 1)["result"];
        assert_eq!(refused["isError"], true, "{refused}");
        assert_eq!(
            refused["structuredContent"]["response"]["error"]["code"],
            "agent_not_running"
        );
        assert_eq!(remaining(project), 3);

        // A holder of the lock in place of an agent, which serves no
        // request: the request goes to the queue, and the wait ends.
        let journal: PathBuf = base.join("state/operations.sqlite");
        let lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap();
        let queued = serve(
            environment,
            &[
                initialize(),
                call(
                    1,
                    "apply",
                    &json!({"plan_id": plan_id, "digest": digest, "timeout": "1s"}),
                ),
            ],
        );
        let waited = &response(&queued, 1)["result"]["structuredContent"];
        assert_eq!(
            waited["response"]["result"]["wait"], "timed_out",
            "{waited}"
        );
        assert_eq!(
            waited["response"]["result"]["executor"],
            "queued_for_coordinator"
        );
        assert_eq!(remaining(project), 3);
        drop(lock);
    }

    #[test]
    fn the_switch_is_read_from_the_revision_in_effect_and_not_from_a_proposal() {
        // The revision in effect permits changes; a proposal that is not
        // activated says `false` and has no effect.
        let (environment, directory, project) = world();
        std::fs::write(
            directory.path().join("state/config.toml"),
            "schema_version = 1\n\n[coding_agents]\nallow_changes = false\n",
        )
        .unwrap();
        let session = serve(
            &environment,
            &[
                initialize(),
                call(1, "plan", &json!({"mode": "evict", "rule": RULE})),
            ],
        );
        let approval = &response(&session, 1)["result"]["structuredContent"]["approval"];
        let plan_id: &str = approval["plan_id"].as_str().unwrap();
        let digest: &str = approval["digest"].as_str().unwrap();
        let applied = serve(
            &environment,
            &[
                initialize(),
                call(1, "apply", &json!({"plan_id": plan_id, "digest": digest})),
            ],
        );
        // The switch let the request through; with no agent, the next
        // check refuses it.
        let error = &response(&applied, 1)["result"]["structuredContent"]["response"]["error"];
        assert_eq!(error["code"], "agent_not_running", "{error}");
        assert_eq!(remaining(&project), 3);
    }

    #[test]
    fn the_switch_off_refuses_each_apply_of_a_coding_agent_before_a_request() {
        use svalnir_agent::journal::{JournalOptions, OperationJournal};

        let (environment, directory, project) =
            world_with("schema_version = 1\n\n[coding_agents]\nallow_changes = false\n");
        // The read-only tools and `plan` continue to work.
        let planned = serve(
            &environment,
            &[
                initialize(),
                call(1, "inspect", &json!({"rule": "go.build-cache"})),
                call(2, "plan", &json!({"mode": "evict", "rule": RULE})),
            ],
        );
        let inspected = &response(&planned, 1)["result"];
        assert_eq!(inspected["isError"], false, "{inspected}");
        let plan = &response(&planned, 2)["result"];
        assert_eq!(plan["isError"], false, "{plan}");
        let plan_id: &str = plan["structuredContent"]["approval"]["plan_id"]
            .as_str()
            .unwrap();
        let digest: &str = plan["structuredContent"]["approval"]["digest"]
            .as_str()
            .unwrap();

        // An agent holds the lock and serves the queue: a request that
        // reached the queue would be claimed.
        let path: PathBuf = directory.path().join("state/operations.sqlite");
        let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent).unwrap();
        let mut journal = OperationJournal::open(&path, &JournalOptions::default()).unwrap();
        let epoch = svalnir_core::id::ExecutorEpochId::new("epoch_test_agent").unwrap();
        journal
            .begin_coordination(
                &lock,
                &epoch,
                svalnir_core::time::WallTime::from_unix(1_000_000_000, 0).unwrap(),
            )
            .unwrap();
        let applied = serve(
            &environment,
            &[
                initialize(),
                call(
                    1,
                    "apply",
                    &json!({"plan_id": plan_id, "digest": digest, "timeout": "1s"}),
                ),
            ],
        );
        let refused = &response(&applied, 1)["result"];
        assert_eq!(refused["isError"], true, "{refused}");
        let error = &refused["structuredContent"]["response"]["error"];
        assert_eq!(error["code"], "coding_agent_changes_disabled", "{error}");
        assert_eq!(refused["structuredContent"]["exit_status"], 3);
        assert!(journal.claim_next_request(&epoch).unwrap().is_none());
        assert_eq!(remaining(&project), 3);
        drop(journal);
        drop(lock);

        // The command line refuses in the same way with no agent, and the
        // configuration in effect shows the key.
        let direct = run(
            &environment,
            &[
                "clean",
                "apply",
                "--plan",
                plan_id,
                "--digest",
                digest,
                "--yes",
                "--coding-agent",
                "--format",
                "json",
            ],
        );
        assert_eq!(direct.status, ExitStatus::Unavailable, "{}", direct.stdout);
        let envelope: Value = serde_json::from_str(&direct.stdout).unwrap();
        assert_eq!(envelope["error"]["code"], "coding_agent_changes_disabled");
        assert_eq!(remaining(&project), 3);
        let shown = run(
            &environment,
            &["config", "show", "--effective", "--format", "json"],
        );
        let shown: Value = serde_json::from_str(&shown.stdout).unwrap();
        assert_eq!(shown["result"]["coding_agents"]["allow_changes"], false);

        // The user in a terminal applies the plan.
        let done = run(
            &environment,
            &[
                "clean", "apply", "--plan", plan_id, "--yes", "--format", "json",
            ],
        );
        assert_eq!(done.status, ExitStatus::Success, "{}", done.stdout);
        assert_eq!(remaining(&project), 0);
    }

    /// An `initialize` request with the client name `name`.
    fn initialize_as(name: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": name, "version": "1"},
        }})
    }

    #[test]
    fn an_apply_of_the_server_is_a_request_of_a_coding_agent_with_its_declared_name() {
        use svalnir_agent::journal::{JournalOptions, OperationJournal};
        use svalnir_core::action::ClientRole;

        let (environment, directory, project) = world();
        let planned = serve(
            &environment,
            &[
                initialize(),
                call(1, "plan", &json!({"mode": "evict", "rule": RULE})),
            ],
        );
        let plan = &response(&planned, 1)["result"]["structuredContent"]["approval"];
        let plan_id: String = plan["plan_id"].as_str().unwrap().to_owned();
        let digest: String = plan["digest"].as_str().unwrap().to_owned();

        // An agent holds the lock and reads the queue; it serves no
        // request, so each apply waits to its end and the plan stays.
        let path: PathBuf = directory.path().join("state/operations.sqlite");
        let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent).unwrap();
        let mut journal = OperationJournal::open(&path, &JournalOptions::default()).unwrap();
        let epoch = svalnir_core::id::ExecutorEpochId::new("epoch_test_agent").unwrap();
        journal
            .begin_coordination(
                &lock,
                &epoch,
                svalnir_core::time::WallTime::from_unix(1_000_000_000, 0).unwrap(),
            )
            .unwrap();
        let apply = call(
            1,
            "apply",
            &json!({"plan_id": plan_id, "digest": digest, "timeout": "1s"}),
        );
        let mut principal_of = |name: Value| {
            let session = serve(&environment, &[initialize_as(&name), apply.clone()]);
            let waited = &response(&session, 1)["result"]["structuredContent"];
            assert_eq!(
                waited["response"]["result"]["wait"], "timed_out",
                "{waited}"
            );
            let claimed = journal.claim_next_request(&epoch).unwrap().unwrap();
            (claimed.request.principal, session.stderr)
        };

        let (principal, _) = principal_of(json!("claude-code"));
        assert_eq!(principal.role, ClientRole::CodingAgent);
        assert_eq!(
            principal
                .client_name
                .as_ref()
                .map(svalnir_core::action::ClientName::as_str),
            Some("claude-code")
        );
        // An overlong name is cut to its first 64 characters.
        let (principal, log) = principal_of(json!("ü".repeat(100)));
        assert_eq!(
            principal
                .client_name
                .as_ref()
                .map(|name| name.as_str().to_owned()),
            Some("ü".repeat(64))
        );
        assert!(log.contains("more than 64 characters"), "{log}");
        // A name with a character that is not printable, and a value that
        // is not a string, give no name, and the role stays.
        for name in [
            json!("agent\u{202e}txt.exe"),
            json!("a\nb"),
            json!("   "),
            json!(7),
        ] {
            let (principal, log) = principal_of(name);
            assert_eq!(principal.role, ClientRole::CodingAgent);
            assert_eq!(principal.client_name, None);
            assert!(
                log.contains("is not recorded") || log.contains("not a string"),
                "{log}"
            );
        }
        assert_eq!(remaining(&project), 3);
    }

    #[test]
    fn the_history_shows_and_filters_the_origin_of_an_operation() {
        let (environment, _directory, project) = world();
        let planned = run(
            &environment,
            &[
                "clean", "plan", "--mode", "evict", "--rule", RULE, "--format", "json",
            ],
        );
        assert_eq!(planned.status, ExitStatus::Success, "{}", planned.stdout);
        let envelope: Value = serde_json::from_str(&planned.stdout).unwrap();
        let plan = &envelope["result"]["explanation"]["plan"];
        let plan_id: String = plan["plan_id"].as_str().unwrap().to_owned();
        let digest: String = plan["digest"].as_str().unwrap().to_owned();

        // A name that is not printable is refused, and nothing changes.
        let refused = run(
            &environment,
            &[
                "clean",
                "apply",
                "--plan",
                &plan_id,
                "--digest",
                &digest,
                "--yes",
                "--coding-agent",
                "--client-name",
                "a\u{1b}[2J",
                "--format",
                "json",
            ],
        );
        assert_eq!(refused.status, ExitStatus::Usage, "{}", refused.stdout);
        let envelope: Value = serde_json::from_str(&refused.stdout).unwrap();
        assert_eq!(envelope["error"]["code"], "invalid_client_name");
        assert_eq!(remaining(&project), 3);

        // With no agent, the command line is the transient coordinator of
        // the request of the coding agent.
        let applied = run(
            &environment,
            &[
                "clean",
                "apply",
                "--plan",
                &plan_id,
                "--digest",
                &digest,
                "--yes",
                "--coding-agent",
                "--client-name",
                "claude-code",
                "--format",
                "json",
            ],
        );
        assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
        assert_eq!(remaining(&project), 0);
        let envelope: Value = serde_json::from_str(&applied.stdout).unwrap();
        let operation_id: String = envelope["result"]["operation"]["operation_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let shown = run(
            &environment,
            &[
                "operations",
                "show",
                "--operation",
                &operation_id,
                "--format",
                "json",
            ],
        );
        let envelope: Value = serde_json::from_str(&shown.stdout).unwrap();
        let origin = &envelope["result"]["operation"]["origin"];
        assert_eq!(origin["role"], "coding_agent", "{envelope}");
        assert_eq!(origin["client_name"], "claude-code");
        let text = run(
            &environment,
            &["operations", "show", "--operation", &operation_id],
        );
        assert!(
            text.stdout
                .contains("Origin: coding agent (declared name \"claude-code\""),
            "{}",
            text.stdout
        );

        let history = |origin: &str| -> Value {
            let listed = run(
                &environment,
                &["history", "--origin", origin, "--format", "json"],
            );
            assert_eq!(listed.status, ExitStatus::Success, "{}", listed.stdout);
            serde_json::from_str(&listed.stdout).unwrap()
        };
        let coding = history("coding_agent");
        let records = coding["result"]["records"].as_array().unwrap();
        assert_eq!(records.len(), 1, "{coding}");
        assert_eq!(records[0]["origin"]["role"], "coding_agent");
        assert_eq!(records[0]["origin"]["client_name"], "claude-code");
        assert_eq!(history("cli")["result"]["records"], json!([]));
        let unknown = run(&environment, &["history", "--origin", "robot"]);
        assert_eq!(unknown.status, ExitStatus::Usage);
    }

    #[test]
    fn a_plan_is_applied_only_with_its_digest() {
        let (environment, directory, project) = world();
        let planned = serve(
            &environment,
            &[
                initialize(),
                call(1, "inspect", &json!({"rule": "go.build-cache"})),
                call(2, "plan", &json!({"mode": "evict", "rule": RULE})),
            ],
        );
        let inspected = &response(&planned, 1)["result"];
        assert_eq!(inspected["isError"], false, "{inspected}");
        let plan = &response(&planned, 2)["result"];
        assert_eq!(plan["isError"], false, "{plan}");
        let structured = &plan["structuredContent"];
        let approval = &structured["approval"];
        let plan_id: &str = approval["plan_id"].as_str().unwrap();
        let digest: &str = approval["digest"].as_str().unwrap();
        assert!(
            approval["note"]
                .as_str()
                .unwrap()
                .contains("ask for approval")
        );
        let explanation = &structured["response"]["result"]["explanation"];
        assert_eq!(explanation["targets"].as_array().unwrap().len(), 3);
        assert_eq!(remaining(&project), 3);

        let applied = serve(
            &environment,
            &[
                initialize(),
                call(1, "show", &json!({"plan_id": plan_id})),
                // A wrong digest, and no digest, are refused.
                call(
                    2,
                    "apply",
                    &json!({"plan_id": plan_id, "digest": "sha256:0000"}),
                ),
                call(3, "apply", &json!({"plan_id": plan_id})),
            ],
        );
        let shown = &response(&applied, 1)["result"]["structuredContent"];
        assert_eq!(
            shown["response"]["result"]["explanation"]["plan"]["digest"],
            digest
        );
        let wrong = &response(&applied, 2)["result"];
        assert_eq!(wrong["isError"], true, "{wrong}");
        assert_eq!(
            wrong["structuredContent"]["response"]["error"]["code"],
            "plan_digest_mismatch"
        );
        assert_eq!(response(&applied, 3)["result"]["isError"], true);
        assert_eq!(remaining(&project), 3);

        queue_only(&environment, directory.path(), plan_id, digest, &project);

        // The next coordinator, here a terminal client, executes the plan.
        let done = run(
            &environment,
            &[
                "clean", "apply", "--plan", plan_id, "--yes", "--format", "json",
            ],
        );
        assert_eq!(done.status, ExitStatus::Success, "{}", done.stdout);
        assert_eq!(remaining(&project), 0);
        let envelope: Value = serde_json::from_str(&done.stdout).unwrap();
        let operation_id: String = envelope["result"]["operation"]["operation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        // The operation, and a second apply that makes no second one.
        let after = serve(
            &environment,
            &[
                initialize(),
                call(
                    1,
                    "operations",
                    &json!({"action": "show", "operation_id": operation_id}),
                ),
                call(
                    2,
                    "operations",
                    &json!({"action": "wait", "operation_id": operation_id, "timeout": "10s"}),
                ),
                call(3, "apply", &json!({"plan_id": plan_id, "digest": digest})),
            ],
        );
        for id in [1, 2] {
            let result = &response(&after, id)["result"];
            assert_eq!(result["isError"], false, "{result}");
            assert_eq!(
                result["structuredContent"]["response"]["result"]["operation"]["operation_id"],
                Value::from(operation_id.as_str()),
                "{result}"
            );
        }
        let again = &response(&after, 3)["result"]["structuredContent"]["response"]["result"];
        assert_eq!(again["existing_operation"], true, "{again}");
    }
}

#[test]
fn the_server_ends_at_the_end_of_stdin_with_no_output() {
    let (environment, _directory) = environment();
    let session = serve_bytes(&environment, Vec::new());
    assert_eq!(session.status, ExitStatus::Success);
    assert_eq!(session.responses, Vec::<Value>::new());
    // `--format json` is refused before the server starts.
    let refused = run(&environment, &["mcp", "--format", "json"]);
    assert_eq!(refused.status, ExitStatus::Usage);
}

#[test]
fn a_stop_signal_ends_the_server_between_two_requests() {
    let (mut environment, _directory) = environment();
    let (interrupt, _flag, signal) = crate::interrupt::Interrupt::manual_with_stop_signal();
    environment.interrupt = interrupt;
    signal.store(15, std::sync::atomic::Ordering::SeqCst);
    let session = serve(&environment, &[initialize()]);
    assert_eq!(session.status, ExitStatus::Terminated);
    assert_eq!(session.responses, Vec::<Value>::new());
    assert!(
        session.stderr.contains("SIGTERM received"),
        "{}",
        session.stderr
    );
}

/// A stored plan of `mode` with its digest, from a scan of a fixture tree.
fn stored_plan(mode: &str) -> (crate::intervention_tests::World, PathBuf, String, String) {
    let (world, tree, plan) = crate::intervention_tests::World::with_plan(mode);
    let shown = run(
        &world.environment,
        &["clean", "show", "--plan", &plan, "--format", "json"],
    );
    let envelope: Value = serde_json::from_str(&shown.stdout).unwrap();
    let digest: String = envelope["result"]["explanation"]["plan"]["digest"]
        .as_str()
        .unwrap()
        .to_owned();
    (world, tree, plan, digest)
}

#[test]
fn a_request_that_needs_the_agent_permits_no_other_executor() {
    use svalnir_agent::journal::{RequestBody, RequestCompletion};
    use svalnir_core::authority::Generation;

    for agent_only in [false, true] {
        let (world, _tree, plan, _digest) = stored_plan("trash");
        let (claimed, agent) = crate::intervention_tests::serve_one_rearm(
            world.path("state").join("operations.sqlite"),
            RequestCompletion::Rearmed {
                incident_id: svalnir_core::id::IncidentId::new("incident_1").unwrap(),
                previous_generation: Generation::new(1),
                new_generation: Generation::new(2),
            },
        );
        let mut arguments = vec!["clean", "apply", "--plan", &plan, "--yes"];
        if agent_only {
            arguments.push("--require-agent");
        }
        run(&world.environment, &arguments);
        agent.join().unwrap();
        assert_eq!(
            matches!(claimed.recv().unwrap().body, RequestBody::AgentApply { .. }),
            agent_only
        );
    }
}

#[test]
fn the_apply_tool_refuses_a_permanent_plan_and_needs_an_agent() {
    let (world, tree, plan, digest) = stored_plan("permanent");
    let session = serve(
        &world.environment,
        &[
            initialize(),
            call(1, "apply", &json!({"plan_id": plan, "digest": digest})),
        ],
    );
    let refused = &response(&session, 1)["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(
        refused["structuredContent"]["response"]["error"]["code"],
        "mode_not_permitted"
    );
    assert!(tree.join("build/b.bin").exists());
    // The same plan in a terminal is not limited by the option.
    let limited = run(
        &world.environment,
        &[
            "clean",
            "apply",
            "--plan",
            &plan,
            "--yes",
            "--only-modes",
            "trash",
            "--format",
            "json",
        ],
    );
    assert_eq!(
        limited.status,
        ExitStatus::Unavailable,
        "{}",
        limited.stdout
    );

    // A trash plan with no agent is refused before the question.
    let (world, tree, plan, digest) = stored_plan("trash");
    let session = serve(
        &world.environment,
        &[
            initialize(),
            call(
                1,
                "apply",
                &json!({"plan_id": plan, "digest": digest, "no_wait": true}),
            ),
        ],
    );
    let refused = &response(&session, 1)["result"];
    assert_eq!(
        refused["structuredContent"]["response"]["error"]["code"], "agent_not_running",
        "{refused}"
    );
    assert!(tree.join("build/b.bin").exists());
}

/// The digest of the stored plan `plan`.
fn digest_of(world: &crate::intervention_tests::World, plan: &str) -> String {
    let shown = run(
        &world.environment,
        &["clean", "show", "--plan", plan, "--format", "json"],
    );
    let envelope: Value = serde_json::from_str(&shown.stdout).unwrap();
    envelope["result"]["explanation"]["plan"]["digest"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The error code of the `apply` tool for the stored plan `plan`.
fn apply_refusal(world: &crate::intervention_tests::World, plan: &str) -> String {
    let digest: String = digest_of(world, plan);
    let session = serve(
        &world.environment,
        &[
            initialize(),
            call(1, "apply", &json!({"plan_id": plan, "digest": digest})),
        ],
    );
    let refused = &response(&session, 1)["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    refused["structuredContent"]["response"]["error"]["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn the_apply_tool_refuses_a_trash_plan_of_a_location_of_credentials() {
    // A coding agent can scan each directory and name each entry. The key
    // directory of the user is not in the `[protections]` table.
    let world = crate::intervention_tests::World::new();
    world.activate("schema_version = 1\n", "none");
    let home: PathBuf = world.environment.home.clone().unwrap();
    let keys: PathBuf = home.join(".ssh");
    std::fs::create_dir_all(keys.join("old")).unwrap();
    std::fs::write(keys.join("id_ed25519"), vec![7_u8; 4_000]).unwrap();
    std::fs::write(keys.join("old/id_rsa"), vec![8_u8; 4_000]).unwrap();
    let scan: String = world.scan(&keys);
    let plan: String = world.plan(&scan, "trash");
    assert_eq!(
        apply_refusal(&world, &plan),
        "coding_agent_location_protected"
    );
    assert!(keys.join("id_ed25519").exists());
    assert!(keys.join("old/id_rsa").exists());
    // The same plan in a terminal has no such limit: with no agent and
    // `--require-agent`, the refusal is that of the agent.
    let terminal = run(
        &world.environment,
        &[
            "clean",
            "apply",
            "--plan",
            &plan,
            "--yes",
            "--require-agent",
            "--format",
            "json",
        ],
    );
    let envelope: Value = serde_json::from_str(&terminal.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "agent_not_running", "{envelope}");
}

#[test]
fn the_apply_tool_refuses_a_key_directory_behind_a_symbolic_link() {
    // The key directory is a link to a synchronized directory, and the
    // scan names that directory, so no path of a target has `.ssh`.
    let world = crate::intervention_tests::World::new();
    world.activate("schema_version = 1\n", "none");
    let home: PathBuf = world.environment.home.clone().unwrap();
    let synchronized: PathBuf = home.join("Sync/keys");
    std::fs::create_dir_all(&synchronized).unwrap();
    std::fs::write(synchronized.join("id_ed25519"), vec![7_u8; 4_000]).unwrap();
    std::os::unix::fs::symlink(&synchronized, home.join(".ssh")).unwrap();
    let scan: String = world.scan(&synchronized);
    let plan: String = world.plan(&scan, "trash");
    assert_eq!(
        apply_refusal(&world, &plan),
        "coding_agent_location_protected"
    );
    assert!(synchronized.join("id_ed25519").exists());
}

#[test]
fn the_apply_tool_refuses_a_trash_plan_of_the_entries_of_a_git_directory() {
    // The entries of a Git directory hold no repository below them.
    let world = crate::intervention_tests::World::new();
    world.activate("schema_version = 1\n", "none");
    let repository: PathBuf = world.path("project/.git");
    std::fs::create_dir_all(repository.join("objects/ab")).unwrap();
    std::fs::create_dir_all(repository.join("refs/heads")).unwrap();
    std::fs::write(repository.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(repository.join("objects/ab/cdef"), vec![9_u8; 8_000]).unwrap();
    let scan: String = world.scan(&repository);
    let plan: String = world.plan(&scan, "trash");
    assert_eq!(
        apply_refusal(&world, &plan),
        "coding_agent_repository_target"
    );
    assert!(repository.join("objects/ab/cdef").exists());
}

#[test]
fn the_apply_tool_refuses_a_trash_plan_of_a_directory_with_a_repository() {
    let world = crate::intervention_tests::World::new();
    world.activate("schema_version = 1\n", "none");
    let tree: PathBuf = world.tree();
    let repository: PathBuf = tree.join("build/vendored/.git");
    std::fs::create_dir_all(repository.join("objects")).unwrap();
    std::fs::create_dir_all(repository.join("refs")).unwrap();
    std::fs::write(repository.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let scan: String = world.scan(&tree);
    let plan: String = world.plan(&scan, "trash");
    assert_eq!(
        apply_refusal(&world, &plan),
        "coding_agent_repository_target"
    );
    assert!(repository.join("HEAD").exists());
    assert!(tree.join("build/b.bin").exists());
}

#[test]
fn the_apply_tool_refuses_an_owner_operation() {
    // `--only-modes evict,trash` of the server permits no owner operation,
    // also a `clear` command whose plan the user made.
    let world = crate::owner_tests::World::manual();
    let root: PathBuf = world.cache("Library/Caches/go-build");
    let (plan, result) = world.planned("go.build-cache", &["--include-clear"]);
    let digest: String = result["explanation"]["plan"]["digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let session = serve(
        &world.environment,
        &[
            initialize(),
            call(1, "apply", &json!({"plan_id": plan, "digest": digest})),
        ],
    );
    let refused = &response(&session, 1)["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(
        refused["structuredContent"]["response"]["error"]["code"],
        "mode_not_permitted"
    );
    assert_eq!(world.runs(), Vec::<String>::new());
    assert!(root.join("stale-a").exists());
    // In a terminal, `--only-modes trash` refuses it too.
    let applied = run(
        &world.environment,
        &[
            "clean",
            "apply",
            "--plan",
            &plan,
            "--yes",
            "--only-modes",
            "trash",
            "--format",
            "json",
        ],
    );
    assert_eq!(
        applied.status,
        ExitStatus::Unavailable,
        "{}",
        applied.stdout
    );
    assert_eq!(world.runs(), Vec::<String>::new());
}

#[test]
fn a_stop_signal_ends_the_wait_of_a_queued_request() {
    use svalnir_agent::journal::{CoordinatorLock, CoordinatorRole};

    let (mut world, tree, plan, digest) = stored_plan("trash");
    let journal: PathBuf = world.path("state").join("operations.sqlite");
    let _lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap();
    let (interrupt, _flag, signal) = crate::interrupt::Interrupt::manual_with_stop_signal();
    world.environment.interrupt = interrupt;
    signal.store(15, std::sync::atomic::Ordering::SeqCst);
    let waited = run(
        &world.environment,
        &[
            "clean",
            "apply",
            "--plan",
            &plan,
            "--digest",
            &digest,
            "--yes",
            "--require-agent",
            "--timeout",
            "30s",
            "--format",
            "json",
        ],
    );
    assert_eq!(waited.status, ExitStatus::Terminated, "{}", waited.stdout);
    let envelope: Value = serde_json::from_str(&waited.stdout).unwrap();
    assert_eq!(envelope["result"]["wait"], "stopped_by_sigterm");
    assert!(
        envelope["result"]["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note
                .as_str()
                .unwrap()
                .starts_with("A stop signal ended the client wait")),
        "{envelope}"
    );
    assert!(tree.join("build/b.bin").exists());
}

#[test]
fn the_summary_of_a_large_plan_has_the_content_that_an_approval_needs() {
    // A stored plan with its real explanation: the summary names the mode,
    // the sums, the expiry, and the targets.
    let (world, _tree, plan, _digest) = stored_plan("trash");
    let shown = run(
        &world.environment,
        &["clean", "show", "--plan", &plan, "--format", "json"],
    );
    let envelope: Value = serde_json::from_str(&shown.stdout).unwrap();
    let summary: Value = crate::mcp::plan_summary(&envelope["result"]);
    let targets: usize = envelope["result"]["explanation"]["targets"]
        .as_array()
        .unwrap()
        .len();
    assert!(targets > 0);
    assert_eq!(summary["target_count"], targets);
    assert_eq!(
        summary["first_target_paths"].as_array().unwrap().len(),
        targets
    );
    assert!(
        summary["first_target_paths"][0].is_object()
            || summary["first_target_paths"][0].is_string(),
        "{summary}"
    );
    assert_eq!(summary["mode"], envelope["result"]["explanation"]["mode"]);
    assert!(!summary["expiry"].is_null(), "{summary}");
    assert!(!summary["totals"].is_null(), "{summary}");
    // A result with no explanation has no summary.
    assert!(crate::mcp::plan_summary(&json!({"candidates": []})).is_null());
}
