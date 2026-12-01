//! The tracked contract of the MCP server (`docs/contracts/mcp-tools.json`,
//! `docs/INTERFACES.md` section 17) against the live server: each tool
//! with its name, title, description, input schema, and annotations, the
//! JSON-RPC error codes, and the refusal codes of the tools (backlog task
//! `AGT-03`).
//!
//! A tool or a field that the server removes or renames, and one that it
//! adds, is a difference: a change of the server needs the change of the
//! contract file in the same commit.

use serde_json::{Map, Value, json};

use crate::output::ExitStatus;
use crate::test_support::environment;

const CONTRACT: &str = include_str!("../../../docs/contracts/mcp-tools.json");

fn contract() -> Value {
    serde_json::from_str(CONTRACT).expect("the contract file is JSON")
}

/// The responses of the server to `messages`, one for each line of stdout.
fn serve(messages: &[Vec<u8>]) -> Vec<Value> {
    let (environment, _directory) = environment();
    let mut input: Vec<u8> = Vec::new();
    for message in messages {
        input.extend_from_slice(message);
        input.push(b'\n');
    }
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let status = crate::mcp::serve(
        &environment,
        Box::new(std::io::Cursor::new(input)),
        &mut stdout,
        &mut stderr,
    )
    .expect("the server runs");
    assert_eq!(status, ExitStatus::Success);
    String::from_utf8(stdout)
        .expect("stdout is text")
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line is JSON"))
        .collect()
}

fn message(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("a message")
}

fn initialize() -> Vec<u8> {
    message(
        &json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "contract", "version": "1"},
        }}),
    )
}

/// The tools of the live `tools/list`.
fn live_tools() -> Vec<Value> {
    let responses: Vec<Value> = serve(&[
        initialize(),
        message(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
    ]);
    responses
        .iter()
        .find(|response| response["id"] == 1)
        .and_then(|response| response["result"]["tools"].as_array())
        .expect("the result of tools/list")
        .clone()
}

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// Each difference between the keys of `contract` and `live`, with the
/// place `place`, and the differences of the common keys of an object.
fn compare(place: &str, contract: &Value, live: &Value, found: &mut Vec<String>) {
    match (contract, live) {
        (Value::Object(contract), Value::Object(live)) => {
            for key in contract.keys() {
                if !live.contains_key(key) {
                    found.push(format!(
                        "{place}.{key} is in the contract and not in the server"
                    ));
                }
            }
            for (key, value) in live {
                match contract.get(key) {
                    None => found.push(format!(
                        "{place}.{key} is in the server and not in the contract"
                    )),
                    Some(expected) => compare(&format!("{place}.{key}"), expected, value, found),
                }
            }
        }
        _ if contract != live => found.push(format!(
            "{place} is {live} in the server and {contract} in the contract"
        )),
        _ => {}
    }
}

/// Each difference between the tools of the contract and `live`.
fn tool_differences(contract: &Value, live: &[Value]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let documented: Vec<Value> = contract["tools"].as_array().cloned().unwrap_or_default();
    let names = |tools: &[Value]| -> Vec<String> {
        tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    if names(&documented) != names(live) {
        found.push(format!(
            "the server has the tools {:?} and the contract has {:?}",
            names(live),
            names(&documented)
        ));
    }
    for tool in live {
        let name: &str = tool["name"].as_str().unwrap_or_default();
        if let Some(expected) = documented.iter().find(|entry| entry["name"] == name) {
            compare(&format!("tools.{name}"), expected, tool, &mut found);
        }
    }
    found
}

#[test]
fn the_contract_has_each_tool_of_the_server() {
    let found: Vec<String> = tool_differences(&contract(), &live_tools());
    assert!(
        found.is_empty(),
        "update docs/contracts/mcp-tools.json: {found:#?}"
    );
}

#[test]
fn a_renamed_field_a_removed_tool_and_a_changed_annotation_are_differences() {
    let live: Vec<Value> = live_tools();

    let mut renamed: Value = contract();
    let plan: &mut Value = renamed["tools"]
        .as_array_mut()
        .and_then(|tools| tools.iter_mut().find(|tool| tool["name"] == "plan"))
        .expect("the tool `plan`");
    let properties: &mut Map<String, Value> = plan["inputSchema"]["properties"]
        .as_object_mut()
        .expect("the properties of `plan`");
    let value: Value = properties.remove("min_size").expect("the field `min_size`");
    properties.insert("minimum_size".to_owned(), value);
    assert_eq!(
        tool_differences(&renamed, &live),
        [
            "tools.plan.inputSchema.properties.minimum_size is in the contract and not in the server",
            "tools.plan.inputSchema.properties.min_size is in the server and not in the contract",
        ]
    );

    let mut removed: Value = contract();
    removed["tools"]
        .as_array_mut()
        .expect("the tools")
        .retain(|tool| tool["name"] != "show");
    let found: Vec<String> = tool_differences(&removed, &live);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with("the server has the tools"));

    let mut changed: Value = contract();
    changed["tools"][0]["annotations"]["readOnlyHint"] = json!(false);
    assert_eq!(
        tool_differences(&changed, &live),
        ["tools.disk.annotations.readOnlyHint is true in the server and false in the contract"]
    );
}

#[test]
fn the_protocol_error_codes_are_the_codes_of_the_server() {
    let contract: Value = contract();
    let documented: Vec<i64> = contract["protocol_errors"]
        .as_array()
        .expect("the protocol errors")
        .iter()
        .map(|entry| entry["code"].as_i64().expect("a code"))
        .collect();
    assert_eq!(documented, crate::mcp::ERROR_CODES);

    // Each code that a request can give, from the live server. A response
    // larger than the limit (`-32603`) needs a result of more than 8 MiB.
    let responses: Vec<Value> = serve(&[
        b"{not json".to_vec(),
        b"[]".to_vec(),
        initialize(),
        message(&json!({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})),
        message(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rm"}}),
        ),
        message(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "1900-01-01",
                "io.modelcontextprotocol/clientCapabilities": {},
            }}}),
        ),
    ]);
    let codes: Vec<i64> = responses
        .iter()
        .filter_map(|response| response["error"]["code"].as_i64())
        .collect();
    assert_eq!(codes, [-32_700, -32_600, -32_601, -32_602, -32_022]);
    for code in codes {
        assert!(documented.contains(&code), "{code}");
    }
}

#[test]
fn each_refusal_code_of_the_contract_is_in_the_description_of_its_tools() {
    let contract: Value = contract();
    let tools: Vec<Value> = live_tools();
    let codes: &Vec<Value> = contract["tool_error_codes"]
        .as_array()
        .expect("the refusal codes");
    assert_ne!(codes.len(), 0, "the contract has no refusal code");
    for entry in codes {
        let code: &str = entry["code"].as_str().expect("a code");
        assert!(
            !entry["meaning"].as_str().unwrap_or_default().is_empty(),
            "{code}"
        );
        let names: &Vec<Value> = entry["tools"].as_array().expect("the tools of a code");
        assert!(!names.is_empty(), "{code}");
        for name in names {
            let description: &str = tools
                .iter()
                .find(|tool| &tool["name"] == name)
                .and_then(|tool| tool["description"].as_str())
                .unwrap_or_else(|| panic!("no tool {name}"));
            assert!(
                description.contains(&format!("`{code}`")),
                "the description of {name} does not name `{code}`"
            );
        }
    }
}

#[test]
fn the_contract_names_its_version_and_the_object_of_each_tool() {
    let contract: Value = contract();
    assert_eq!(contract["contract_version"], 1);
    for tool in contract["tools"].as_array().expect("the tools") {
        let keys: Vec<String> = object(tool).keys().cloned().collect();
        assert_eq!(
            keys,
            ["annotations", "description", "inputSchema", "name", "title"],
            "{}",
            tool["name"]
        );
    }
}
