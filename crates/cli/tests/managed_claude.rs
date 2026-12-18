#![cfg(unix)]
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn check(payload: &[u8], expected: i32) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_denyx"))
        .args(["team", "claude-gate"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(expected));
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("private-marker"));
}

#[test]
fn managed_hook_only_routes_exact_denyx_run_requests() {
    for name in [
        "mcp__denyx__denyx_run",
        "Bash",
        "Read",
        "Write",
        "Agent",
        "WebFetch",
        "mcp__other__denyx_run",
        "mcp__denyx__denyx_run_extra",
        "unknown",
    ] {
        let request = json!({"hook_event_name":"PreToolUse","tool_name":name,"tool_input":{"script":"private-marker"}});
        check(
            request.to_string().as_bytes(),
            if name == "mcp__denyx__denyx_run" {
                0
            } else {
                2
            },
        );
    }
    for bad in [
        "{",
        "{}",
        r#"{"hook_event_name":"PostToolUse","tool_name":"mcp__denyx__denyx_run","tool_input":{}}"#,
        r#"{"hook_event_name":"PreToolUse","tool_name":"mcp__denyx__denyx_run"}"#,
    ] {
        check(bad.as_bytes(), 2);
    }
}

#[test]
fn managed_files_pin_the_route_and_block_hook_failure() {
    let read = |file: &str| -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/claude")
            .join(file);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    };
    let settings = read("managed-settings.json");
    let server = read("managed-mcp.json");
    assert_eq!(
        server["mcpServers"],
        json!({"denyx":{"command":"/usr/local/bin/denyx","args":["team","connect"]}})
    );
    assert_eq!(
        settings["allowedMcpServers"],
        json!([{"serverCommand":["/usr/local/bin/denyx","team","connect"]}])
    );
    for key in [
        "allowManagedHooksOnly",
        "allowManagedPermissionRulesOnly",
        "allowManagedMcpServersOnly",
        "disableSideloadFlags",
    ] {
        assert_eq!(settings[key], true);
    }
    assert_eq!(settings["strictKnownMarketplaces"], json!([]));
    assert_eq!(
        settings["permissions"]["allow"],
        json!(["mcp__denyx__denyx_run"])
    );
    let entry = &settings["hooks"]["PreToolUse"][0];
    assert_eq!(entry["matcher"], "*");
    assert_eq!(entry["hooks"][0]["onFailure"], "block");
    assert_eq!(
        entry["hooks"][0]["command"],
        "/usr/local/bin/denyx team claude-gate"
    );
}
