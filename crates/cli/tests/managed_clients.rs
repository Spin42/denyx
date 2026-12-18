#![cfg(unix)]
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn read(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy")
            .join(name),
    )
    .unwrap()
}

#[test]
fn managed_routes() {
    for client in ["hermes", "codex", "openclaude"] {
        let event = if client == "hermes" {
            "pre_tool_call"
        } else {
            "PreToolUse"
        };
        for (hook, tool, code) in [
            (event, "mcp__denyx__denyx_run", 0),
            (event, "terminal", 2),
            (event, "Bash", 2),
            (event, "mcp__other__denyx_run", 2),
            ("PostToolUse", "mcp__denyx__denyx_run", 2),
        ] {
            let mut child = Command::new(env!("CARGO_BIN_EXE_denyx"))
                .args(["team", "tool-gate", client])
                .env_clear()
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let request =
                json!({"hook_event_name":hook,"tool_name":tool,"tool_input":{"script":"print(1)"}});
            child
                .stdin
                .take()
                .unwrap()
                .write_all(request.to_string().as_bytes())
                .unwrap();
            assert_eq!(child.wait().unwrap().code(), Some(code), "{client}: {tool}");
        }
    }
}

#[test]
fn clients_pin_the_bridge() {
    let codex: toml::Value = toml::from_str(&read("codex/config.toml")).unwrap();
    let req: toml::Value = toml::from_str(&read("codex/requirements.toml")).unwrap();
    let mcp = &codex["mcp_servers"]["denyx"];
    assert_eq!(
        mcp["tools"]["denyx_run"]["approval_mode"].as_str(),
        Some("approve")
    );
    assert_eq!(mcp["required"].as_bool(), Some(true));
    assert_eq!(mcp["enabled_tools"].as_array().unwrap().len(), 1);
    assert_eq!(mcp["enabled_tools"][0].as_str(), Some("denyx_run"));
    assert_eq!(req["features"]["shell_tool"].as_bool(), Some(false));
    assert_eq!(req["features"]["plugins"].as_bool(), Some(false));
    let identity = &req["mcp_servers"]["denyx"]["identity"]["command"];
    assert_eq!(identity["executable"], mcp["command"]);
    for (i, arg) in ["team", "connect"].iter().enumerate() {
        assert_eq!(identity["args"][i]["match"].as_str(), Some("exact"));
        assert_eq!(identity["args"][i]["value"].as_str(), Some(*arg));
        assert_eq!(identity["args"][i]["value"], mcp["args"][i]);
    }
    let oc: Value = serde_json::from_str(&read("opencode/opencode.json")).unwrap();
    assert_eq!(
        oc["permission"],
        json!({"*":"deny","denyx_denyx_run":"allow"})
    );
    assert_eq!(
        oc["mcp"]["denyx"]["command"],
        json!(["/usr/local/bin/denyx", "team", "connect"])
    );
    let hermes: Value = yaml_serde::from_str(&read("hermes/config.yaml")).unwrap();
    assert_eq!(hermes["tools"]["tool_search"]["enabled"], "off");
    assert_eq!(hermes["platform_toolsets"]["cli"], json!(["mcp-denyx"]));
    assert_eq!(hermes["hooks"]["pre_tool_call"][0]["fail_closed"], true);
    assert_eq!(
        hermes["mcp_servers"]["denyx"]["tools"]["include"],
        json!(["denyx_run"])
    );
    let open: Value = serde_json::from_str(&read("openclaude/managed-mcp.json")).unwrap();
    assert_eq!(
        open["mcpServers"]["denyx"]["command"],
        "/usr/local/bin/denyx"
    );
    assert_eq!(
        open["mcpServers"]["denyx"]["args"],
        json!(["team", "connect"])
    );
}

#[test]
fn launch_requires_a_worker_offering_script_execution() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    for (reply, expected) in [
        (json!({"result":{"tools":[{"name":"denyx_run"}]}}), true),
        (json!({"result":{"tools":[{"name":"denyx_status"}]}}), false),
        (json!({"error":{"code":-32603}}), false),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("worker");
        let listener = UnixListener::bind(&path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_denyx"))
            .args(["team", "check-worker"])
            .arg(&path)
            .env_clear()
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        listener.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let stream = loop {
            if let Ok((s, _)) = listener.accept() {
                break s;
            }
            assert!(child.try_wait().unwrap().is_none() && start.elapsed().as_secs() < 5);
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let mut reader = BufReader::new(stream);
        for method in ["initialize", "notifications/initialized", "tools/list"] {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["method"], method);
            if method == "notifications/initialized" {
                continue;
            }
            let mut response = if method == "initialize" {
                json!({"result":{"capabilities":{"tools":{}}}})
            } else {
                reply.clone()
            };
            response["id"] = req["id"].clone();
            response["jsonrpc"] = json!("2.0");
            writeln!(reader.get_mut(), "{response}").unwrap();
        }
        drop(reader);
        assert_eq!(child.wait().unwrap().success(), expected);
    }
}
