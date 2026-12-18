//! Integration tests for `denyx host-config`.
//!
//! Spawns the compiled `denyx` binary in a tempdir so the writes the
//! command performs (`./.mcp.json`, `./.claude/settings.json`,
//! `./opencode.json`, `./.denyx/`, `.gitignore`) are real, then asserts
//! on the on-disk results. Covers:
//!   - greenfield write (no pre-existing files)
//!   - merge with a pre-existing settings.json that has unrelated keys
//!   - --existing replace clobbers
//!   - --dry-run prints to stdout, writes nothing
//!   - --platform wsl without --wsl-distro fails fast

use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_denyx");

fn write_minimal_policy(dir: &std::path::Path) -> PathBuf {
    let body = r#"
inherits = "secure-defaults"

[network]
http_get_allow = ["api.github.com"]

[filesystem]
write_allow = ["src/**", "/opt/myproj/**", "~/.cache/myproj/**"]
"#;
    let path = dir.join("denyx.toml");
    std::fs::write(&path, body).expect("write policy");
    path
}

fn run(args: &[&str], cwd: &std::path::Path) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn denyx")
}

fn read_json(path: &std::path::Path) -> serde_json::Value {
    let body = std::fs::read_to_string(path).expect("read");
    serde_json::from_str(&body).expect("json")
}

#[test]
fn greenfield_writes_all_three_files() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "both",
            "--platform",
            "native",
            "--sandbox",
            "auto",
        ],
        &tmp,
    );
    assert!(
        out.status.success(),
        "exit={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let mcp = read_json(&tmp.join(".mcp.json"));
    assert_eq!(mcp["mcpServers"]["denyx"]["command"], "denyx-mcp");
    assert!(mcp["mcpServers"]["denyx"]["args"].is_array());

    let settings = read_json(&tmp.join(".claude").join("settings.json"));
    assert!(settings["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "Bash"));
    assert_eq!(settings["disableBypassPermissionsMode"], "disable");
    assert!(settings["sandbox"]["enabled"] == true);

    let oc = read_json(&tmp.join("opencode.json"));
    assert_eq!(oc["tools"]["bash"], false);
    assert!(oc["mcp"]["denyx"]["command"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "denyx-mcp"));

    assert!(&tmp.join(".denyx").is_dir());
    let gi = std::fs::read_to_string(tmp.join(".gitignore")).unwrap();
    assert!(gi.contains(".denyx/"));
}

#[test]
fn merge_preserves_unrelated_keys_in_settings_json() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    // Pre-create a settings.json with the operator's own keys.
    let claude_dir = tmp.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let pre = serde_json::json!({
        "model": "claude-opus-4-7",
        "outputStyle": "concise",
        "permissions": { "allow": ["Edit(./src/**)"] }
    });
    std::fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_string_pretty(&pre).unwrap(),
    )
    .unwrap();

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());

    let merged = read_json(&claude_dir.join("settings.json"));
    assert_eq!(merged["model"], "claude-opus-4-7");
    assert_eq!(merged["outputStyle"], "concise");
    assert_eq!(
        merged["permissions"]["allow"],
        serde_json::json!(["Edit(./src/**)"])
    );
    assert!(merged["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "Bash"));
}

#[test]
fn existing_replace_clobbers_unrelated_keys() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let claude_dir = tmp.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join("settings.json"),
        r#"{"model":"keep-me-or-not"}"#,
    )
    .unwrap();

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--existing",
            "replace",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());

    let after = read_json(&claude_dir.join("settings.json"));
    assert!(
        after.get("model").is_none(),
        "replace should drop unrelated keys"
    );
    assert!(after["permissions"]["deny"].is_array());
}

#[test]
fn dry_run_writes_nothing_to_disk() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--dry-run",
        ],
        &tmp,
    );
    assert!(out.status.success());
    assert!(!&tmp.join(".mcp.json").exists());
    assert!(!&tmp.join(".claude").exists());
    assert!(
        !&tmp.join(".denyx").exists(),
        "dry-run should not create the audit dir"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(".mcp.json"));
    assert!(stdout.contains("settings.json"));
}

#[test]
fn wsl_platform_requires_wsl_distro() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--platform",
            "wsl",
        ],
        &tmp,
    );
    assert!(!out.status.success(), "missing --wsl-distro should fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wsl-distro"), "stderr was: {stderr}");
}

#[test]
fn lima_platform_emits_limactl_command() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--platform",
            "lima",
            "--lima-vm",
            "denyx",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());

    let mcp = read_json(&tmp.join(".mcp.json"));
    assert_eq!(mcp["mcpServers"]["denyx"]["command"], "limactl");
    let args = mcp["mcpServers"]["denyx"]["args"].as_array().unwrap();
    assert_eq!(args[0], "shell");
    assert_eq!(args[1], "denyx");
    assert_eq!(args[2], "denyx-mcp");
}

#[test]
fn sandbox_required_sets_fail_if_unavailable_true() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--sandbox",
            "required",
        ],
        &tmp,
    );
    assert!(out.status.success());
    let s = read_json(&tmp.join(".claude").join("settings.json"));
    assert_eq!(s["sandbox"]["failIfUnavailable"], true);
}

#[test]
fn team_endpoints_go_in_mcp_environment() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "both",
            "--policy-url",
            "https://denyx.example.com/policy",
            "--audit-url",
            "https://denyx.example.com/audit",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(
        out.status.success(),
        "exit={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    // The MCP server accepts endpoints only via the environment.
    let mcp = read_json(&tmp.join(".mcp.json"));
    let args: Vec<&str> = mcp["mcpServers"]["denyx"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let env = &mcp["mcpServers"]["denyx"]["env"];
    assert_eq!(env["DENYX_POLICY_URL"], "https://denyx.example.com/policy");
    assert_eq!(env["DENYX_AUDIT_URL"], "https://denyx.example.com/audit");
    assert_eq!(args, ["--confirm-mode", "auto"]);
    let oc = read_json(&tmp.join("opencode.json"));
    assert_eq!(&oc["mcp"]["denyx"]["environment"], env);
    assert_eq!(oc["mcp"]["denyx"]["command"].as_array().unwrap().len(), 3);

    // The team-mode warning should land on stderr.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("team mode"),
        "expected team-mode warning, stderr was: {stderr}"
    );
}

#[test]
fn audit_url_alone_keeps_local_policy() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude",
            "--audit-url",
            "https://denyx.example.com/audit",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());

    let mcp = read_json(&tmp.join(".mcp.json"));
    let args: Vec<&str> = mcp["mcpServers"]["denyx"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(args.contains(&"--policy"), "policy stays local");
    assert_eq!(
        mcp["mcpServers"]["denyx"]["env"]["DENYX_AUDIT_URL"],
        "https://denyx.example.com/audit"
    );
    assert!(!args.contains(&"--audit-log"));
    assert!(!args.contains(&"--policy-url"));
}

#[test]
fn cursor_writes_dotcursor_mcp_json() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "cursor",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(
        out.status.success(),
        "exit={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let mcp = read_json(&tmp.join(".cursor").join("mcp.json"));
    assert_eq!(mcp["mcpServers"]["denyx"]["command"], "denyx-mcp");
    assert!(mcp["mcpServers"]["denyx"]["args"].is_array());
    // Cursor doesn't get a Claude or opencode file.
    assert!(!tmp.join(".mcp.json").exists());
    assert!(!tmp.join("opencode.json").exists());
}

#[test]
fn copilot_writes_vscode_settings_with_chat_mcp_servers() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "copilot",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());
    let s = read_json(&tmp.join(".vscode").join("settings.json"));
    let entry = &s["chat.mcp.servers"]["denyx"];
    assert_eq!(entry["command"], "denyx-mcp");
    assert!(entry["args"].is_array());
}

#[test]
fn continue_writes_dotcontinue_config_with_mcp_servers_array() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "continue",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());
    let c = read_json(&tmp.join(".continue").join("config.json"));
    let arr = c["mcpServers"].as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "denyx");
    assert_eq!(arr[0]["command"], "denyx-mcp");
}

#[test]
fn cline_prints_pasteable_snippet_to_stderr_and_writes_no_files() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "cline",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Cline"),
        "expected Cline instructions on stderr; got: {stderr}"
    );
    assert!(stderr.contains("denyx-mcp"));
    // No file written for Cline.
    assert!(!tmp.join(".cursor").exists());
    assert!(!tmp.join(".vscode").exists());
    assert!(!tmp.join(".continue").exists());
    assert!(!tmp.join(".mcp.json").exists());
}

#[test]
fn comma_separated_host_list_writes_multiple() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "claude,cursor,copilot",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(
        out.status.success(),
        "exit={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.join(".mcp.json").exists(), "claude file");
    assert!(tmp.join(".cursor").join("mcp.json").exists(), "cursor file");
    assert!(
        tmp.join(".vscode").join("settings.json").exists(),
        "copilot file"
    );
}

#[test]
fn auto_detection_falls_back_to_claude_and_opencode_when_no_signals() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = std::process::Command::new(BIN)
        .args([
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "auto",
            "--sandbox",
            "off",
        ])
        .current_dir(&tmp)
        .env_remove("CLAUDECODE")
        .env_remove("CLAUDE_CODE_ENTRYPOINT")
        .env_remove("OPENCODE")
        .env_remove("OPENCODE_BIN")
        .env_remove("TERM_PROGRAM")
        .env_remove("CURSOR_TRACE_ID")
        .output()
        .expect("spawn denyx");
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("found no signals"),
        "expected fallback message on stderr: {stderr}"
    );
    assert!(tmp.join(".mcp.json").exists());
    assert!(tmp.join("opencode.json").exists());
}

#[test]
fn auto_detection_picks_up_term_program_cursor() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = std::process::Command::new(BIN)
        .args([
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "auto",
            "--sandbox",
            "off",
        ])
        .current_dir(&tmp)
        .env_remove("CLAUDECODE")
        .env_remove("CLAUDE_CODE_ENTRYPOINT")
        .env_remove("OPENCODE")
        .env("TERM_PROGRAM", "cursor")
        .output()
        .expect("spawn denyx");
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cursor"),
        "expected cursor in detected list: {stderr}"
    );
    assert!(tmp.join(".cursor").join("mcp.json").exists());
}

#[test]
fn no_mcp_writes_lockdown_only() {
    let tmp = tempdir();
    let policy = write_minimal_policy(&tmp);

    let out = run(
        &[
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            "both",
            "--no-mcp",
            "--sandbox",
            "off",
        ],
        &tmp,
    );
    assert!(out.status.success());

    // .mcp.json must NOT be created
    assert!(
        !tmp.join(".mcp.json").exists(),
        "--no-mcp should not write .mcp.json"
    );
    // .claude/settings.json IS created (lockdown layer)
    let s = read_json(&tmp.join(".claude").join("settings.json"));
    assert!(s["permissions"]["deny"].is_array());
    // opencode.json is created but without mcp.denyx
    let oc = read_json(&tmp.join("opencode.json"));
    assert!(oc.get("mcp").is_none(), "--no-mcp should drop mcp block");
    assert_eq!(oc["tools"]["bash"], false);
    assert_eq!(oc["permission"]["*"], "deny");
}

/// Tests run as threads of one process, so pid + clock alone can
/// collide when two tests start together; the counter keeps each
/// directory distinct.
fn tempdir() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = std::env::temp_dir().join(format!(
        "denyx_host_config_test_{}_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

#[test]
fn codex_and_hermes_merge_and_preserve_unrelated_settings() {
    for (host, rel, existing) in [
        (
            "codex",
            ".codex/config.toml",
            "model = 'kept'\n[mcp_servers.extra]\ncommand = 'existing'\n",
        ),
        (
            "hermes",
            ".hermes/config.yaml",
            "model: kept\nmcp_servers:\n  extra:\n    command: existing\n",
        ),
    ] {
        let dir = tempdir();
        let policy = write_minimal_policy(&dir);
        let file = dir.join(rel);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, existing).unwrap();
        let base = [
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            host,
        ];
        let strict = run(&[&base[..], &["--strict-mcp"]].concat(), &dir);
        assert!(!strict.status.success());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), existing);
        let dry = run(&[&base[..], &["--dry-run"]].concat(), &dir);
        assert!(
            dry.status.success(),
            "{}",
            String::from_utf8_lossy(&dry.stderr)
        );
        assert!(String::from_utf8_lossy(&dry.stdout).contains("denyx-mcp"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), existing);
        for _ in 0..2 {
            let out = run(&base, &dir);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for word in [
            "kept",
            "existing",
            "mcp_servers",
            "--policy",
            "--audit-log",
            "--confirm-mode",
        ] {
            assert!(text.contains(word), "{text}");
        }
        assert_eq!(text.matches("denyx-mcp").count(), 1);
        let replace = run(&[&base[..], &["--existing", "replace"]].concat(), &dir);
        assert!(replace.status.success());
        assert!(!std::fs::read_to_string(&file).unwrap().contains("existing"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn team_endpoints_in_native_profiles_only() {
    for (host, rel) in [
        ("codex", ".codex/config.toml"),
        ("hermes", ".hermes/config.yaml"),
    ] {
        let dir = tempdir();
        let policy = write_minimal_policy(&dir);
        let args = [
            "host-config",
            "--policy",
            policy.to_str().unwrap(),
            "--host",
            host,
            "--policy-url",
            "https://example.invalid/policy",
        ];
        for flags in [&["--platform", "lima"][..], &["--no-mcp"][..]] {
            let out = run(&[&args[..], flags].concat(), &dir);
            assert_eq!(out.status.success(), flags[0] == "--no-mcp");
            assert!(!dir.join(rel).exists());
        }
        let mut bad = args;
        bad[6] = "http://example.invalid/policy";
        assert!(!run(&bad, &dir).status.success());
        assert!(!dir.join(rel).exists());
        assert!(run(&args, &dir).status.success());
        let body = std::fs::read_to_string(dir.join(rel)).unwrap();
        assert!(
            body.contains("DENYX_POLICY_URL")
                && body.contains(args[6])
                && !body.contains("--policy")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn team_regeneration_requires_explicit_removal_and_repairs_preserve_routes() {
    for (host, file) in [
        ("claude", ".mcp.json"),
        ("opencode", "opencode.json"),
        ("codex", ".codex/config.toml"),
        ("hermes", ".hermes/config.yaml"),
        ("continue", ".continue/config.json"),
        ("cursor", ".cursor/mcp.json"),
        ("copilot", ".vscode/settings.json"),
    ] {
        let dir = tempdir();
        write_minimal_policy(&dir);
        let mut flags = vec![
            "host-config",
            "--host",
            host,
            "--platform",
            "native",
            "--policy",
            "denyx.toml",
            "--existing",
            "replace",
        ];
        let mut team = flags.clone();
        team.extend([
            "--policy-url",
            "https://team.example/policy",
            "--audit-url",
            "https://team.example/audit",
        ]);
        assert!(run(&team, &dir).status.success(), "{host}");
        let contents = || std::fs::read_to_string(dir.join(file)).unwrap();
        let initial = contents();
        let refused = run(&flags, &dir);
        assert!(!refused.status.success(), "{host}");
        assert_eq!(contents(), initial);
        flags.extend(["--no-mcp"]);
        assert!(run(&flags, &dir).status.success(), "{host}");
        assert!(contents().contains("https://team.example/policy"), "{host}");
        assert!(contents().contains("https://team.example/audit"), "{host}");
        flags.pop();
        flags.push("--reset-team");
        assert!(run(&flags, &dir).status.success(), "{host}");
        assert!(!contents().contains("https://team.example"), "{host}");
    }
}
