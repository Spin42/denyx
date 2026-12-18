use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

struct Project(PathBuf);
impl Project {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "denyx onboarding {}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn invoke(&self, args: &[&str], input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_denyx"))
            .current_dir(&self.0)
            .args(args)
            .env_remove("DENYX_AUDIT_URL")
            .env_remove("DENYX_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !input.is_empty() {
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        }
        child.wait_with_output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.invoke(args, "");
        assert!(
            o.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }
    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.0.join(p)).unwrap()
    }
    fn hook(&self, tool: &str, path: &str) -> Output {
        self.invoke(&["hook","--config","denyx.config.toml"],&json!({"session_id":"private-id","tool_name":tool,"tool_input":{"file_path":path,"content":"private-body"}}).to_string())
    }
    fn status(&self) -> Value {
        serde_json::from_str(&self.ok(&["status", "--json"])).unwrap()
    }
}
impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn neutral(o: Output) {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&o.stdout).unwrap(),
        json!({})
    );
}
#[test]
fn start_without_a_policy_then_add_advice_and_protection() {
    let p = Project::new();
    fs::write(p.0.join("denyx.toml"), "# original").unwrap();
    p.ok(&["init", "--profile", "observe"]);
    assert!(!p.0.join("policy.toml").exists());
    assert_eq!(p.status()["mode"], "observe");
    neutral(p.hook("Read", "private-name"));
    neutral(p.hook("private-tool", "private-name"));
    let log = p.read(".denyx/events.jsonl");
    assert!(!log.contains("private"));
    assert!(log.contains("unmapped") && log.contains("not_evaluated"));
    p.ok(&["feature", "enable", "policy"]);
    assert_eq!(p.status()["mode"], "advisor");
    neutral(p.hook("Read", "private-name"));
    assert!(p.read(".denyx/events.jsonl").contains("would_deny"));
    p.ok(&["feature", "enable", "enforce"]);
    assert_eq!(p.status()["mode"], "protect");
    assert_eq!(p.hook("Read", "private-name").status.code(), Some(2));
    neutral(p.hook("Read", "inputs/report.txt"));
    assert_eq!(p.hook("Unknown", "anything").status.code(), Some(2));
    p.ok(&["audit", "verify", ".denyx/events.jsonl"]);
    assert!(p.ok(&["history"]).contains("would_deny"));
    assert!(!p.read(".denyx/events.jsonl").contains("private"));
    assert_eq!(p.read("denyx.toml"), "# original");
}

#[test]
fn invalid_edits_and_broken_configs_never_authorize() {
    let p = Project::new();
    p.ok(&["init", "--profile", "protect"]);
    let old = p.read("denyx.config.toml");
    for args in [
        &["feature", "disable", "policy"][..],
        &["feature", "enable", "reporting"],
        &["init", "--profile", "observe"],
    ] {
        assert!(!p.invoke(args, "").status.success());
        assert_eq!(p.read("denyx.config.toml"), old);
    }
    fs::write(
        p.0.join("denyx.config.toml"),
        format!("{old}\nmispelled = true"),
    )
    .unwrap();
    assert!(!p.invoke(&["status"], "").status.success());
    assert_eq!(p.hook("Read", "inputs/report.txt").status.code(), Some(2));
    fs::write(p.0.join("denyx.config.toml"), old).unwrap();
    fs::remove_file(p.0.join("policy.toml")).unwrap();
    assert_eq!(p.hook("Read", "inputs/report.txt").status.code(), Some(2));
}

#[test]
fn profiles_keep_policy_edits_and_optional_logging() {
    let p = Project::new();
    p.ok(&["init", "--profile", "advisor"]);
    fs::write(p.0.join("policy.toml"), "[filesystem]\nread_allow=['demo']").unwrap();
    p.ok(&["profile", "switch", "protect"]);
    p.ok(&["feature", "disable", "audit"]);
    neutral(p.hook("Read", "demo"));
    assert!(!p.0.join(".denyx/events.jsonl").exists());
    assert_eq!(p.hook("Read", "other").status.code(), Some(2));
    p.ok(&["profile", "switch", "observe"]);
    neutral(p.hook("Read", "other"));
    assert_eq!(p.read("policy.toml"), "[filesystem]\nread_allow=['demo']");
}

#[test]
#[cfg(unix)]
fn reversible_connection_preserves_other_hooks() {
    let p = Project::new();
    p.ok(&["init", "--profile", "observe"]);
    fs::create_dir(p.0.join(".claude")).unwrap();
    let settings = p.0.join(".claude/settings.local.json");
    let existing = json!({"model":"kept","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo kept"}]}]}});
    fs::write(&settings, existing.to_string()).unwrap();
    for _ in 0..2 {
        p.ok(&["connect", "claude"]);
    }
    let doc: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(doc["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
    assert_eq!(p.status()["claude_hook_installed"], true);
    p.ok(&["disconnect", "claude"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(settings).unwrap()).unwrap(),
        existing
    );
}

#[cfg(feature = "runtime")]
#[test]
fn run_never_executes_in_advisory_mode() {
    let p = Project::new();
    p.ok(&["init", "--profile", "advisor"]);
    fs::write(p.0.join("test.star"), "print(fs.read('inputs/report.txt'))").unwrap();
    fs::create_dir(p.0.join("inputs")).unwrap();
    fs::write(p.0.join("inputs/report.txt"), "fixture").unwrap();
    let args = ["run", "--config", "denyx.config.toml", "test.star"];
    assert!(!p.invoke(&args, "").status.success());
    p.ok(&["profile", "switch", "strict"]);
    assert_eq!(p.ok(&args).trim(), "fixture");
    assert_eq!(p.hook("Read", "inputs/report.txt").status.code(), Some(2));
    assert!(!p
        .invoke(
            &[
                "run",
                "--config",
                "denyx.config.toml",
                "--no-wasm",
                "test.star"
            ],
            ""
        )
        .status
        .success());
    assert!(!p.read(".denyx/events.jsonl").contains("report.txt"));
}

#[test]
fn approval_is_explicit_and_never_grants_host_permission() {
    let p = Project::new();
    p.ok(&["init", "--profile", "protect"]);
    fs::write(p.0.join("policy.toml"),"requires_approval=['fs.read']\n[filesystem]\nread_allow=['demo']\nlocal_only_read=['sensitive']").unwrap();
    let result = p.hook("Read", "demo");
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "ask"
    );
    p.ok(&["feature", "disable", "approval"]);
    assert_eq!(p.hook("Read", "demo").status.code(), Some(2));
    assert_eq!(p.hook("Read", "sensitive").status.code(), Some(2));
}

#[test]
fn concurrent_hooks_share_one_chain() {
    let p = Project::new();
    p.ok(&["init", "--profile", "observe"]);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| neutral(p.hook("Read", "private-name")));
        }
    });
    let text = p.read(".denyx/events.jsonl");
    assert_eq!(text.lines().count(), 8);
    p.ok(&["audit", "verify", ".denyx/events.jsonl"]);
}

#[test]
fn reporting_is_separate_from_disk_and_minimizes_payloads() {
    use std::io::{BufRead, BufReader, Read};
    let p = Project::new();
    p.ok(&["init", "--profile", "observe"]);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/events", server.local_addr().unwrap());
    let run = |args: &[&str], input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_denyx"))
            .current_dir(&p.0)
            .args(args)
            .env("DENYX_AUDIT_URL", &endpoint)
            .env_remove("DENYX_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    };
    assert!(run(&["feature", "enable", "reporting"], "")
        .status
        .success());
    assert!(run(&["feature", "disable", "audit"], "").status.success());
    let handle = std::thread::spawn(move || {
        server.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let mut stream = loop {
            if let Ok((s, _)) = server.accept() {
                break s;
            }
            assert!(start.elapsed().as_secs() < 5);
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut r = BufReader::new(&stream);
        let mut size = 0;
        loop {
            let mut line = String::new();
            assert!(r.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(len) = line.to_lowercase().strip_prefix("content-length: ") {
                size = len.trim().parse().unwrap();
            }
        }
        let mut data = vec![0; size];
        r.read_exact(&mut data).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        String::from_utf8(data).unwrap()
    });
    neutral(run(
        &["hook", "--config", "denyx.config.toml"],
        r#"{"tool_name":"Read","tool_input":{"file_path":"private-string"}}"#,
    ));
    let body = handle.join().unwrap();
    assert!(body.contains("fs.read") && !body.contains("private-string"));
    assert!(!p.0.join(".denyx/events.jsonl").exists());
}

#[test]
fn keep_independent_reporting_and_local_storage_preferences_on_profile_change() {
    let p = Project::new();
    p.ok(&["init"]);
    p.ok(&["feature", "disable", "audit"]);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_denyx"))
            .current_dir(&p.0)
            .args(args)
            .env("DENYX_AUDIT_URL", "https://audit.invalid/events")
            .output()
            .unwrap()
    };
    assert!(run(&["feature", "enable", "reporting"]).status.success());
    assert!(run(&["profile", "switch", "advisor"]).status.success());
    let v: Value = serde_json::from_slice(&run(&["status", "--json"]).stdout).unwrap();
    assert_eq!(v["features"]["reporting"], true);
    assert_eq!(v["features"]["audit"], false);
    assert!(!p.read("denyx.config.toml").contains("audit.invalid"));
}

#[test]
fn profile_state_is_excluded_from_version_control() {
    let p = Project::new();
    p.ok(&["init"]);
    neutral(p.hook("Read", "name"));
    let ignore = p.read(".denyx/.gitignore");
    assert!(ignore.lines().any(|s| s == "*" || s == "events.jsonl"));
}

#[test]
fn no_mechanism_can_silently_replace_a_missing_explicit_policy() {
    let p = Project::new();
    p.ok(&["init", "--profile", "observe"]);
    let cfg = p
        .read("denyx.config.toml")
        .replace("policy.toml", "custom.toml");
    fs::write(p.0.join("denyx.config.toml"), &cfg).unwrap();
    assert!(!p
        .invoke(&["profile", "switch", "protect"], "")
        .status
        .success());
    assert!(!p.0.join("custom.toml").exists());
    assert_eq!(p.read("denyx.config.toml"), cfg);
}

#[test]
fn control_paths_and_strict_requirements_are_checked() {
    let p = Project::new();
    p.ok(&["init", "--profile", "protect"]);
    for entry in [
        "denyx.config.toml",
        ".claude/settings.local.json",
        ".denyx/events.jsonl",
        ".denyx/events.lock",
    ] {
        fs::write(
            p.0.join("policy.toml"),
            format!("[filesystem]\nwrite_allow=['{entry}']"),
        )
        .unwrap();
        assert!(!p.invoke(&["status"], "").status.success(), "{entry}");
        assert_eq!(p.hook("Write", entry).status.code(), Some(2));
    }
    for policy in ["[filesystem]\nread_allow=['demo']","[runtime]\nno_output_after_local_only_read=true\n[subprocess]\nsandbox='none'\nallow_commands=['echo']"] {
        fs::write(p.0.join("policy.toml"),policy).unwrap();
        assert!(!p.invoke(&["profile","switch","strict"],"").status.success());
        assert_eq!(p.status()["mode"],"protect");
    }
}
#[cfg(not(feature = "runtime"))]
#[test]
fn monitoring_build_has_no_run_and_rejects_runtime_only_profiles() {
    let p = Project::new();
    assert!(!p.invoke(&["run", "--help"], "").status.success());
    assert!(!p
        .invoke(&["init", "--profile", "strict"], "")
        .status
        .success());
    assert!(!p.0.join("denyx.config.toml").exists());
}

#[test]
fn modular_init_can_select_an_existing_policy() {
    let p = Project::new();
    let args = ["init", "--profile", "advisor", "--policy", "reviewed.toml"];
    assert!(!p.invoke(&args, "").status.success());
    assert!(!p.0.join("reviewed.toml").exists());
    let policy = "inherits = \"secure-defaults\"\n";
    fs::write(p.0.join("reviewed.toml"), policy).unwrap();
    p.ok(&args);
    p.ok(&["profile", "switch", "protect"]);
    assert_eq!(p.status()["policy"], "reviewed.toml");
    assert_eq!(p.read("reviewed.toml"), policy);
    assert!(!p.0.join("policy.toml").exists());
}
