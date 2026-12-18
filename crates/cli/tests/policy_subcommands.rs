//! Integration tests for `denyx policy validate` and `denyx policy show`.
//!
//! Both spawn the compiled `denyx` binary with a temp policy file and
//! assert on exit code + stdout/stderr.

use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_denyx");

fn write_policy(name: &str, body: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "denyx_policy_subcmd_{}_{}_{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("denyx.toml");
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn validate_succeeds_on_a_well_formed_policy() {
    let body = r#"
inherits = "secure-defaults"

[filesystem]
read_allow = ["src/**"]
"#;
    let path = write_policy("validate_ok", body);
    let out = Command::new(BIN)
        .args(["policy", "validate"])
        .arg(&path)
        .output()
        .expect("spawn denyx");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("OK:"), "{stdout}");
    assert!(
        stdout.contains("1 capability"),
        "expected derivation count: {stdout}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn validate_fails_on_self_writable_policy() {
    // Policy lives at <dir>/denyx.toml with write_allow = ["**"];
    // since relative patterns anchor at the policy's parent dir,
    // ** matches the policy file itself — guard refuses.
    let body = r#"
[filesystem]
write_allow = ["**"]
"#;
    let path = write_policy("validate_self_writable", body);
    let out = Command::new(BIN)
        .args(["policy", "validate"])
        .arg(&path)
        .output()
        .expect("spawn denyx");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to load"),
        "expected SelfWritable error in stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn validate_fails_on_malformed_toml() {
    let path = write_policy("validate_bad", "[broken[][}}}");
    let out = Command::new(BIN)
        .args(["policy", "validate"])
        .arg(&path)
        .output()
        .expect("spawn denyx");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("validation failed"), "{stderr}");
    let _ = std::fs::remove_file(&path);
}

/// A misspelled key fails load, and the operator is told which key.
#[test]
fn misspelled_key_is_named_in_the_error() {
    let path = write_policy("typo", "[filesystem]\ndenny = [\"secret/**\"]\n");
    for sub in ["validate", "show"] {
        let out = Command::new(BIN)
            .args(["policy", sub])
            .arg(&path)
            .output()
            .expect("spawn denyx");
        assert!(!out.status.success(), "{sub}: typo accepted");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("denny"), "{sub}: key not named: {stderr}");
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn show_lists_effective_capabilities_and_populated_sections() {
    let body = r#"
inherits = "secure-defaults"
requires_approval = ["fs.delete"]

[filesystem]
read_allow  = ["src/**"]
write_allow = ["build/**"]

[subprocess]
allow_commands = ["git", "make"]

[subprocess.deny_args]
git = ["push --force"]

[tools.WebSearch]
capabilities = ["net.http_get"]
backend_url  = "https://api.duckduckgo.com/?format=json&q="

[runtime]
max_seconds = 30
"#;
    let path = write_policy("show", body);
    let out = Command::new(BIN)
        .args(["policy", "show"])
        .arg(&path)
        .output()
        .expect("spawn denyx");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);

    // Effective capabilities derived from populated sections.
    assert!(stdout.contains("[capabilities]"));
    assert!(stdout.contains("- fs.read"));
    assert!(stdout.contains("- fs.write"));
    assert!(stdout.contains("- subprocess.exec"));
    // fs.delete is in `requires_approval` for the test but is NOT a
    // derived capability (no delete_allow). Walk the lines to assert
    // it doesn't appear in the [capabilities] block specifically.
    let cap_block: String = stdout
        .split("\n\n")
        .find(|chunk| chunk.starts_with("[capabilities]"))
        .unwrap_or_default()
        .to_string();
    assert!(
        !cap_block.contains("fs.delete"),
        "[capabilities] block should not list fs.delete: {cap_block}"
    );

    // Sections rendered.
    assert!(stdout.contains("[filesystem].read_allow"));
    assert!(stdout.contains("- src/**"));
    assert!(stdout.contains("[subprocess].allow_commands"));
    assert!(stdout.contains("- git"));
    assert!(stdout.contains("[subprocess.deny_args]"));
    assert!(stdout.contains("[tools]"));
    assert!(stdout.contains("WebSearch"));
    assert!(stdout.contains("api.duckduckgo.com"));
    assert!(stdout.contains("[requires_approval]"));
    assert!(stdout.contains("[runtime]"));
    assert!(stdout.contains("max_seconds: 30"));

    // Inherited deny rules from secure-defaults are surfaced too.
    assert!(stdout.contains("/etc/passwd"));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn show_on_nonexistent_file_fails_cleanly() {
    let out = Command::new(BIN)
        .args(["policy", "show", "/nonexistent/denyx.toml"])
        .output()
        .expect("spawn denyx");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("load policy"), "{stderr}");
}

#[test]
fn show_handles_minimal_policy_without_panic() {
    // A policy with only `inherits` — every section is the
    // preset's default. Should still render without crashing.
    let body = r#"
inherits = "secure-defaults"
"#;
    let path = write_policy("show_minimal", body);
    let out = Command::new(BIN)
        .args(["policy", "show"])
        .arg(&path)
        .output()
        .expect("spawn denyx");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // No effective capabilities (preset has only deny lists).
    assert!(
        stdout.contains("(none"),
        "expected empty-cap notice: {stdout}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn release_check_distinguishes_blocked_grants_from_narrow_exceptions() {
    for (body, field) in [
        (
            "[filesystem]\nread_allow=['docs/**']\ndeny=['docs/private/**']",
            "",
        ),
        (
            "[filesystem]\nread_allow=['docs/**']\ndeny=['docs']",
            "filesystem.read_allow",
        ),
        (
            "inherits='secure-defaults'\n[filesystem]\nread_allow=['~/.ssh/**']",
            "filesystem.read_allow",
        ),
        (
            "[network]\nhttp_get_allow=['https://example.org/a']",
            "network.http_get_allow",
        ),
        (
            "[network]\nhttp_get_allow=['api.internal']\ndeny_hosts=['*.INTERNAL.']",
            "network.http_get_allow",
        ),
        (
            "[environment]\nallow_vars=['DENYX_AUTH_TOKEN']",
            "environment.allow_vars",
        ),
        ("[runtime]\nmax_seconds=0", "runtime.max_seconds"),
        (
            "[runtime]\nmax_total_calls=1\n[runtime.max_calls_per_capability]\n'fs.read'=2",
            "runtime.max_calls_per_capability",
        ),
    ] {
        let path = write_policy("release", body);
        let out = Command::new(BIN)
            .args(["policy", "validate", "--release"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            field.is_empty(),
            "{body}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(field),
            "{body}"
        );
    }
}
