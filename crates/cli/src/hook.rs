//! `denyx hook` — a `PreToolUse`-shaped authorization endpoint that
//! lets an agentic host (Claude Code today; opencode's
//! `tool.execute.before` plugin hook speaks a different transport
//! but the same idea) delegate its OWN native tool calls (`Bash`,
//! `Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`) to the same
//! policy engine `denyx run` enforces on Starlark scripts — without
//! requiring the model to learn the Starlark DSL or route through
//! MCP at all.
//!
//! This is a genuinely different trust boundary than `denyx run`,
//! and a narrower one. Read this before wiring it in:
//!
//! - **No cross-call information-flow control.** `denyx run`'s
//!   `local_only_*` taint tracking works because one Starlark
//!   script's whole execution stays inside one process's memory.
//!   This hook answers ONE tool call at a time, with no session-
//!   spanning state; it cannot detect "a value read via `Read` two
//!   tool-calls ago is now embedded in this `Bash` command." It
//!   gives you the capability gate (which paths / commands / hosts
//!   are reachable at all), not the redaction layer. See
//!   `docs/security-pentest-r3-argv0-and-chunking.md`'s discussion
//!   of this trade-off.
//! - **`Bash` commands containing shell composition are refused
//!   outright**, not parsed. `;`, `|`, `&`, `` ` ``, `<`, `>`, `$`,
//!   and newlines all trigger an unconditional deny. Denyx's
//!   Starlark `subprocess.exec` has never accepted shell syntax
//!   either — argv arrays only — so this isn't a new restriction,
//!   it's the same one applied to a raw command string instead of
//!   an argv array. A hand-rolled quote-aware shell grammar is
//!   exactly the kind of subtly-wrong parser that turns into a
//!   policy bypass; over-denying is the safe failure mode here.
//! - **Exit codes.** Return 0 for confirmed allow and 2 on denial or
//!   internal errors. A default Claude Code hook can time out without a
//!   veto. Supported clients can set onFailure to block. See the separate
//!   managed route in docs/managed-claude.md.
//! - **Field names for `tool_input` are inferred from Claude Code's
//!   documented hook payload shape as of this writing** (`command`
//!   for Bash, `file_path` for Read/Write/Edit, `path` for
//!   Glob/Grep, `url` for WebFetch). Anthropic controls this schema
//!   and can change it; an unrecognized or missing field fails
//!   closed (denies), which is safe but not useful — verify against
//!   a real hook payload on your Claude Code version before relying
//!   on this in production.
//! - **Unmapped tools are denied, not passed through.** `WebSearch`,
//!   `Task`, and any tool this module doesn't explicitly recognize
//!   are refused. Extend `translate_and_check` deliberately; don't
//!   default new tools to allow.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use denyx_host::{AuditEvent, AuditSink, AuditStatus, JsonlAuditSink};
use denyx_policy::Policy;
use serde_json::Value;

#[derive(Parser, Debug)]
pub struct HookArgs {
    /// Native adapter. Non-Claude adapters support Observe only.
    #[arg(long, value_enum, requires = "config")]
    pub host: Option<crate::modules::NativeHost>,
    /// Opt in to a modular profile. Neutral decisions preserve host permissions.
    #[arg(long,conflicts_with_all=["policy","audit_log","daemon_socket","task_id"])]
    pub config: Option<PathBuf>,
    /// Path to the policy TOML file. If omitted, falls back to the
    /// built-in `secure-defaults` baseline (denies every fs / net /
    /// subprocess capability) — same fail-closed default as `denyx
    /// run` without `--policy`.
    #[arg(short, long)]
    pub policy: Option<PathBuf>,

    /// Append audit events to this file (JSON Lines). Defaults to
    /// stderr, which most hook configurations discard on a clean
    /// allow — pass an explicit path to keep a real trail across
    /// invocations (each `denyx hook` call is a fresh process; the
    /// audit chain resumes from the file's existing tail, same as
    /// `denyx run --audit-log`).
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Task id stamped into audit events. Defaults to "hook";
    /// pass the host's session id (available on the hook request as
    /// `session_id`) via a wrapper script if you want per-session
    /// grouping in the audit log. Ignored when a request is
    /// successfully served by a daemon (`--daemon-socket`) — the
    /// daemon stamps its own fixed `--task-id` from `denyx hook-daemon
    /// start`, since the wire protocol doesn't carry per-request
    /// overrides. See `hook_daemon` module doc.
    #[arg(long, default_value = "hook")]
    pub task_id: String,

    /// Unix socket path of a running `denyx hook-daemon` (see `denyx
    /// hook-daemon start`). If given and the daemon is reachable, the
    /// request is delegated to it — skipping this process's own
    /// policy parse, which is `denyx hook`'s dominant per-call cost
    /// and the main reason a slow invocation could ever approach a
    /// calling harness's hook timeout (Claude Code's `PreToolUse`
    /// hooks can fail open on timeout by default — see this module's top-level doc).
    /// If the daemon is unreachable (not started, crashed, stale
    /// socket file) this process transparently falls back to
    /// evaluating the request itself with ITS OWN `--policy`/
    /// `--audit-log`/`--task-id` — daemon availability only affects
    /// latency, never correctness of an individual invocation. It
    /// DOES mean the daemon's fixed policy must be kept consistent
    /// with what direct-mode invocations would use; see `denyx
    /// hook-daemon start`'s docs.
    #[arg(long)]
    pub daemon_socket: Option<PathBuf>,
}

/// Run `denyx hook` and terminate the process directly. Never
/// returns — this subcommand owns its own exit-code contract (see
/// module doc) and must not flow through the generic CLI
/// exit-code mapper in `main.rs`, which maps errors to codes 1/3/4/
/// 5/6 that Claude Code's hook contract treats as "non-blocking."
pub fn run_and_exit(args: HookArgs) -> ! {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(&args)));
    match outcome {
        Ok(Ok(())) => std::process::exit(0),
        Ok(Err(reason)) => {
            eprintln!("denyx hook: DENY — {reason}");
            std::process::exit(2);
        }
        Err(panic) => {
            let msg = panic_message(&panic);
            eprintln!("denyx hook: DENY — internal error (panic), failing closed: {msg}");
            std::process::exit(2);
        }
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = panic.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// One authorization outcome for a translated tool call.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Allow,
    Deny(String),
}

/// Read one `PreToolUse` request from stdin and either delegate it to
/// a running daemon (`--daemon-socket`, see `hook_daemon` module doc
/// for the wire protocol and its trade-offs) or evaluate it directly
/// in-process — falling back to direct evaluation automatically if
/// the daemon is configured but unreachable, so daemon availability
/// is purely a latency optimization, never a new failure mode.
fn execute(args: &HookArgs) -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("failed to read stdin: {e}"))?;

    if let Some(socket_path) = &args.daemon_socket {
        if let Ok(response) = crate::hook_daemon::client_request(socket_path, &input) {
            return match response {
                Ok(output) => {
                    println!("{output}");
                    Ok(())
                }
                Err(reason) => Err(reason),
            };
        }
        // Daemon configured but unreachable (not started, crashed,
        // stale socket file) — fall back to direct evaluation below
        // using this process's own args, exactly as if
        // --daemon-socket had never been passed.
    }

    let request: Value =
        serde_json::from_str(&input).map_err(|e| format!("malformed JSON on stdin: {e}"))?;
    if let Some(path) = &args.config {
        let response = crate::modules::hook(
            path,
            &request,
            args.host.unwrap_or(crate::modules::NativeHost::Claude),
        )
        .map_err(|e| format!("{e:#}"))?;
        println!("{response}");
        return Ok(());
    }
    let policy = load_policy(args.policy.as_deref())?;
    denyx_host::team::guard(&policy).map_err(|e| e.to_string())?;
    let audit = build_audit_sink(args, &policy);
    let audit = denyx_host::provider::Revision::from_path(&policy, args.policy.as_deref())
        .map_err(|e| e.to_string())?
        .wrap(audit);
    match handle_request(&policy, &audit, &args.task_id, &request) {
        Ok(output) => {
            println!("{output}");
            Ok(())
        }
        Err(reason) => Err(reason),
    }
}

/// Core request handler shared by the direct (in-process) path and
/// the daemon server (`hook_daemon::cmd_start`): translate the
/// request into a Denyx capability check, emit an audit event, and
/// return either the ALLOW decision's JSON payload (caller prints it
/// to stdout and exits 0) or the deny reason (caller exits 2 without
/// printing JSON — exit code alone is the hard-deny signal; see
/// module doc). Returning the payload rather than printing it
/// directly is what lets the daemon send the exact same bytes back
/// over the wire instead of to its own stdout.
pub(crate) fn handle_request(
    policy: &Policy,
    audit: &Arc<dyn AuditSink>,
    task_id: &str,
    request: &Value,
) -> Result<String, String> {
    let tool_name = request
        .get("tool_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "request has no \"tool_name\" string field".to_string())?
        .to_string();
    let tool_input = request.get("tool_input").cloned().unwrap_or(Value::Null);

    let decision = translate_and_check(&tool_name, &tool_input, policy);
    emit_audit(audit, task_id, &tool_name, &tool_input, &decision);

    match decision {
        Decision::Allow => {
            let output = serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": "denyx policy permits this call",
                }
            });
            Ok(output.to_string())
        }
        Decision::Deny(reason) => Err(reason),
    }
}

pub(crate) fn load_policy(path: Option<&Path>) -> Result<Policy, String> {
    match path {
        Some(p) => Policy::load(p).map_err(|e| format!("failed to load policy {p:?}: {e}")),
        None => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            Policy::secure_defaults_at(cwd)
                .map_err(|e| format!("failed to load secure-defaults baseline: {e}"))
        }
    }
}

/// Map a native tool call onto the Denyx capability it corresponds
/// to and run the same policy check `denyx run`'s Starlark builtins
/// would. Unrecognized tools deny — see module doc on why this list
/// is deliberately not "default allow."
pub(crate) fn translate_and_check(
    tool_name: &str,
    tool_input: &Value,
    policy: &Policy,
) -> Decision {
    translate_with_match(tool_name, tool_input, policy, &mut None)
}

pub(crate) fn translate_with_match<'a>(
    tool_name: &str,
    tool_input: &Value,
    policy: &'a Policy,
    evidence: &mut Option<(&'static str, Option<&'a str>)>,
) -> Decision {
    use denyx_policy::FsAction;
    let mut check = |path: &Path, action| {
        let (result, rule) = policy.check_fs_with_rule(path, action);
        *evidence = Some(rule);
        result
    };
    match tool_name {
        "Read" | "NotebookRead" => {
            check_required_path(tool_input, "file_path", |p| check(p, FsAction::Read))
        }
        "Write" | "NotebookEdit" | "Edit" | "MultiEdit" => {
            check_required_path(tool_input, "file_path", |p| check(p, FsAction::Write))
        }
        "Glob" | "Grep" => check_optional_path(tool_input, "path", |p| check(p, FsAction::Read)),
        "WebFetch" => check_url(tool_input, policy),
        "Bash" => check_bash(tool_input, policy),
        other => Decision::Deny(format!(
            "denyx hook has no policy mapping for tool {other:?}; failing closed. \
             Add a mapping in crates/cli/src/hook.rs if this tool should be reachable."
        )),
    }
}

fn check_required_path(
    tool_input: &Value,
    field: &str,
    check: impl FnOnce(&Path) -> Result<PathBuf, denyx_policy::PolicyError>,
) -> Decision {
    match tool_input.get(field).and_then(|v| v.as_str()) {
        Some(path_str) => match check(Path::new(path_str)) {
            Ok(_) => Decision::Allow,
            Err(e) => Decision::Deny(e.to_string()),
        },
        None => Decision::Deny(format!(
            "tool_input has no string field {field:?}; failing closed"
        )),
    }
}

fn check_optional_path(
    tool_input: &Value,
    field: &str,
    check: impl FnOnce(&Path) -> Result<PathBuf, denyx_policy::PolicyError>,
) -> Decision {
    let owned_cwd;
    let path: &Path = match tool_input.get(field).and_then(|v| v.as_str()) {
        Some(s) => Path::new(s),
        None => {
            owned_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            &owned_cwd
        }
    };
    match check(path) {
        Ok(_) => Decision::Allow,
        Err(e) => Decision::Deny(e.to_string()),
    }
}

fn check_url(tool_input: &Value, policy: &Policy) -> Decision {
    match tool_input.get("url").and_then(|v| v.as_str()) {
        Some(url) => match policy.check_http_get(url) {
            Ok(_) => Decision::Allow,
            Err(e) => Decision::Deny(e.to_string()),
        },
        None => Decision::Deny("tool_input has no string field \"url\"; failing closed".into()),
    }
}

fn check_bash(tool_input: &Value, policy: &Policy) -> Decision {
    let Some(command) = tool_input.get("command").and_then(|v| v.as_str()) else {
        return Decision::Deny("tool_input has no string field \"command\"; failing closed".into());
    };
    if let Some(bad_char) = find_shell_composition(command) {
        return Decision::Deny(format!(
            "denyx hook does not evaluate shell composition (found {bad_char:?} in the \
             command); only single simple commands are supported in hook mode. Denyx's \
             Starlark subprocess.exec model never accepts shell syntax either — this is \
             the same restriction, not a new one."
        ));
    }
    let argv = match tokenize_simple_command(command) {
        Ok(argv) => argv,
        Err(e) => return Decision::Deny(format!("could not parse command as a simple argv: {e}")),
    };
    if argv.is_empty() {
        return Decision::Deny("empty command".into());
    }
    if let Err(e) = policy.check_subprocess_command(&argv[0]) {
        return Decision::Deny(e.to_string());
    }
    if let Err(e) = policy.check_subprocess_args(&argv) {
        return Decision::Deny(e.to_string());
    }
    if let Err(e) = policy.check_subprocess_argv_paths(&argv) {
        return Decision::Deny(e.to_string());
    }
    Decision::Allow
}

/// Conservative shell-metacharacter detector. If ANY of these bytes
/// appear anywhere in the raw command string — including inside
/// quotes — refuse to evaluate it as a policy-checkable argv. Being
/// quote-aware here would require a correct, complete shell
/// grammar; getting that subtly wrong is exactly the kind of bug
/// that turns into a policy bypass, so this deliberately over-denies
/// (a legitimate quoted `;` in a string argument gets refused too)
/// rather than risk under-denying.
fn find_shell_composition(command: &str) -> Option<char> {
    const METACHARACTERS: &[char] = &[';', '|', '&', '`', '<', '>', '$', '\n'];
    command.chars().find(|c| METACHARACTERS.contains(c))
}

/// Split a command into argv, honoring single and double quotes.
/// Only ever called after `find_shell_composition` has confirmed
/// there is no shell syntax to expand, so this only needs to handle
/// literal word-splitting — no variable expansion, no globbing, no
/// backslash escapes outside double quotes.
pub(crate) fn tokenize_simple_command(command: &str) -> Result<Vec<String>, String> {
    let mut argv = Vec::new();
    let mut chars = command.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            match c {
                '\'' => {
                    chars.next();
                    loop {
                        match chars.next() {
                            Some('\'') => break,
                            Some(c) => word.push(c),
                            None => return Err("unterminated single quote".into()),
                        }
                    }
                }
                '"' => {
                    chars.next();
                    loop {
                        match chars.next() {
                            Some('"') => break,
                            Some('\\') => match chars.next() {
                                Some(c2) => word.push(c2),
                                None => return Err("unterminated escape in double quote".into()),
                            },
                            Some(c) => word.push(c),
                            None => return Err("unterminated double quote".into()),
                        }
                    }
                }
                _ => {
                    word.push(c);
                    chars.next();
                }
            }
        }
        argv.push(word);
    }
    Ok(argv)
}

fn emit_audit(
    audit: &Arc<dyn AuditSink>,
    task_id: &str,
    tool_name: &str,
    tool_input: &Value,
    decision: &Decision,
) {
    let (status, detail) = match decision {
        Decision::Allow => (
            AuditStatus::Allowed,
            serde_json::json!({ "source": "denyx-hook", "tool_input": tool_input }),
        ),
        Decision::Deny(reason) => (
            AuditStatus::Denied,
            serde_json::json!({ "source": "denyx-hook", "tool_input": tool_input, "reason": reason }),
        ),
    };
    audit.emit(AuditEvent {
        meta: denyx_host::audit::EventMeta {
            kind: "hook_attempt".into(),
            outcome: Some("unknown".into()),
            ..denyx_host::audit::EventMeta::new()
        },
        ts: denyx_host::audit::now_iso(),
        task_id: task_id.to_string(),
        step: 1,
        capability: format!("hook.{tool_name}"),
        status,
        detail,
    });
}

fn build_audit_sink(args: &HookArgs, policy: &Policy) -> Arc<dyn AuditSink> {
    build_audit_sink_for(args.audit_log.as_deref(), policy)
}

/// Shared by the direct path (`build_audit_sink`, sourcing the path
/// from `HookArgs`) and the daemon (`hook_daemon::run`, sourcing it
/// from `HookDaemonStartArgs`) — same fallback-to-stderr posture as
/// `denyx run --audit-log` either way.
pub(crate) fn build_audit_sink_for(
    audit_log: Option<&Path>,
    policy: &Policy,
) -> Arc<dyn AuditSink> {
    let Some(path) = audit_log else {
        return Arc::new(JsonlAuditSink::stderr());
    };
    // Refuse to write to a path the policy itself would let the agent
    // reach (an agent that can read/write/delete its own audit trail
    // can forge or erase history). Fall back to stderr rather than
    // silently drop the event.
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if policy.guard_audit_log(&canon).is_err() {
        return Arc::new(JsonlAuditSink::stderr());
    }
    match JsonlAuditSink::file(path) {
        Ok(sink) => Arc::new(sink),
        Err(_) => Arc::new(JsonlAuditSink::stderr()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(toml: &str) -> Policy {
        let file = denyx_policy::PolicyFile::from_toml_str(toml).unwrap();
        Policy::from_file(file, std::env::temp_dir()).unwrap()
    }

    // ---- tokenize_simple_command ------------------------------------

    #[test]
    fn tokenize_splits_on_whitespace() {
        assert_eq!(
            tokenize_simple_command("cat file.txt").unwrap(),
            vec!["cat", "file.txt"]
        );
    }

    #[test]
    fn tokenize_handles_single_quotes() {
        assert_eq!(
            tokenize_simple_command("cat 'my file.txt'").unwrap(),
            vec!["cat", "my file.txt"]
        );
    }

    #[test]
    fn tokenize_handles_double_quotes_with_escape() {
        assert_eq!(
            tokenize_simple_command(r#"git commit -m "say \"hi\"""#).unwrap(),
            vec!["git", "commit", "-m", "say \"hi\""]
        );
    }

    #[test]
    fn tokenize_errors_on_unterminated_quote() {
        assert!(tokenize_simple_command("cat 'unterminated").is_err());
    }

    #[test]
    fn tokenize_empty_command_yields_empty_argv() {
        assert_eq!(
            tokenize_simple_command("   ").unwrap(),
            Vec::<String>::new()
        );
    }

    // ---- find_shell_composition --------------------------------------

    #[test]
    fn shell_composition_detects_each_metacharacter() {
        for sample in [
            "cat a; rm -rf /",
            "cat a | grep b",
            "cat a && echo done",
            "echo `whoami`",
            "cat < secret",
            "cat a > /etc/passwd",
            "echo $(whoami)",
            "cat a\nrm -rf /",
        ] {
            assert!(
                find_shell_composition(sample).is_some(),
                "expected shell composition to be detected in {sample:?}"
            );
        }
    }

    #[test]
    fn shell_composition_allows_simple_commands() {
        for sample in ["cat file.txt", "git status", "echo hello world"] {
            assert!(
                find_shell_composition(sample).is_none(),
                "did not expect shell composition in {sample:?}"
            );
        }
    }

    // ---- translate_and_check: per-tool mapping -------------------------

    #[test]
    fn read_allowed_path_is_allow() {
        let dir = std::env::temp_dir().join(format!("denyx_hook_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ok.txt");
        std::fs::write(&file, "x").unwrap();
        let abs = dir.to_string_lossy().replace('\\', "/");
        let p = policy(&format!(
            r#"
[filesystem]
read_allow = ["{abs}/**"]
"#
        ));
        let input = serde_json::json!({ "file_path": file.to_string_lossy() });
        assert_eq!(translate_and_check("Read", &input, &p), Decision::Allow);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_denied_path_is_deny() {
        let p = policy(
            r#"
[filesystem]
read_allow = ["/tmp/nowhere/**"]
"#,
        );
        let input = serde_json::json!({ "file_path": "/etc/passwd" });
        assert!(matches!(
            translate_and_check("Read", &input, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn read_missing_file_path_field_is_deny() {
        let p = policy("");
        let input = serde_json::json!({ "not_file_path": "/etc/passwd" });
        assert!(matches!(
            translate_and_check("Read", &input, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn write_and_edit_use_check_fs_write() {
        let dir = std::env::temp_dir().join(format!("denyx_hook_test_w_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let abs = dir.to_string_lossy().replace('\\', "/");
        let p = policy(&format!(
            r#"
[filesystem]
write_allow = ["{abs}/**"]
"#
        ));
        let target = dir.join("new.txt");
        let input = serde_json::json!({ "file_path": target.to_string_lossy() });
        assert_eq!(translate_and_check("Write", &input, &p), Decision::Allow);
        assert_eq!(translate_and_check("Edit", &input, &p), Decision::Allow);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_without_path_field_falls_back_to_cwd() {
        // No [filesystem] section at all -> secure-defaults-shaped
        // empty policy denies everything, including cwd. This just
        // confirms the fallback path is exercised (denies, doesn't
        // panic) rather than skipping the check for a missing field.
        let p = policy("");
        let input = serde_json::json!({ "pattern": "*.rs" });
        assert!(matches!(
            translate_and_check("Glob", &input, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn webfetch_checks_against_http_get_allow() {
        let p = policy(
            r#"
[network]
http_get_allow = ["api.github.com"]
"#,
        );
        let ok = serde_json::json!({ "url": "https://api.github.com/repos/x" });
        let bad = serde_json::json!({ "url": "https://evil.example.com/" });
        assert_eq!(translate_and_check("WebFetch", &ok, &p), Decision::Allow);
        assert!(matches!(
            translate_and_check("WebFetch", &bad, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn bash_simple_allowed_command_is_allow() {
        let p = policy(
            r#"
[subprocess]
allow_commands = ["echo"]
"#,
        );
        let input = serde_json::json!({ "command": "echo hello world" });
        assert_eq!(translate_and_check("Bash", &input, &p), Decision::Allow);
    }

    #[test]
    fn bash_command_not_in_allowlist_is_deny() {
        let p = policy(
            r#"
[subprocess]
allow_commands = ["echo"]
"#,
        );
        let input = serde_json::json!({ "command": "cat /etc/passwd" });
        assert!(matches!(
            translate_and_check("Bash", &input, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn bash_shell_composition_is_always_deny_even_if_commands_allowed() {
        let p = policy(
            r#"
[subprocess]
allow_commands = ["cat", "rm"]
"#,
        );
        for cmd in [
            "cat /tmp/x; rm -rf /",
            "cat /tmp/x | rm -rf /",
            "cat $(echo /etc/passwd)",
        ] {
            let input = serde_json::json!({ "command": cmd });
            assert!(
                matches!(translate_and_check("Bash", &input, &p), Decision::Deny(_)),
                "expected deny for composed command: {cmd:?}"
            );
        }
    }

    #[test]
    fn bash_argv0_path_shadow_is_still_caught_via_argv_paths_check() {
        // Regression guard for the round-3 argv[0] finding: hook mode
        // reuses check_subprocess_argv_paths, so a path-shaped argv[0]
        // outside the filesystem allow list must still be denied.
        let p = policy(
            r#"
[subprocess]
allow_commands = ["cat"]
"#,
        );
        let input = serde_json::json!({ "command": "/tmp/evil/cat /tmp/x" });
        assert!(matches!(
            translate_and_check("Bash", &input, &p),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn unmapped_tool_is_deny_not_allow() {
        let p = policy(
            r#"
[network]
http_get_allow = ["*"]
"#,
        );
        let input = serde_json::json!({ "query": "anything" });
        assert!(matches!(
            translate_and_check("WebSearch", &input, &p),
            Decision::Deny(_)
        ));
    }
}
