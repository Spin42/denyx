//! A PreToolUse attempt has no execution outcome. The adapter may veto
//! or ask, but it never grants permission on behalf of the host.
use super::{read, Feature, NativeHost, Setup};
use anyhow::{bail, ensure, Context, Result};
use denyx_host::profile::{destinations, fingerprint};
use denyx_host::{AuditEvent, AuditStatus};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

fn capability(host: NativeHost, name: &str) -> &'static str {
    match (host, name) {
        (NativeHost::Hermes, "read_file" | "search_files")
        | (NativeHost::Opencode, "read" | "glob" | "grep" | "list") => return "fs.read",
        (NativeHost::Hermes, "write_file" | "patch")
        | (NativeHost::Opencode, "write" | "edit" | "apply_patch")
        | (NativeHost::Codex, "apply_patch" | "apply_patch_tool") => return "fs.write",
        (NativeHost::Hermes, "terminal")
        | (NativeHost::Opencode, "bash")
        | (NativeHost::Codex, "shell" | "shell_command" | "exec_command") => {
            return "subprocess.exec"
        }
        (NativeHost::Opencode, "webfetch") => return "net.http_get",
        _ => {}
    }
    match name {
        "Read" | "NotebookRead" | "Glob" | "Grep" => "fs.read",
        "Write" | "NotebookEdit" | "Edit" | "MultiEdit" => "fs.write",
        "WebFetch" => "net.http_get",
        "Bash" => "subprocess.exec",
        _ => "unmapped",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Unchecked,
    Permit,
    Refuse(&'static str),
    Approval,
}

fn evaluate<'a>(
    setup: &'a Setup,
    name: &str,
    input: &Value,
    cap: &str,
    evidence: &mut Option<(&'static str, Option<&'a str>)>,
) -> Verdict {
    use crate::hook::{tokenize_simple_command, translate_with_match, Decision};
    let Some(policy) = &setup.policy else {
        return Verdict::Unchecked;
    };
    if policy.check_function(cap).is_err() {
        return Verdict::Refuse("capability");
    }
    if !matches!(
        translate_with_match(name, input, policy, evidence),
        Decision::Allow
    ) {
        return Verdict::Refuse("resource");
    }
    // Native tools cannot supply the runtime's local-only output controls.
    let mut approval = policy.requires_approval(cap);
    match cap {
        "fs.read" => {
            let path = input["file_path"]
                .as_str()
                .or_else(|| input["path"].as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| setup.root.clone());
            if !matches!(policy.check_fs_read(&path), Ok(p) if !policy.fs_read_is_local_only(&p)) {
                return Verdict::Refuse("native_constraint");
            }
        }
        "net.http_get" => {
            if !matches!(policy.check_http_get(input["url"].as_str().unwrap_or_default()),Ok(url) if !policy.host_is_local_only(url.host_str().unwrap_or_default()))
            {
                return Verdict::Refuse("native_constraint");
            }
        }
        "subprocess.exec" => {
            let Ok(args) = tokenize_simple_command(input["command"].as_str().unwrap_or_default())
            else {
                return Verdict::Refuse("native_constraint");
            };
            if args.is_empty() || policy.subprocess_is_local_only(&args[0]) {
                return Verdict::Refuse("native_constraint");
            }
            approval |= policy.subprocess_argv_requires_approval(&args).is_some();
        }
        _ => {}
    }
    if approval {
        Verdict::Approval
    } else {
        Verdict::Permit
    }
}

pub(super) fn hook(setup: &Setup, request: &Value, host: NativeHost) -> Result<String> {
    let start = std::time::Instant::now();
    ensure!(
        setup.enabled(Feature::Observe),
        "native observation disabled for this profile"
    );
    let name = request["tool_name"].as_str().context("missing tool_name")?;
    ensure!(
        host == NativeHost::Claude || !setup.enabled(Feature::Policy),
        "{} adapter supports observation only",
        host.name()
    );
    let cap = capability(host, name);
    setup.revision.acknowledge()?;
    let mut evidence = None;
    let verdict = evaluate(setup, name, &request["tool_input"], cap, &mut evidence);
    let enforcing = setup.enabled(Feature::Enforce);
    let decision = match (verdict, enforcing) {
        (Verdict::Unchecked, _) => "not_evaluated",
        (Verdict::Permit, _) => "pass",
        (Verdict::Refuse(_), false) => "would_deny",
        (Verdict::Approval, false) => "would_ask",
        (Verdict::Approval, true) if setup.enabled(Feature::Approval) => "ask",
        _ => "deny",
    };
    let session = request["session_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(fingerprint)
        .unwrap_or_else(|| "unknown".into());
    let mut event = AuditEvent {
        meta: denyx_host::audit::EventMeta {
            kind: "hook_attempt".into(),
            outcome: Some("unknown".into()),
            ..denyx_host::audit::EventMeta::new()
        },
        ts: denyx_host::audit::now_iso(),
        task_id: session,
        step: 1,
        capability: cap.to_string(),
        status: if decision == "deny" {
            AuditStatus::Denied
        } else {
            AuditStatus::Observed
        },
        detail: json!({"source":"pre_tool_use","decision":decision,"mode":setup.config.mode(),"enforced":enforcing,"outcome":"unknown"}),
    };
    event
        .meta
        .fields
        .insert("adapter".into(), json!(format!("{}_hook", host.name())));
    let check = match verdict {
        Verdict::Refuse(check) => check,
        Verdict::Approval => "approval",
        Verdict::Unchecked => "unchecked",
        Verdict::Permit => "pass",
    };
    event.meta.fields.insert("check".into(), json!(check));
    // A native constraint or an approval can override a filesystem grant.
    if let (Some(rule), Verdict::Permit | Verdict::Refuse("resource")) = (evidence, verdict) {
        event = event.file_match(rule);
    }
    event.describe(&request["tool_input"]);
    event.elapsed(start);
    denyx_host::delivery::admit(destinations(setup)?.send(event))?;
    if !enforcing {
        eprintln!("denyx {} {cap} {decision}", setup.config.mode());
    }
    match decision {
        "deny"=>bail!("{cap} refused by Denyx"),
        "ask"=>Ok(json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Denyx policy requires approval"}}).to_string()),
        _=>Ok("{}".into()),
    }
}

pub(super) fn history(path: &Path) -> Result<()> {
    read(path)?;
    let log = std::path::absolute(path)?
        .with_file_name(".denyx")
        .join("events.jsonl");
    if !log.try_exists()? {
        println!("No local events recorded.");
        return Ok(());
    }
    ensure!(denyx_host::verify_chain(&log)?.ok(), "invalid audit chain");
    let mut counts = BTreeMap::new();
    for line in BufReader::new(fs::File::open(log)?).lines() {
        let event: AuditEvent = serde_json::from_str(&line?)?;
        let decision = event.detail["decision"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{:?}", event.status));
        let adapter = event
            .meta
            .fields
            .get("adapter")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .trim_end_matches("_hook")
            .to_string();
        *counts
            .entry((adapter, event.task_id, event.capability, decision))
            .or_insert(0_u64) += 1;
    }
    println!("Adapter  Session  Capability  Decision  Count");
    for ((adapter, id, cap, decision), count) in counts {
        println!(
            "{adapter:?}  {:?}  {:?}  {:?}  {count}",
            id.chars().take(12).collect::<String>(),
            cap,
            decision
        );
    }
    Ok(())
}
