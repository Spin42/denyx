//! Runtime-independent authorization, confirmation, IO, flow checks and audit.
//! Native Starlark and Wasmtime adapters only marshal arguments and errors.
use super::*;

pub(super) fn fs_read(ctx: &HostCtx, path: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("fs.read")?;
    let started = std::time::Instant::now();
    let (decision, rule) = ctx
        .policy
        .check_fs_with_rule(Path::new(path), denyx_policy::FsAction::Read);
    match decision {
        Ok(resolved) => {
            ctx.require_confirm("fs.read", format!("fs.read: {}", resolved.display()))?;
            let result = files::read(&resolved, None);
            if let Ok(content) = result.as_ref() {
                if ctx.policy.fs_read_is_local_only(&resolved) {
                    ctx.local_read(content);
                }
            }
            let mut event = AuditEvent::fs(
                &ctx.task_id,
                step,
                "fs.read",
                &resolved,
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            Ok(result?)
        }
        Err(e) => {
            let msg = e.to_string();
            let mut event =
                AuditEvent::denied(&ctx.task_id, step, "fs.read", &format!("path={path}"), &msg)
                    .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn fs_read_range(
    ctx: &HostCtx,
    path: &str,
    offset: u64,
    limit: u64,
) -> anyhow::Result<String> {
    let step = ctx.begin_call("fs.read")?;
    let started = std::time::Instant::now();
    let (decision, rule) = ctx
        .policy
        .check_fs_with_rule(Path::new(path), denyx_policy::FsAction::Read);
    match decision {
        Ok(resolved) => {
            ctx.require_confirm(
                "fs.read",
                format!("read_range {} [{offset}..+{limit}]", resolved.display()),
            )?;
            let result = files::read(&resolved, Some((offset, limit)));
            if let Ok(content) = result.as_ref() {
                if ctx.policy.fs_read_is_local_only(&resolved) {
                    ctx.local_read(content);
                }
            }
            let mut event = AuditEvent::fs(
                &ctx.task_id,
                step,
                "fs.read",
                &resolved,
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            Ok(result?)
        }
        Err(e) => {
            let msg = e.to_string();
            let mut event =
                AuditEvent::denied(&ctx.task_id, step, "fs.read", &format!("path={path}"), &msg)
                    .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn fs_write(ctx: &HostCtx, path: &str, content: &str) -> anyhow::Result<()> {
    let step = ctx.begin_call("fs.write")?;
    let started = std::time::Instant::now();
    let (decision, rule) = ctx
        .policy
        .check_fs_with_rule(Path::new(path), denyx_policy::FsAction::Write);
    match decision {
        Ok(resolved) => {
            // Arg-side IFC: fs.write has no local_only_write
            // class — any write target is host-visible. So if
            // either the path or the content carries tainted
            // bytes, refuse rather than scrub.
            let summary = format!("write {} ({} bytes)", resolved.display(), content.len());
            ctx.enforce_outbound_taint(
                "fs.write",
                step,
                &summary,
                &[("path", path), ("content", content)],
            )?;
            ctx.require_confirm("fs.write", summary)?;
            let result = files::write(&resolved, content.as_bytes());
            let mut event = AuditEvent::fs(
                &ctx.task_id,
                step,
                "fs.write",
                &resolved,
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            result?;
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            let mut event = AuditEvent::denied(
                &ctx.task_id,
                step,
                "fs.write",
                &format!("path={path}"),
                &msg,
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn fs_delete(ctx: &HostCtx, path: &str) -> anyhow::Result<()> {
    let step = ctx.begin_call("fs.delete")?;
    let started = std::time::Instant::now();
    let (decision, rule) = ctx
        .policy
        .check_fs_with_rule(Path::new(path), denyx_policy::FsAction::Delete);
    match decision {
        Ok(resolved) => {
            let summary = format!("delete {}", resolved.display());
            // Arg-side IFC: deleting a path whose name encodes
            // tainted bytes is a covert exfil channel (the
            // attacker observes filesystem mutations to recover
            // the secret). Refuse.
            ctx.enforce_outbound_taint("fs.delete", step, &summary, &[("path", path)])?;
            ctx.require_confirm("fs.delete", summary)?;
            let result = files::delete(&resolved);
            let mut event = AuditEvent::fs(
                &ctx.task_id,
                step,
                "fs.delete",
                &resolved,
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            result?;
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            let mut event = AuditEvent::denied(
                &ctx.task_id,
                step,
                "fs.delete",
                &format!("path={path}"),
                &msg,
            )
            .file_match(rule);
            event.elapsed(started);
            ctx.emit(event);
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn subprocess_exec(ctx: &HostCtx, argv: Vec<String>) -> anyhow::Result<String> {
    let step = ctx.begin_call("subprocess.exec")?;
    if argv.is_empty() {
        let msg = "subprocess.exec: empty argv".to_string();
        ctx.emit(AuditEvent::denied(
            &ctx.task_id,
            step,
            "subprocess.exec",
            "",
            "empty argv",
        ));
        ctx.capture(CapturedKind::Policy, &msg);
        return Err(DenyxError::Policy(msg).into());
    }
    if let Err(e) = ctx.policy.check_subprocess_command(&argv[0]) {
        let msg = e.to_string();
        ctx.emit(AuditEvent::denied(
            &ctx.task_id,
            step,
            "subprocess.exec",
            &format!("argv={:?}", argv),
            &msg,
        ));
        ctx.capture(CapturedKind::Policy, &msg);
        return Err(e.into());
    }
    if let Err(e) = ctx.policy.check_subprocess_args(&argv) {
        let msg = e.to_string();
        ctx.emit(AuditEvent::denied(
            &ctx.task_id,
            step,
            "subprocess.exec",
            &format!("argv={:?}", argv),
            &msg,
        ));
        ctx.capture(CapturedKind::Policy, &msg);
        return Err(e.into());
    }
    // Path-gate every argv element that looks like a path,
    // INCLUDING argv[0] itself — closes both the "cat /etc/passwd"
    // loophole (an allowed binary reaching files the script
    // couldn't via fs.read/fs.write) and the round-3 pentest
    // finding where a path-shaped argv[0] (e.g.
    // "/tmp/attacker/cat") matched `allow_commands` on basename
    // alone and executed an arbitrary file.
    if let Err(e) = ctx.policy.check_subprocess_argv_paths(&argv) {
        let msg = e.to_string();
        ctx.emit(AuditEvent::denied(
            &ctx.task_id,
            step,
            "subprocess.exec",
            &format!("argv={:?}", argv),
            &msg,
        ));
        ctx.capture(CapturedKind::Policy, &msg);
        return Err(e.into());
    }
    // Arg-side IFC: if the command is *not* local-only, no argv
    // element may carry tainted bytes. Local-only commands
    // (e.g. a curl-into-the-LAN-only binary) are allowed to
    // receive secrets because their output is also tainted, so
    // the value can't escape via that channel.
    let cmd_summary = argv.join(" ");
    if !ctx.policy.subprocess_is_local_only(&argv[0]) {
        let pairs: Vec<(String, String)> = argv
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("argv[{i}]"), v.clone()))
            .collect();
        let pair_refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(l, v)| (l.as_str(), v.as_str()))
            .collect();
        ctx.enforce_outbound_taint(
            "subprocess.exec",
            step,
            &format!("exec: {}", cmd_summary),
            &pair_refs,
        )?;
    }
    // Capability-level requires_approval already prompts for
    // every subprocess.exec call. Per-argv requires_approval_args
    // is the finer-grained path: when the capability-level list
    // does NOT include subprocess.exec, the runtime still prompts
    // on argv patterns the operator marked sensitive (e.g. only
    // `git push` and `git reset --hard`, not every git call).
    //
    // If both are set, the capability-level catch-all wins (it
    // already fires the hook); the per-argv check is then a
    // no-op so the operator doesn't see two prompts back-to-back.
    if ctx.policy.requires_approval("subprocess.exec") {
        ctx.require_confirm("subprocess.exec", format!("exec: {}", cmd_summary))?;
    } else if let Some(matched) = ctx.policy.subprocess_argv_requires_approval(&argv) {
        ctx.require_confirm_unconditional(
                "subprocess.exec",
                format!(
                    "exec: {cmd_summary} (matches [subprocess.requires_approval_args] pattern {matched:?})"
                ),
            )?;
    }
    match child::run(&ctx.policy, &argv, ctx.start_time) {
        Ok(out) => {
            let ok = out.status.success();
            let body = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr_text = String::from_utf8_lossy(&out.stderr).to_string();
            if ctx.policy.subprocess_is_local_only(&argv[0]) {
                ctx.local_read(&body);
                ctx.local_read(&stderr_text);
            }
            ctx.emit(AuditEvent::subprocess(
                &ctx.task_id,
                step,
                &argv,
                out.status.code(),
                ok,
                None,
            ));
            if !ok {
                return Err(anyhow::anyhow!(
                    "subprocess.exec: non-zero exit ({:?}): {}",
                    out.status.code(),
                    stderr_text.trim()
                ));
            }
            Ok(body)
        }
        Err(e) => {
            ctx.emit(AuditEvent::subprocess(
                &ctx.task_id,
                step,
                &argv,
                None,
                false,
                Some(e.to_string()),
            ));
            if let DenyxError::RuntimeLimit(msg) = &e {
                ctx.capture(CapturedKind::RuntimeLimit, msg);
            }
            Err(e.into())
        }
    }
}

pub(super) fn net_http_get(ctx: &HostCtx, url: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("net.http_get")?;
    match ctx.policy.check_http_get(url) {
        Ok(parsed) => {
            let host_label = parsed.host_str().map(|s| s.to_string()).unwrap_or_default();
            if !ctx.policy.host_is_local_only(&host_label) {
                ctx.enforce_outbound_taint(
                    "net.http_get",
                    step,
                    &format!("GET {}", parsed),
                    &[("url", url), ("url", parsed.as_str())],
                )?;
            }
            ctx.require_confirm("net.http_get", format!("GET {}", parsed))?;
            if let Some(host) = parsed.host_str() {
                if let Err(e) = dns_check(&ctx.policy, "http_get", host) {
                    let msg = e.to_string();
                    ctx.emit(AuditEvent::denied(
                        &ctx.task_id,
                        step,
                        "net.http_get",
                        &format!("url={url}"),
                        &msg,
                    ));
                    ctx.capture(CapturedKind::Policy, &msg);
                    return Err(e.into());
                }
            }
            let result: Result<String, anyhow::Error> = (|| {
                let resp = no_redirect_agent()
                    .get(parsed.as_str())
                    .timeout(ctx.policy.network_timeout())
                    .call()?;
                finalize_http_response(resp)
            })();
            if let Ok(body) = result.as_ref() {
                if ctx.policy.host_is_local_only(&host_label) {
                    ctx.local_read(body);
                }
            }
            ctx.emit(AuditEvent::http(
                &ctx.task_id,
                step,
                "net.http_get",
                parsed.as_str(),
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            ));
            result
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "net.http_get",
                &format!("url={url}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn net_http_post(ctx: &HostCtx, url: &str, body: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("net.http_post")?;
    match ctx.policy.check_http_post(url) {
        Ok(parsed) => {
            let host_label = parsed.host_str().map(|s| s.to_string()).unwrap_or_default();
            if !ctx.policy.host_is_local_only(&host_label) {
                ctx.enforce_outbound_taint(
                    "net.http_post",
                    step,
                    &format!("POST {} ({} bytes)", parsed, body.len()),
                    &[("url", url), ("url", parsed.as_str()), ("body", body)],
                )?;
            }
            ctx.require_confirm(
                "net.http_post",
                format!("POST {} ({} bytes)", parsed, body.len()),
            )?;
            if let Some(host) = parsed.host_str() {
                if let Err(e) = dns_check(&ctx.policy, "http_post", host) {
                    let msg = e.to_string();
                    ctx.emit(AuditEvent::denied(
                        &ctx.task_id,
                        step,
                        "net.http_post",
                        &format!("url={url}"),
                        &msg,
                    ));
                    ctx.capture(CapturedKind::Policy, &msg);
                    return Err(e.into());
                }
            }
            let result: Result<String, anyhow::Error> = (|| {
                let resp = no_redirect_agent()
                    .post(parsed.as_str())
                    .timeout(ctx.policy.network_timeout())
                    .send_string(body)?;
                finalize_http_response(resp)
            })();
            if let Ok(b) = result.as_ref() {
                if ctx.policy.host_is_local_only(&host_label) {
                    ctx.local_read(b);
                }
            }
            ctx.emit(AuditEvent::http(
                &ctx.task_id,
                step,
                "net.http_post",
                parsed.as_str(),
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            ));
            result
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "net.http_post",
                &format!("url={url}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn net_http_put(ctx: &HostCtx, url: &str, body: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("net.http_put")?;
    match ctx.policy.check_http_put(url) {
        Ok(parsed) => {
            let host_label = parsed.host_str().map(|s| s.to_string()).unwrap_or_default();
            if !ctx.policy.host_is_local_only(&host_label) {
                ctx.enforce_outbound_taint(
                    "net.http_put",
                    step,
                    &format!("PUT {} ({} bytes)", parsed, body.len()),
                    &[("url", url), ("url", parsed.as_str()), ("body", body)],
                )?;
            }
            ctx.require_confirm(
                "net.http_put",
                format!("PUT {} ({} bytes)", parsed, body.len()),
            )?;
            if let Some(host) = parsed.host_str() {
                if let Err(e) = dns_check(&ctx.policy, "http_put", host) {
                    let msg = e.to_string();
                    ctx.emit(AuditEvent::denied(
                        &ctx.task_id,
                        step,
                        "net.http_put",
                        &format!("url={url}"),
                        &msg,
                    ));
                    ctx.capture(CapturedKind::Policy, &msg);
                    return Err(e.into());
                }
            }
            let result: Result<String, anyhow::Error> = (|| {
                let resp = no_redirect_agent()
                    .put(parsed.as_str())
                    .timeout(ctx.policy.network_timeout())
                    .send_string(body)?;
                finalize_http_response(resp)
            })();
            if let Ok(b) = result.as_ref() {
                if ctx.policy.host_is_local_only(&host_label) {
                    ctx.local_read(b);
                }
            }
            ctx.emit(AuditEvent::http(
                &ctx.task_id,
                step,
                "net.http_put",
                parsed.as_str(),
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            ));
            result
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "net.http_put",
                &format!("url={url}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn net_http_patch(ctx: &HostCtx, url: &str, body: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("net.http_patch")?;
    match ctx.policy.check_http_patch(url) {
        Ok(parsed) => {
            let host_label = parsed.host_str().map(|s| s.to_string()).unwrap_or_default();
            if !ctx.policy.host_is_local_only(&host_label) {
                ctx.enforce_outbound_taint(
                    "net.http_patch",
                    step,
                    &format!("PATCH {} ({} bytes)", parsed, body.len()),
                    &[("url", url), ("url", parsed.as_str()), ("body", body)],
                )?;
            }
            ctx.require_confirm(
                "net.http_patch",
                format!("PATCH {} ({} bytes)", parsed, body.len()),
            )?;
            if let Some(host) = parsed.host_str() {
                if let Err(e) = dns_check(&ctx.policy, "http_patch", host) {
                    let msg = e.to_string();
                    ctx.emit(AuditEvent::denied(
                        &ctx.task_id,
                        step,
                        "net.http_patch",
                        &format!("url={url}"),
                        &msg,
                    ));
                    ctx.capture(CapturedKind::Policy, &msg);
                    return Err(e.into());
                }
            }
            let result: Result<String, anyhow::Error> = (|| {
                let resp = no_redirect_agent()
                    .request("PATCH", parsed.as_str())
                    .timeout(ctx.policy.network_timeout())
                    .send_string(body)?;
                finalize_http_response(resp)
            })();
            if let Ok(b) = result.as_ref() {
                if ctx.policy.host_is_local_only(&host_label) {
                    ctx.local_read(b);
                }
            }
            ctx.emit(AuditEvent::http(
                &ctx.task_id,
                step,
                "net.http_patch",
                parsed.as_str(),
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            ));
            result
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "net.http_patch",
                &format!("url={url}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn net_http_delete(ctx: &HostCtx, url: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("net.http_delete")?;
    match ctx.policy.check_http_delete(url) {
        Ok(parsed) => {
            let host_label = parsed.host_str().map(|s| s.to_string()).unwrap_or_default();
            if !ctx.policy.host_is_local_only(&host_label) {
                ctx.enforce_outbound_taint(
                    "net.http_delete",
                    step,
                    &format!("DELETE {}", parsed),
                    &[("url", url), ("url", parsed.as_str())],
                )?;
            }
            ctx.require_confirm("net.http_delete", format!("DELETE {}", parsed))?;
            if let Some(host) = parsed.host_str() {
                if let Err(e) = dns_check(&ctx.policy, "http_delete", host) {
                    let msg = e.to_string();
                    ctx.emit(AuditEvent::denied(
                        &ctx.task_id,
                        step,
                        "net.http_delete",
                        &format!("url={url}"),
                        &msg,
                    ));
                    ctx.capture(CapturedKind::Policy, &msg);
                    return Err(e.into());
                }
            }
            let result: Result<String, anyhow::Error> = (|| {
                let resp = no_redirect_agent()
                    .delete(parsed.as_str())
                    .timeout(ctx.policy.network_timeout())
                    .call()?;
                finalize_http_response(resp)
            })();
            if let Ok(b) = result.as_ref() {
                if ctx.policy.host_is_local_only(&host_label) {
                    ctx.local_read(b);
                }
            }
            ctx.emit(AuditEvent::http(
                &ctx.task_id,
                step,
                "net.http_delete",
                parsed.as_str(),
                result.is_ok(),
                result.as_ref().err().map(|e| e.to_string()),
            ));
            result
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "net.http_delete",
                &format!("url={url}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}

pub(super) fn env_read(ctx: &HostCtx, name: &str) -> anyhow::Result<String> {
    let step = ctx.begin_call("env.read")?;
    match ctx.policy.check_env_read(name) {
        Ok(()) => {
            ctx.require_confirm("env.read", format!("read env var {name}"))?;
            let value = std::env::var(name).inspect_err(|e| {
                ctx.emit(AuditEvent::env(
                    &ctx.task_id,
                    step,
                    name,
                    false,
                    Some(e.to_string()),
                ));
            })?;
            if ctx.policy.env_is_local_only(name) {
                ctx.local_read(&value);
            }
            ctx.emit(AuditEvent::env(&ctx.task_id, step, name, true, None));
            Ok(value)
        }
        Err(e) => {
            let msg = e.to_string();
            ctx.emit(AuditEvent::denied(
                &ctx.task_id,
                step,
                "env.read",
                &format!("name={name}"),
                &msg,
            ));
            ctx.capture(CapturedKind::Policy, &msg);
            Err(e.into())
        }
    }
}
