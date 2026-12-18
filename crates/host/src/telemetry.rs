//! Metadata is constructed from a closed vocabulary. Never copy arbitrary
//! argument keys, error messages, tool names or values into the envelope.
use crate::{profile::fingerprint, team, AuditEvent, AuditStatus};
use serde_json::{json, Value};

pub fn adapters() -> Value {
    let mut map = json!({
        "mcp":{"scope":"denyx_tools_only","results":true,"effects":true},
        "cli":{"scope":"denyx_runtime_only","results":false,"effects":true}
    });
    for name in [
        "claude_hook",
        "codex_hook",
        "opencode_hook",
        "hermes_hook",
        "openclaude_hook",
    ] {
        map[name] = json!({"scope":"submitted_pre_tool_use","results":false,"effects":false});
    }
    map
}
fn default_level() -> &'static str {
    if team::identity().is_some_and(|id| id.managed) {
        "standard"
    } else {
        "minimal"
    }
}

pub fn level() -> &'static str {
    match std::env::var("DENYX_TELEMETRY").as_deref() {
        Ok("diagnostic" | "detailed") => {
            static END: std::sync::OnceLock<Option<(i64, std::time::Instant)>> =
                std::sync::OnceLock::new();
            let now = jiff::Timestamp::now().as_second();
            let end = END.get_or_init(|| {
                let until = std::env::var("DENYX_DIAGNOSTIC_UNTIL")
                    .ok()?
                    .parse::<i64>()
                    .ok()?;
                let seconds = until.checked_sub(now)?;
                (1..=3600).contains(&seconds).then(|| {
                    (
                        until,
                        std::time::Instant::now() + std::time::Duration::from_secs(seconds as u64),
                    )
                })
            });
            if end.is_some_and(|(until, deadline)| {
                now < until && std::time::Instant::now() < deadline
            }) {
                "diagnostic"
            } else {
                default_level()
            }
        }
        Ok("standard") => "standard",
        Err(_) => default_level(),
        _ => "minimal",
    }
}

// A per-process key permits grouping repeated resources within a worker
// without exporting paths, query strings or a reusable dictionary hash.
fn target_ref(raw: &str) -> Option<String> {
    use ring::hmac;
    static KEY: std::sync::OnceLock<Option<hmac::Key>> = std::sync::OnceLock::new();
    let key = KEY
        .get_or_init(|| {
            hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new()).ok()
        })
        .as_ref()?;
    let tag = hmac::sign(key, raw.as_bytes());
    Some(
        tag.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

impl AuditEvent {
    pub fn file_match(mut self, evidence: (&'static str, Option<&str>)) -> Self {
        let (rule, pattern) = evidence;
        let reason = match rule {
            "filesystem.deny" | "filesystem.platform_deny" => "filesystem.explicit_deny",
            "filesystem.local_only_read" => "filesystem.local_only",
            _ if pattern.is_none() => "filesystem.no_grant",
            _ => "filesystem.allowed",
        };
        self.meta.fields.insert("reason_code".into(), json!(reason));
        if level() != "minimal" {
            self.meta.fields.insert("matched_rule".into(), json!(rule));
            if let Some(p) = pattern {
                self.meta
                    .fields
                    .insert("pattern_digest".into(), json!(fingerprint(p)));
            }
        }
        self
    }

    fn investigation(&mut self, tier: &str) {
        let outcome = self.meta.outcome.as_deref().unwrap_or("");
        let (layer, reason) = match (self.meta.kind.as_str(), outcome) {
            ("hook_attempt", _) => (
                "hook",
                self.meta.fields["rule_id"]
                    .as_str()
                    .unwrap_or("hook.unknown"),
            ),
            ("tool_request", _) => ("adapter", "tool.requested"),
            (_, "verifier_rejection") => ("verifier", "verifier.rejected"),
            (_, "blocked_startup") => ("startup", "startup.blocked"),
            (_, "confirm_denied") => ("confirmation", "confirmation.denied"),
            (_, "policy_unavailable") => ("policy", "policy.unavailable"),
            (_, "audit_unavailable") => ("delivery", "audit.unavailable"),
            (_, "policy_violation") => ("runtime", "policy.denied"),
            (_, "success") => ("runtime", "execution.succeeded"),
            ("effect", "blocked") => match self.detail["target"].as_str() {
                Some("call-limit") => ("runtime", "runtime.call_limit"),
                Some("deadline") => ("runtime", "runtime.deadline"),
                Some("local-only") => ("information_flow", "runtime.local_only"),
                _ => ("runtime", "capability.denied"),
            },
            _ => ("runtime", "execution.error"),
        };
        let reason = json!(reason);
        let fields = &mut self.meta.fields;
        fields.insert("layer".into(), json!(layer));
        fields.entry("reason_code".to_string()).or_insert(reason);
        if tier == "minimal" {
            for k in [
                "duration_ms",
                "target_ref",
                "matched_rule",
                "pattern_digest",
                "resource",
            ] {
                fields.remove(k);
            }
        }
        if tier != "diagnostic" {
            fields.remove("arguments");
        } else if matches!(self.status, AuditStatus::Denied | AuditStatus::Errored) {
            fields.insert("error_category".into(), fields["reason_code"].clone());
        }
    }

    fn resource_ref(&mut self, input: &Value) {
        if level() == "minimal" {
            return;
        }
        for k in ["path", "file_path", "url", "name", "target", "command"] {
            if let Some(raw) = input[k].as_str() {
                if let Some(reference) = target_ref(raw.strip_prefix("path=").unwrap_or(raw)) {
                    self.meta
                        .fields
                        .insert("target_ref".into(), json!(reference));
                }
                break;
            }
        }
    }
    pub fn describe(&mut self, input: &Value) {
        self.resource_ref(input);
        if level() == "diagnostic" {
            let mut fields = json!({});
            for key in [
                "path",
                "file_path",
                "command",
                "url",
                "argv",
                "script",
                "content",
                "name",
                "target",
            ] {
                if input.get(key).is_some() {
                    fields[key] = json!("<redacted>");
                }
            }
            self.meta.fields.insert("arguments".into(), fields);
        }
    }
    pub fn elapsed(&mut self, start: std::time::Instant) {
        self.meta.fields.insert(
            "duration_ms".into(),
            json!(start.elapsed().as_millis() as u64),
        );
    }
    pub(crate) fn annotate(&mut self, mode: &str, private: bool) {
        let hook = self.meta.kind == "hook_attempt";
        let adapter = if hook {
            match self.meta.fields.get("adapter").and_then(Value::as_str) {
                Some("codex_hook") => "codex_hook",
                Some("hermes_hook") => "hermes_hook",
                Some("opencode_hook") => "opencode_hook",
                Some("openclaude_hook") => "openclaude_hook",
                _ => "claude_hook",
            }
        } else if crate::telemetry::is_mcp() {
            "mcp"
        } else {
            "cli"
        };
        let session = if hook && self.task_id != "unknown" {
            if self.detail["source"] == "pre_tool_use" {
                self.task_id.clone()
            } else {
                fingerprint(&self.task_id)
            }
        } else {
            self.meta.instance_id.clone()
        };
        let request = match adapter {
            _ if hook => self.meta.event_id.clone(),
            "mcp" => fingerprint(&self.task_id),
            _ => self.meta.instance_id.clone(),
        };
        let decision = self.detail["decision"]
            .as_str()
            .unwrap_or(match self.status {
                AuditStatus::Denied => "deny",
                AuditStatus::Allowed => "pass",
                AuditStatus::Observed => "pending",
                AuditStatus::Errored => "unknown",
            });
        let enforced = self.detail["enforced"]
            .as_bool()
            .unwrap_or(decision != "pending" && decision != "unknown");
        if self.meta.kind == "effect" {
            self.meta.outcome = Some(
                match self.status {
                    AuditStatus::Allowed => "success",
                    AuditStatus::Denied => "blocked",
                    AuditStatus::Errored => "error",
                    _ => "unknown",
                }
                .into(),
            );
        }
        let fields = &mut self.meta.fields;
        if let Some(id) = team::identity() {
            fields.extend(
                serde_json::to_value(id)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone(),
            );
        }
        let class = match self
            .capability
            .trim_start_matches("denyx_")
            .split(['.', '_'])
            .next()
        {
            Some("fs") => "filesystem",
            Some("env") => "environment",
            Some("net" | "http") => "network",
            Some("subprocess") => "process",
            _ => "tool",
        };
        let check = fields.remove("check");
        let rule = match self.meta.outcome.as_deref() {
            Some("verifier_rejection") => "verifier",
            Some("policy_unavailable") => "unavailable",
            Some("blocked_startup") => "startup",
            Some("confirm_denied") => "confirmation",
            _ => check.as_ref().and_then(Value::as_str).unwrap_or(decision),
        };
        fields.extend(
            json!({"schema_version":team::VERSION,"adapter":adapter,"coverage":adapters()[adapter],
                "session_id":session,"request_id":request,"decision":decision,"enforced":enforced,
                "enforcement_mode":mode,"rule_id":format!("{class}.{rule}"),"telemetry":level()
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        if level() != "minimal" {
            fields.insert("resource".into(), json!({"class":class}));
        }
        if private && self.detail["source"] != "pre_tool_use" {
            if !fields.contains_key("arguments") {
                self.describe(&self.detail.clone());
            }
            self.task_id = fingerprint(&self.task_id);
            self.detail = json!({"source":"runtime","mode":mode});
            if hook {
                self.capability = match self.capability.as_str() {
                    "hook.Read" | "hook.Write" | "hook.Edit" | "hook.Bash" | "hook.WebFetch" => {
                        self.capability.clone()
                    }
                    _ => "unmapped".into(),
                };
            }
        }
        self.investigation(level());
    }
}

static MCP: std::sync::OnceLock<()> = std::sync::OnceLock::new();
pub fn mark_mcp() {
    let _ = MCP.set(());
}
fn is_mcp() -> bool {
    MCP.get().is_some()
}
