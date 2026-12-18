//! Append-only audit log. Slice 1: stdlib JSON Lines writer (file or
//! stderr) plus a NullAuditSink for tests. Slice 2 work: tamper-evident
//! signing, Merkle chaining, OpenTelemetry adapter.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(flatten)]
    pub meta: EventMeta,
    pub ts: String,
    pub task_id: String,
    pub step: u32,
    pub capability: String,
    pub status: AuditStatus,
    /// Free-form structured detail. Capability-specific shape.
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    /// A pre-execution observation without a confirmed outcome.
    Observed,
    Allowed,
    Denied,
    Errored,
}

/// Created once, before fan-out. Old logs deserialize with empty metadata.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EventMeta {
    pub event_id: String,
    pub kind: String,
    pub outcome: Option<String>,
    pub instance_id: String,
    pub client_version: String,
    #[serde(flatten)]
    pub revision: crate::provider::Revision,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("OS randomness for audit identity");
    format!("{:032x}", u128::from_be_bytes(bytes))
}

impl EventMeta {
    pub fn new() -> Self {
        static INSTANCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        Self {
            revision: Default::default(),
            fields: Default::default(),
            event_id: new_id(),
            kind: "effect".into(),
            outcome: None,
            instance_id: INSTANCE.get_or_init(new_id).clone(),
            client_version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

impl AuditEvent {
    /// A tool call can produce zero or many capability events. Never
    /// include caller-supplied arguments, names or response bodies here.
    pub fn tool(task_id: &str, tool: &str, outcome: Option<&str>) -> Self {
        let status = match outcome {
            None => AuditStatus::Observed,
            Some("success") => AuditStatus::Allowed,
            Some(
                "verifier_rejection" | "blocked_startup" | "policy_violation" | "confirm_denied"
                | "policy_unavailable" | "audit_unavailable",
            ) => AuditStatus::Denied,
            Some(_) => AuditStatus::Errored,
        };
        Self {
            meta: EventMeta {
                kind: if outcome.is_some() {
                    "tool_result"
                } else {
                    "tool_request"
                }
                .into(),
                outcome: outcome.map(String::from),
                ..EventMeta::new()
            },
            ts: now_iso(),
            task_id: task_id.into(),
            step: 0,
            capability: tool.into(),
            status,
            detail: serde_json::json!({"source":"mcp"}),
        }
    }

    pub fn fs(
        task_id: &str,
        step: u32,
        cap: &str,
        path: &Path,
        ok: bool,
        err: Option<String>,
    ) -> Self {
        Self {
            meta: EventMeta::new(),
            ts: now_iso(),
            task_id: task_id.into(),
            step,
            capability: cap.into(),
            status: if ok {
                AuditStatus::Allowed
            } else {
                AuditStatus::Errored
            },
            detail: serde_json::json!({
                "path": path.display().to_string(),
                "error": err,
            }),
        }
    }

    pub fn http(
        task_id: &str,
        step: u32,
        cap: &str,
        url: &str,
        ok: bool,
        err: Option<String>,
    ) -> Self {
        Self {
            meta: EventMeta::new(),
            ts: now_iso(),
            task_id: task_id.into(),
            step,
            capability: cap.into(),
            status: if ok {
                AuditStatus::Allowed
            } else {
                AuditStatus::Errored
            },
            detail: serde_json::json!({
                "url": url,
                "error": err,
            }),
        }
    }

    pub fn subprocess(
        task_id: &str,
        step: u32,
        argv: &[String],
        exit: Option<i32>,
        ok: bool,
        err: Option<String>,
    ) -> Self {
        Self {
            meta: EventMeta::new(),
            ts: now_iso(),
            task_id: task_id.into(),
            step,
            capability: "subprocess.exec".into(),
            status: if ok {
                AuditStatus::Allowed
            } else {
                AuditStatus::Errored
            },
            detail: serde_json::json!({
                "argv": argv,
                "exit": exit,
                "error": err,
            }),
        }
    }

    pub fn env(task_id: &str, step: u32, var_name: &str, ok: bool, err: Option<String>) -> Self {
        Self {
            meta: EventMeta::new(),
            ts: now_iso(),
            task_id: task_id.into(),
            step,
            capability: "env.read".into(),
            status: if ok {
                AuditStatus::Allowed
            } else {
                AuditStatus::Errored
            },
            detail: serde_json::json!({
                "name": var_name,
                "error": err,
            }),
        }
    }

    pub fn denied(task_id: &str, step: u32, cap: &str, target: &str, reason: &str) -> Self {
        Self {
            meta: EventMeta::new(),
            ts: now_iso(),
            task_id: task_id.into(),
            step,
            capability: cap.into(),
            status: AuditStatus::Denied,
            detail: serde_json::json!({
                "target": target,
                "reason": reason,
            }),
        }
    }
}

/// UTC time shared by the host, CLI hooks and delivery markers.
pub fn now_iso() -> String {
    format_timestamp(Timestamp::now())
}

// Keep the existing audit wire format, including groups of three fractional digits.
pub(crate) fn format_timestamp(ts: Timestamp) -> String {
    let precision = match ts.subsec_nanosecond() {
        0 => 0,
        n if n % 1_000_000 == 0 => 3,
        n if n % 1_000 == 0 => 6,
        _ => 9,
    };
    format!(
        "{:.precision$}",
        ts.display_with_offset(jiff::tz::Offset::UTC)
    )
}

/// Sink trait. Implementations are expected to be cheap (or async-batched
/// internally) since they're called inline with capability evaluation.
pub trait AuditSink: Send + Sync {
    fn emit(&self, event: AuditEvent);
    fn try_emit(&self, event: AuditEvent) -> anyhow::Result<()> {
        self.emit(event);
        Ok(())
    }
}

pub struct NullAuditSink;
impl AuditSink for NullAuditSink {
    fn emit(&self, _event: AuditEvent) {}
}

/// Genesis hash for the chain: a 64-character zero string (the
/// hex SHA-256 of "no previous line"). All real-line hashes are
/// 64 hex chars too.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Hex SHA-256 of a string. Used both when emitting a chained line
/// (to compute its hash for the NEXT line) and when verifying.
fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(h.len() * 2);
    for b in h.iter() {
        use std::fmt::Write;
        write!(&mut out, "{:02x}", b).expect("write to String");
    }
    out
}

pub struct JsonlAuditSink {
    path: Option<PathBuf>,
    inner: Mutex<ChainState>,
}

/// Per-sink chain state: writer + monotonic seq + the SHA-256 of
/// the last line written. The next line embeds `denyx_prev_hash =
/// last_hash`; after writing, last_hash advances to SHA-256 of the
/// line we just wrote. Same logic across run boundaries — see
/// `resume_from_tail`.
struct ChainState {
    writer: Box<dyn Write + Send>,
    next_seq: u64,
    last_hash: String,
}

impl JsonlAuditSink {
    /// Append to a file (creating if needed), opening in append
    /// mode. If the file already exists and contains a prior chain,
    /// the chain is resumed: `denyx_seq` continues from the
    /// existing tail's next value and `denyx_prev_hash` of the next
    /// emit chains to the SHA-256 of the existing last line.
    pub fn file(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let (next_seq, last_hash) = resume_from_tail(&path);
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path: Some(path),
            inner: Mutex::new(ChainState {
                writer: Box::new(f),
                next_seq,
                last_hash,
            }),
        })
    }

    /// Stream to stderr. Stderr is not a persistent log so the
    /// chain doesn't survive across runs, but per-run integrity
    /// still applies — a tampered re-arrangement of stderr lines
    /// is detectable.
    pub fn stderr() -> Self {
        Self {
            path: None,
            inner: Mutex::new(ChainState {
                writer: Box::new(std::io::stderr()),
                next_seq: 1,
                last_hash: GENESIS_PREV_HASH.to_string(),
            }),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

impl AuditSink for JsonlAuditSink {
    fn emit(&self, event: AuditEvent) {
        if let Err(e) = self.try_emit(event) {
            eprintln!("AUDIT GAP: {e}");
        }
    }
    fn try_emit(&self, event: AuditEvent) -> anyhow::Result<()> {
        let mut state = self.inner.lock().expect("audit lock");
        // Build the line by serializing the event JSON, then
        // splicing in the chain fields (`denyx_seq`,
        // `denyx_prev_hash`). The two fields are part of the
        // hashed line so a verifier sees them as load-bearing data,
        // not provenance metadata it can ignore.
        let Ok(value) = serde_json::to_value(&event) else {
            anyhow::bail!("audit serialization failed");
        };
        let serde_json::Value::Object(mut obj) = value else {
            anyhow::bail!("audit serialization failed");
        };
        obj.insert("denyx_seq".into(), serde_json::json!(state.next_seq));
        obj.insert("denyx_prev_hash".into(), serde_json::json!(state.last_hash));
        let Ok(line) = serde_json::to_string(&serde_json::Value::Object(obj)) else {
            anyhow::bail!("audit serialization failed");
        };
        writeln!(state.writer, "{}", line)?;
        state.writer.flush()?;
        state.last_hash = sha256_hex(&line);
        state.next_seq = state.next_seq.saturating_add(1);
        Ok(())
    }
}

/// Inspect an existing file's tail to recover the chain state.
/// Returns `(next_seq, last_hash)`. If the file doesn't exist or is
/// empty, returns `(1, GENESIS_PREV_HASH)`.
///
/// A tampered tail (e.g. truncation) shifts the resume point; the
/// continuation hash will mismatch what a future verifier expects,
/// which IS the detection signal — verify will flag it.
fn resume_from_tail(path: &Path) -> (u64, String) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return (1, GENESIS_PREV_HASH.to_string());
    };
    let Some(last_line) = content.lines().rev().find(|l| !l.trim().is_empty()) else {
        return (1, GENESIS_PREV_HASH.to_string());
    };
    let last_seq = serde_json::from_str::<serde_json::Value>(last_line)
        .ok()
        .and_then(|v| v.get("denyx_seq").and_then(|s| s.as_u64()))
        .unwrap_or(0);
    (last_seq.saturating_add(1), sha256_hex(last_line))
}

/// Outcome of `verify_chain`: per-line OK / FAIL with the kind of
/// mismatch.
#[derive(Debug)]
pub struct VerifyReport {
    pub total_lines: usize,
    pub last_seq: u64,
    pub failures: Vec<VerifyFailure>,
}

#[derive(Debug)]
pub struct VerifyFailure {
    pub line_number: usize,
    pub seq: Option<u64>,
    pub reason: String,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Plain HTTP is only accepted for unauthenticated loopback fixtures.
pub fn validate_control_endpoint(endpoint: &str, authenticated: bool) -> anyhow::Result<()> {
    let url = url::Url::parse(endpoint)?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "credentials in control URL"
    );
    anyhow::ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && local && !authenticated),
        "control endpoints require HTTPS (except unauthenticated HTTP on loopback)"
    );
    Ok(())
}

/// `AuditSink` that POSTs each event as a single JSON object to a
/// configured HTTP endpoint. Used by `denyx-mcp` with `DENYX_AUDIT_URL` so a
/// fleet of agents emits its audit trail to a central server the
/// developer's account can't write to.
///
/// Wire format: each `emit` does an HTTP `POST <url>` with
/// `Content-Type: application/json` and body = `serde_json::to_string(&event)`.
/// If `auth_token` is set it's sent as `Authorization: Bearer <token>`.
///
/// Failure mode (MVP): one retry on network / 5xx, then `eprintln!`
/// and continue. Audit gaps ARE possible if the server is unreachable
/// — documented honestly. Strict mode (block effecting calls when
/// audit is unavailable) and offline buffering with a signed local
/// queue are step-2 work.
pub struct HttpAuditSink {
    url: String,
    agent: ureq::Agent,
    auth_header: Option<String>,
}

impl HttpAuditSink {
    /// `url` is the absolute audit endpoint. `auth_token` (when
    /// present) is sent as a Bearer token. Each `emit` has a 2-second
    /// total timeout — short on purpose, since this blocks the
    /// effecting capability call. Aggressively timing out means a
    /// stuck network only adds a few seconds to each affected call,
    /// not a half-minute hang.
    pub fn new(url: impl Into<String>, auth_token: Option<&str>) -> Self {
        let agent = crate::team::agent(2);
        Self {
            url: url.into(),
            agent,
            auth_header: auth_token.map(|t| format!("Bearer {t}")),
        }
    }

    fn request(&self) -> anyhow::Result<ureq::Request> {
        validate_control_endpoint(&self.url, self.auth_header.is_some())?;
        let mut req = self
            .agent
            .post(&self.url)
            .set("Denyx-Protocol", crate::team::VERSION)
            .set("Content-Type", "application/json");
        if let Some(header) = &self.auth_header {
            req = req.set("Authorization", header);
        }
        Ok(req)
    }

    pub(crate) fn try_post(&self, body: &str) -> Result<(), PostFailure> {
        for _ in 0..2 {
            match self
                .request()
                .map_err(|_| PostFailure::Retry)?
                .send_string(body)
            {
                Ok(resp) if (200..300).contains(&resp.status()) => {
                    crate::team::check_protocol(&resp).map_err(|_| PostFailure::Retry)?;
                    crate::delivery::mark("delivery");
                    return Ok(());
                }
                Err(ureq::Error::Status(code @ (400 | 409 | 413 | 422), _)) => {
                    return Err(PostFailure::Rejected(code))
                }
                Err(ureq::Error::Status(code, _)) if code < 500 => return Err(PostFailure::Retry),
                _ => (),
            }
        }
        Err(PostFailure::Retry)
    }
    pub(crate) fn batch(&self, body: &str) -> Result<(), PostFailure> {
        Self {
            url: format!("{}/batch", self.url.trim_end_matches('/')),
            agent: self.agent.clone(),
            auth_header: self.auth_header.clone(),
        }
        .try_post(body)
    }
}
#[derive(Debug, thiserror::Error)]
pub(crate) enum PostFailure {
    #[error("collector rejected record with HTTP {0}")]
    Rejected(u16),
    #[error("collector did not acknowledge delivery")]
    Retry,
}

impl AuditSink for HttpAuditSink {
    fn emit(&self, event: AuditEvent) {
        let Ok(body) = serde_json::to_string(&event) else {
            eprintln!("denyx-mcp: audit event failed to serialise; dropping");
            return;
        };
        if let Err(msg) = self.try_post(&body) {
            // Audit gap. Log to stderr (which the host typically
            // surfaces to the developer) so the failure is visible.
            // Strict mode (refuse the call) is step-2 work.
            eprintln!("denyx-mcp: {msg}; AUDIT GAP for this event");
        }
    }
}

/// Walk a JSONL audit log, recompute the SHA-256 chain, and report
/// any line whose `denyx_prev_hash` doesn't match the SHA-256 of
/// the previous line (or whose `denyx_seq` isn't monotonic +1).
///
/// What this catches on its own, from the file's contents alone:
/// - In-place mutation of any line ⇒ chain breaks at the next line.
/// - Insertion of a line in the middle ⇒ subsequent prev_hashes mismatch.
/// - Removal of a line in the middle ⇒ subsequent prev_hashes mismatch
///   (shows up as a `denyx_seq` jump).
///
/// What this does NOT catch from the file's contents alone (round-4
/// pentest finding, confirmed live: deleting the last N lines of an
/// otherwise-valid chain produces a shorter chain that still reports
/// "chain valid" — nothing in the remaining bytes proves more events
/// once existed):
/// - Truncation of the TAIL (deleting the most recent events).
/// - Wholesale replacement with a fresh, internally-consistent chain.
/// - An attacker with read access who can compute valid hash-chain
///   prev_hash values for fake appends (defense: ensure the agent
///   can't read the audit log — the protected-path guard refuses any
///   policy that grants read access).
///
/// Closing the tail-truncation gap requires an external reference for
/// the expected last seq — `denyx audit verify --min-seq N` accepts
/// one (see its CLI help for what "external" has to mean for this to
/// actually work: monitoring that remembers the previous last_seq, or
/// a remote `HttpAuditSink` push that already has its own copy).
pub fn verify_chain(path: &Path) -> std::io::Result<VerifyReport> {
    verify_prefix(path, None).map(|(report, _)| report)
}

/// Store outside the authority of the audited process. The digest covers
/// the last record and, transitively, every preceding record in the chain.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    seq: u64,
    sha256: String,
}

impl Checkpoint {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let checkpoint: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if checkpoint.seq == 0
            || checkpoint.sha256.len() != 64
            || !checkpoint.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid checkpoint",
            ));
        }
        Ok(checkpoint)
    }
}

/// A trusted monitor can advance from a previous checkpoint. Never
/// overwrite an existing reference, even if the new chain verifies.
pub fn write_checkpoint(
    log: &Path,
    output: &Path,
    previous: Option<&Checkpoint>,
) -> anyhow::Result<u64> {
    let (report, sha256) = verify_prefix(log, previous)?;
    anyhow::ensure!(
        report.ok(),
        "refusing checkpoint for invalid or inconsistent history"
    );
    anyhow::ensure!(
        report.last_seq != 0,
        "refusing checkpoint for empty history"
    );
    let checkpoint = Checkpoint {
        seq: report.last_seq,
        sha256,
    };
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?;
    serde_json::to_writer(&mut file, &checkpoint)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(checkpoint.seq)
}

pub fn verify_checkpoint(log: &Path, checkpoint: &Checkpoint) -> std::io::Result<VerifyReport> {
    verify_prefix(log, Some(checkpoint)).map(|(report, _)| report)
}

fn verify_prefix(
    path: &Path,
    checkpoint: Option<&Checkpoint>,
) -> std::io::Result<(VerifyReport, String)> {
    let mut matched = checkpoint.is_none();
    let content = std::fs::read_to_string(path)?;
    let mut failures = Vec::new();
    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut expected_seq: u64 = 1;
    let mut total_lines = 0usize;
    let mut last_seq: u64 = 0;
    for (i, raw_line) in content.lines().enumerate() {
        if raw_line.trim().is_empty() {
            continue;
        }
        total_lines += 1;
        let line_number = i + 1;
        let value: serde_json::Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(e) => {
                failures.push(VerifyFailure {
                    line_number,
                    seq: None,
                    reason: format!("malformed JSON: {e}"),
                });
                continue;
            }
        };
        let seq = value.get("denyx_seq").and_then(|s| s.as_u64()).unwrap_or(0);
        let claimed_prev = value
            .get("denyx_prev_hash")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if seq != expected_seq {
            failures.push(VerifyFailure {
                line_number,
                seq: Some(seq),
                reason: format!("denyx_seq jump: expected {expected_seq}, got {seq}"),
            });
        }
        if claimed_prev != prev_hash {
            failures.push(VerifyFailure {
                line_number,
                seq: Some(seq),
                reason: format!(
                    "denyx_prev_hash mismatch: chain expected {prev_hash}, line declared {claimed_prev}"
                ),
            });
        }
        prev_hash = sha256_hex(raw_line);
        if let Some(anchor) = checkpoint {
            if anchor.seq == seq && anchor.sha256 == prev_hash {
                matched = true;
            }
        }
        expected_seq = seq.saturating_add(1);
        last_seq = seq;
    }
    if !matched {
        failures.push(VerifyFailure {
            line_number: total_lines,
            seq: checkpoint.map(|c| c.seq),
            reason: "checkpoint missing or digest mismatch".into(),
        });
    }
    Ok((
        VerifyReport {
            total_lines,
            last_seq,
            failures,
        },
        prev_hash,
    ))
}

#[test]
fn audit_request_credentials_require_https() {
    let sink = HttpAuditSink::new("https://audit.invalid/events", Some("fixture"));
    assert_eq!(
        sink.request().unwrap().header("Authorization"),
        Some("Bearer fixture")
    );
    for endpoint in [
        "http://127.0.0.1/events",
        "https://user:password@audit.invalid/events",
        "http://audit.invalid/events",
    ] {
        assert!(HttpAuditSink::new(endpoint, Some("fixture"))
            .request()
            .is_err());
    }
    assert!(HttpAuditSink::new("http://[::1]/events", None)
        .request()
        .unwrap()
        .header("Authorization")
        .is_none());
}

#[cfg(test)]
mod timestamp_tests {
    #[test]
    fn legacy_audit_precision_and_offset_round_trip() {
        for fraction in ["", ".120", ".123400", ".123456700"] {
            let stamp = format!("2026-03-05T12:05:04{fraction}+00:00");
            assert_eq!(super::format_timestamp(stamp.parse().unwrap()), stamp);
        }
    }
}
