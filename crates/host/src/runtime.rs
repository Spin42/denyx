use std::cell::RefCell;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;

use crate::{
    child, files, redact, redact_lines, taint, verifier, AuditEvent, AuditSink, ConfirmDecision,
    ConfirmHook, ConfirmRequest, DenyAllConfirm, DenyxError, NullAuditSink, Policy, TaintRegistry,
};
use starlark::any::ProvidesStaticType;
use starlark::environment::{GlobalsBuilder, LibraryExtension, Module};
use starlark::eval::Evaluator;
use starlark::starlark_module;
use starlark::syntax::{AstModule, Dialect};
use starlark::values::list::UnpackList;
use starlark::values::none::NoneType;

#[path = "effects.rs"]
mod effects;
#[path = "wasm_runner.rs"]
pub mod wasm_runner;
pub use wasm_runner::WasmRunner;

/// Shared `ureq` agent with auto-redirect disabled. ureq's default
/// agent follows up to 5 redirects without re-checking the new URL
/// against the policy — a redirect from an allowed origin to an
/// internal IP would slip past `[network]` entirely. We disable
/// auto-follow and surface 3xx responses as a clear error so
/// scripts must call net.http_* again on the new URL (which goes
/// through the policy gate).
pub(crate) fn no_redirect_agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| ureq::AgentBuilder::new().redirects(0).build())
}

/// Convert a `ureq::Response` to its body string, but reject 3xx
/// redirects with a clear error pointing at the Location header.
/// The redirected URL must be checked separately by the script
/// via another net.http_* call so the policy gate fires on the
/// new host.
pub(crate) fn finalize_http_response(resp: ureq::Response) -> anyhow::Result<String> {
    let status = resp.status();
    if (300..400).contains(&status) {
        let location = resp
            .header("Location")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "(no Location header)".to_string());
        anyhow::bail!(
            "HTTP {status} redirect to {location:?}; Denyx does not auto-follow \
             redirects to prevent bypass of [network] policy. Call net.http_get / \
             net.http_post again with the redirected URL if your policy permits \
             that host."
        );
    }
    Ok(resp.into_string()?)
}

/// A capability the runtime knows how to enforce.
///
/// `name` is the dotted form policy files and audit events use
/// (`fs.read`). `raw` is the underscored name of the Starlark global
/// the host actually registers (`_denyx_fs_read`); a small prelude
/// binds the dotted access onto these via Starlark `struct()` values.
#[derive(Copy, Clone, Debug)]
pub struct Capability {
    pub name: &'static str,
    pub raw: &'static str,
}

pub const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "fs.read",
        raw: "_denyx_fs_read",
    },
    Capability {
        name: "fs.write",
        raw: "_denyx_fs_write",
    },
    Capability {
        name: "fs.delete",
        raw: "_denyx_fs_delete",
    },
    Capability {
        name: "net.http_get",
        raw: "_denyx_net_http_get",
    },
    Capability {
        name: "net.http_post",
        raw: "_denyx_net_http_post",
    },
    Capability {
        name: "net.http_put",
        raw: "_denyx_net_http_put",
    },
    Capability {
        name: "net.http_patch",
        raw: "_denyx_net_http_patch",
    },
    Capability {
        name: "net.http_delete",
        raw: "_denyx_net_http_delete",
    },
    Capability {
        name: "subprocess.exec",
        raw: "_denyx_subprocess_exec",
    },
    Capability {
        name: "env.read",
        raw: "_denyx_env_read",
    },
];

/// Starlark prelude evaluated before the user script. Binds the dotted
/// namespaces (`fs.read`, `net.http_get`, etc.) onto the underscored
/// builtins the host registers as globals. Two-stage eval (prelude AST,
/// then user AST) keeps user-source line numbers correct in error
/// traces.
const PRELUDE: &str = "\
fs = struct(\n\
    read = _denyx_fs_read,\n\
    read_range = _denyx_fs_read_range,\n\
    write = _denyx_fs_write,\n\
    delete = _denyx_fs_delete,\n\
)\n\
net = struct(\n\
    http_get = _denyx_net_http_get,\n\
    http_post = _denyx_net_http_post,\n\
    http_put = _denyx_net_http_put,\n\
    http_patch = _denyx_net_http_patch,\n\
    http_delete = _denyx_net_http_delete,\n\
)\n\
subprocess = struct(\n\
    exec = _denyx_subprocess_exec,\n\
)\n\
env = struct(\n\
    read = _denyx_env_read,\n\
)\n\
";

/// CapturedKind extended with `RuntimeLimit` so a deadline-exceeded
/// signal raised inside a builtin can be surfaced as the right
/// DenyxError variant (and exit code) past Starlark's wrapping.
/// Captured error stashed on HostCtx so Runner::run can recover the
/// original error kind after Starlark wraps everything in its own type.
#[derive(Clone, Debug)]
struct CapturedError {
    kind: CapturedKind,
    message: String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CapturedKind {
    Policy,
    ConfirmDenied,
    RuntimeLimit,
}

/// Outcome of running a script.
#[derive(Debug)]
pub struct RunOutcome {
    pub printed: Vec<String>,
}

/// Top-level entry point. Configure once, run many scripts.
pub struct Runner {
    policy: Arc<Policy>,
    audit: Arc<dyn AuditSink>,
    confirm: Arc<dyn ConfirmHook>,
}

impl Runner {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy: Arc::new(policy),
            audit: Arc::new(NullAuditSink),
            confirm: Arc::new(DenyAllConfirm),
        }
    }

    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit = sink;
        self
    }

    pub fn with_confirm_hook(mut self, hook: Arc<dyn ConfirmHook>) -> Self {
        self.confirm = hook;
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Parse, verify, and evaluate `source`. `task_id` lands in every
    /// audit event for provenance.
    pub fn run(
        &self,
        task_id: &str,
        source: &str,
        script_name: &str,
    ) -> Result<RunOutcome, DenyxError> {
        verifier::verify(source, &self.policy).map_err(|e| DenyxError::Verifier(e.to_string()))?;

        let prelude_ast =
            AstModule::parse("__denyx_prelude__", PRELUDE.to_string(), &Dialect::Standard)
                .map_err(|e| DenyxError::Other(format!("prelude parse failed: {e}")))?;
        let ast = AstModule::parse(script_name, source.to_string(), &Dialect::Standard)
            .map_err(|e| DenyxError::Starlark(e.to_string()))?;

        let ctx = HostCtx::new(
            self.policy.clone(),
            self.audit.clone(),
            self.confirm.clone(),
            task_id,
        );

        let globals = GlobalsBuilder::extended_by(&[
            LibraryExtension::Print,
            LibraryExtension::StructType,
            LibraryExtension::NamespaceType,
            LibraryExtension::Json,
            LibraryExtension::Map,
            LibraryExtension::Filter,
            LibraryExtension::Debug,
        ])
        .with(register_builtins)
        .build();
        let module = Module::new();
        let eval_result = {
            let print_handler = PrintCapture { ctx: &ctx };
            let mut eval = Evaluator::new(&module);
            eval.set_print_handler(&print_handler);
            eval.extra = Some(&ctx);
            // Apply optional runtime caps from the policy.
            if let Some(stack) = ctx.policy.runtime_max_callstack_size() {
                eval.set_max_callstack_size(stack)
                    .map_err(|e| DenyxError::Other(format!("set_max_callstack_size: {e}")))?;
            }
            eval.eval_module(prelude_ast, &globals)
                .map_err(|e| format!("denyx prelude failed: {e}"))
                .and_then(|_| {
                    eval.eval_module(ast, &globals)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
        };
        if eval_result.is_err() && ctx.sealed.get() {
            return Err(HostCtx::sealed_error());
        }
        let captured = ctx.captured.borrow_mut().take();
        // Output-boundary IFC: per-line substring scrub (covers
        // original + reverse + hex + per-key-XOR transforms via the
        // redaction snapshot) plus subsequence-chunking detection
        // (covers per-char prints interleaved with cover text).
        let printed_raw = ctx.printed.into_inner();
        let printed = redact_lines(printed_raw, &ctx.taint);
        let taints = ctx.taint.redaction_snapshot();

        if let Err(starlark_msg) = eval_result {
            // If a builtin captured a typed error before Starlark wrapped
            // it, surface that — the kind drives exit-code mapping.
            //
            // ALL error messages on this path are scrubbed for taint
            // before becoming DenyxError. Without this, a script
            // could leak a tainted value via `fail(secret)` —
            // Starlark's error rendering would include the secret
            // in `starlark_msg`, and the unscrubbed string would
            // flow out through DenyxError to the caller (CLI
            // stderr, MCP tool result, etc.). Same boundary
            // discipline as outcome.printed; the error path is
            // just another way bytes leave the runtime.
            return Err(match captured {
                Some(c) => {
                    let scrubbed = redact(&c.message, &taints);
                    match c.kind {
                        CapturedKind::Policy => DenyxError::Policy(scrubbed),
                        CapturedKind::ConfirmDenied => DenyxError::ConfirmDenied(scrubbed),
                        CapturedKind::RuntimeLimit => DenyxError::RuntimeLimit(scrubbed),
                    }
                }
                None => DenyxError::Starlark(redact(&starlark_msg, &taints)),
            });
        }

        Ok(RunOutcome { printed })
    }
}

/// Per-evaluation context handed to builtins via `Evaluator::extra`.
#[derive(ProvidesStaticType)]
struct HostCtx {
    policy: Arc<Policy>,
    audit: Arc<dyn AuditSink>,
    confirm: Arc<dyn ConfirmHook>,
    task_id: String,
    step: RefCell<u32>,
    printed: RefCell<Vec<String>>,
    captured: RefCell<Option<CapturedError>>,
    /// Tainted values registered by local-only reads. Every output
    /// crossing the runtime boundary (printed lines, audit-event
    /// payloads, MCP tool result text) is scrubbed against this
    /// registry before leaving.
    taint: TaintRegistry,
    // Source history is independent of the value registry: even an empty
    // value or a single byte is a sensitive read under strict policy.
    sealed: std::cell::Cell<bool>,
    /// Wall-clock instant when evaluation started. Combined with
    /// `policy.runtime_max_seconds()` it bounds how long any
    /// effecting capability call is allowed to run before being
    /// rejected with `RuntimeLimit`.
    start_time: std::time::Instant,
    /// Calls made so far this run, by capability name. Backs both
    /// `[runtime].max_calls_per_capability` (looked up directly) and
    /// `[runtime].max_total_calls` (summed across every key) — see
    /// `check_call_limits`.
    call_counts: RefCell<std::collections::HashMap<String, u64>>,
}

impl HostCtx {
    fn new(
        policy: Arc<Policy>,
        audit: Arc<dyn AuditSink>,
        confirm: Arc<dyn ConfirmHook>,
        task_id: &str,
    ) -> Self {
        Self {
            policy,
            audit,
            confirm,
            task_id: task_id.to_string(),
            step: RefCell::new(0),
            printed: RefCell::new(Vec::new()),
            captured: RefCell::new(None),
            taint: TaintRegistry::default(),
            sealed: std::cell::Cell::new(false),
            start_time: std::time::Instant::now(),
            call_counts: RefCell::new(std::collections::HashMap::new()),
        }
    }
    fn print(&self, text: &str) -> anyhow::Result<()> {
        self.check_sealed()?;
        self.printed.borrow_mut().push(text.to_owned());
        Ok(())
    }

    /// Bump the step counter AND enforce the wall-time deadline and
    /// call-count caps. Every effecting builtin opens with
    /// `let step = ctx.begin_call(<cap>)?;` so a deadline-exceeded or
    /// over-cap script fails before any audit event is emitted or any
    /// work begins.
    fn begin_call(&self, capability: &str) -> Result<u32, DenyxError> {
        self.check_sealed()?;
        self.check_deadline(capability)?;
        self.check_call_limits(capability)?;
        *self
            .call_counts
            .borrow_mut()
            .entry(capability.to_string())
            .or_insert(0) += 1;
        let mut s = self.step.borrow_mut();
        *s += 1;
        Ok(*s)
    }

    /// Bail with `RuntimeLimit` if `[runtime].max_total_calls` or
    /// `[runtime].max_calls_per_capability[capability]` has already
    /// been reached by calls made *before* this one. Checked before
    /// `call_counts` is incremented, so the Nth call against a cap of
    /// N is allowed and the (N+1)th is refused.
    fn check_call_limits(&self, capability: &str) -> Result<(), DenyxError> {
        let counts = self.call_counts.borrow();
        if let Some(max_total) = self.policy.max_total_calls() {
            let total_so_far: u64 = counts.values().sum();
            if total_so_far >= max_total {
                let msg = format!(
                    "[runtime].max_total_calls = {max_total} reached ({total_so_far} \
                     calls already made this run); {capability} refused"
                );
                drop(counts);
                return self.deny_call_limit(capability, msg);
            }
        }
        if let Some(&max_for_cap) = self.policy.max_calls_per_capability().get(capability) {
            let count_so_far = *counts.get(capability).unwrap_or(&0);
            if count_so_far >= max_for_cap {
                let msg = format!(
                    "[runtime].max_calls_per_capability[{capability:?}] = {max_for_cap} \
                     reached ({count_so_far} calls already made this run)"
                );
                drop(counts);
                return self.deny_call_limit(capability, msg);
            }
        }
        Ok(())
    }

    fn deny_call_limit(&self, capability: &str, msg: String) -> Result<(), DenyxError> {
        let step = *self.step.borrow();
        self.emit(AuditEvent::denied(
            &self.task_id,
            step,
            capability,
            "call-limit",
            &msg,
        ));
        self.capture(CapturedKind::RuntimeLimit, &msg);
        Err(DenyxError::RuntimeLimit(msg))
    }

    /// Bail with `RuntimeLimit` if the wall-time deadline has been
    /// exceeded. Called at the top of every effecting capability
    /// before any audit event or work begins, so a delayed agent
    /// fails cleanly with a typed error instead of running the
    /// effect.
    fn check_deadline(&self, capability: &str) -> Result<(), DenyxError> {
        let Some(max_seconds) = self.policy.runtime_max_seconds() else {
            return Ok(());
        };
        let elapsed = self.start_time.elapsed();
        if elapsed.as_secs() < max_seconds {
            return Ok(());
        }
        let msg = format!(
            "wall-time deadline of {max_seconds}s exceeded ({:.1}s elapsed) at {capability}",
            elapsed.as_secs_f64()
        );
        let step = *self.step.borrow();
        self.emit(AuditEvent::denied(
            &self.task_id,
            step,
            capability,
            "deadline",
            &msg,
        ));
        self.capture(CapturedKind::RuntimeLimit, &msg);
        Err(DenyxError::RuntimeLimit(msg))
    }

    fn local_read(&self, value: &str) {
        if self.policy.no_output_after_local_only_read() {
            self.sealed.set(true);
        } else {
            self.taint.add(value);
        }
    }

    fn sealed_error() -> DenyxError {
        DenyxError::Policy(
            "no_output_after_local_only_read: operation refused after local-only read".into(),
        )
    }

    // Even reads can send arguments to confirmation hooks or the audit sink.
    // Once sealed, refuse before inspecting those arguments or invoking a hook.
    fn check_sealed(&self) -> Result<(), DenyxError> {
        if !self.sealed.get() {
            return Ok(());
        }
        let error = Self::sealed_error();
        self.emit(AuditEvent::denied(
            &self.task_id,
            *self.step.borrow() + 1,
            "runtime",
            "local-only",
            &error.to_string(),
        ));
        Err(error)
    }

    fn require_confirm(&self, capability: &str, summary: String) -> Result<(), DenyxError> {
        if !self.policy.requires_approval(capability) {
            return Ok(());
        }
        self.require_confirm_unconditional(capability, summary)
    }

    /// Variant of `require_confirm` that fires the hook regardless
    /// of whether the capability is in `policy.requires_approval`.
    /// Used by per-argv subprocess approval, where the policy says
    /// "prompt only on these specific patterns" rather than
    /// "prompt on every call." The audit-event path and the
    /// confirm-denied error shape are identical to the
    /// capability-level variant.
    fn require_confirm_unconditional(
        &self,
        capability: &str,
        summary: String,
    ) -> Result<(), DenyxError> {
        let req = ConfirmRequest {
            task_id: self.task_id.clone(),
            capability: capability.to_string(),
            summary: summary.clone(),
        };
        match self.confirm.confirm(&req) {
            ConfirmDecision::Allow => Ok(()),
            ConfirmDecision::Deny => {
                let step = *self.step.borrow();
                self.emit(AuditEvent::denied(
                    &self.task_id,
                    step,
                    capability,
                    &summary,
                    "confirm hook denied",
                ));
                let msg = capability.to_string();
                self.capture(CapturedKind::ConfirmDenied, &msg);
                Err(DenyxError::ConfirmDenied(msg))
            }
        }
    }

    fn emit(&self, event: AuditEvent) {
        emit_with_taint_scrub(&self.audit, &self.taint, event);
    }

    fn capture(&self, kind: CapturedKind, message: &str) {
        *self.captured.borrow_mut() = Some(CapturedError {
            kind,
            message: message.to_string(),
        });
    }

    /// Arg-side taint enforcement: refuse the call if any of the
    /// supplied (label, value) pairs carries a tainted byte sequence
    /// (in original or any documented sibling-transform form). Used by
    /// every outbound effecting builtin whose destination is *not*
    /// local-only — the effect would carry a local-only value across
    /// the runtime boundary, which is exactly what the local-only
    /// class exists to prevent. The matched transform label
    /// (`"original"`, `"reverse"`, `"hex_lower"`, `"xor_0x5a"`, ...)
    /// is included in the audit-event message so an operator
    /// reviewing the log sees how the script tried to disguise the
    /// value.
    fn enforce_outbound_taint(
        &self,
        capability: &'static str,
        step: u32,
        summary: &str,
        args: &[(&str, &str)],
    ) -> Result<(), DenyxError> {
        let Some(msg) = check_outbound_taint(
            &self.taint,
            &self.audit,
            &self.task_id,
            capability,
            summary,
            args,
            step,
        ) else {
            return Ok(());
        };
        self.capture(CapturedKind::Policy, &msg);
        Err(DenyxError::Policy(msg))
    }
}

struct PrintCapture<'a> {
    ctx: &'a HostCtx,
}
impl<'a> starlark::PrintHandler for PrintCapture<'a> {
    fn println(&self, text: &str) -> starlark::Result<()> {
        self.ctx.print(text).map_err(Into::into)
    }
}

fn ctx_from_eval<'a, 'v>(eval: &'a Evaluator<'v, '_, '_>) -> anyhow::Result<&'a HostCtx> {
    eval.extra
        .ok_or_else(|| anyhow::anyhow!("denyx: missing host context"))?
        .downcast_ref::<HostCtx>()
        .ok_or_else(|| anyhow::anyhow!("denyx: wrong context type in evaluator extra slot"))
}

/// Resolve a hostname (not an IP literal) to its A/AAAA records via the
/// system resolver. Returns an empty vec on resolution failure — the
/// caller proceeds and the actual HTTP attempt will surface the error.
/// This is fail-open by design: a temporary DNS hiccup shouldn't block
/// a legitimate request, and an attacker who could force a resolution
/// failure could equally serve a public-IP A record at check time and
/// rebind later (a known limit; full defense requires resolved-IP
/// pinning passed into the HTTP client).
fn resolve_host_to_ips(host: &str) -> Vec<IpAddr> {
    (host, 0u16)
        .to_socket_addrs()
        .ok()
        .map(|iter| iter.map(|sa| sa.ip()).collect())
        .unwrap_or_default()
}

/// Run each resolved IP for `host` through `policy.check_resolved_ip`
/// and return the first denial. No-op when `host` is itself an IP
/// literal (the policy's URL-level check already covered it).
///
/// Shared by both the native `Runner` and the `WasmRunner` — this is
/// the hostname-based half of `[network].deny_ips` (a literal-IP URL
/// is caught by `check_http_*` itself). A resolver used by only one
/// of the two execution paths is exactly the kind of divergence that
/// let this check quietly not apply on the wasm default in v0.4.0.
pub(crate) fn dns_check(
    policy: &Policy,
    action: &'static str,
    host: &str,
) -> Result<(), denyx_policy::PolicyError> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    for ip in resolve_host_to_ips(host) {
        policy.check_resolved_ip(action, host, ip)?;
    }
    Ok(())
}

/// Scrub any known-tainted substring from an audit event's detail
/// payload before handing it to the sink, then emit it.
///
/// Shared by both runners via HostCtx. Every audit emission
/// on both paths must go through this, never `audit.emit(...)`
/// directly. Several denial paths (outbound-taint refusal in
/// particular) build their event detail from the RAW argument value,
/// exactly the local-only bytes the taint layer exists to keep off
/// the runtime boundary. The audit log is itself an outbound channel
/// (it can be forwarded to a remote `HttpAuditSink`), so it needs the
/// same scrub every other output boundary already gets. Before the
/// wasm side was wired to this function, its audit emission bypassed
/// scrubbing entirely — found during the Phase 3 wasm/native parity
/// review.
pub(crate) fn emit_with_taint_scrub(
    audit: &Arc<dyn AuditSink>,
    taint: &TaintRegistry,
    mut event: AuditEvent,
) {
    if !taint.is_empty() {
        let taints = taint.redaction_snapshot();
        taint::redact_json(&mut event.detail, &taints);
    }
    audit.emit(event);
}

/// `sandbox = "auto"` on a host without Landlock runs the child
/// unconfined. That is the mode's contract, but it must never be
/// silent: the operator sees, per spawn, that the OS layer is absent.
pub(crate) fn warn_auto_sandbox_unconfined(argv0: &str) {
    eprintln!(
        "denyx: warning: [subprocess].sandbox = \"auto\" but Landlock is unavailable \
         on this host; running {argv0:?} without OS confinement. Set sandbox = \
         \"landlock\" or \"bwrap\" to refuse instead."
    );
}

/// Refuse an output-producing call if any of `args` carries a value
/// matching a tainted local-only substring (or a documented sibling
/// transform), preventing local-only data from leaking across the
/// runtime boundary. Returns the audited refusal reason, if any.
pub(crate) fn check_outbound_taint(
    taint: &TaintRegistry,
    audit: &Arc<dyn AuditSink>,
    task_id: &str,
    capability: &'static str,
    summary: &str,
    args: &[(&str, &str)],
    step: u32,
) -> Option<String> {
    if taint.is_empty() {
        return None;
    }
    for (label, value) in args {
        if let Some(reason) = taint.arg_taint_reason(value) {
            let msg = format!(
                "policy denies {capability}: tainted local-only value would \
                 flow through argument {label:?} (matched form: {reason}); \
                 destination is not local-only, refusing to leak across the \
                 runtime boundary"
            );
            emit_with_taint_scrub(
                audit,
                taint,
                AuditEvent::denied(task_id, step, capability, summary, &msg),
            );
            return Some(msg);
        }
    }
    None
}

// ---------------------------------------------------------------------
// Capability builtins.
//
// All effecting builtins live under underscored Starlark names (e.g.
// `_denyx_fs_read`). The Denyx prelude binds these to the dotted
// namespaces user code actually writes (`fs.read`, `net.http_get`, ...).
// Audit events and policy checks always speak the dotted form.
// ---------------------------------------------------------------------

#[starlark_module]
fn register_builtins(builder: &mut GlobalsBuilder) {
    fn _denyx_fs_read<'v>(path: &str, eval: &mut Evaluator<'v, '_, '_>) -> anyhow::Result<String> {
        effects::fs_read(ctx_from_eval(eval)?, path)
    }

    /// Bounded read at the IO layer: open file, seek to `offset`,
    /// read at most `limit` bytes. Avoids loading the whole file into
    /// memory for surgical reads of large files. Same policy gate as
    /// fs.read (read_allow); same taint registration if local-only.
    fn _denyx_fs_read_range<'v>(
        path: &str,
        offset: u64,
        limit: u64,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::fs_read_range(ctx_from_eval(eval)?, path, offset, limit)
    }

    fn _denyx_fs_write<'v>(
        path: &str,
        content: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<NoneType> {
        effects::fs_write(ctx_from_eval(eval)?, path, content).map(|_| NoneType)
    }

    fn _denyx_fs_delete<'v>(
        path: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<NoneType> {
        effects::fs_delete(ctx_from_eval(eval)?, path).map(|_| NoneType)
    }

    fn _denyx_subprocess_exec<'v>(
        argv: UnpackList<String>,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::subprocess_exec(ctx_from_eval(eval)?, argv.items)
    }

    fn _denyx_net_http_get<'v>(
        url: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::net_http_get(ctx_from_eval(eval)?, url)
    }

    fn _denyx_net_http_post<'v>(
        url: &str,
        body: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::net_http_post(ctx_from_eval(eval)?, url, body)
    }

    fn _denyx_net_http_put<'v>(
        url: &str,
        body: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::net_http_put(ctx_from_eval(eval)?, url, body)
    }

    fn _denyx_net_http_patch<'v>(
        url: &str,
        body: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::net_http_patch(ctx_from_eval(eval)?, url, body)
    }

    fn _denyx_net_http_delete<'v>(
        url: &str,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> anyhow::Result<String> {
        effects::net_http_delete(ctx_from_eval(eval)?, url)
    }

    fn _denyx_env_read<'v>(name: &str, eval: &mut Evaluator<'v, '_, '_>) -> anyhow::Result<String> {
        effects::env_read(ctx_from_eval(eval)?, name)
    }
}
