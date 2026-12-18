//! `denyx-mcp` — Denyx MCP server.
//!
//! Speaks newline-delimited JSON-RPC 2.0 on stdio (one JSON message per
//! line). Implements the subset of MCP needed to expose Denyx as a
//! policy-gated tool surface: `initialize`, `tools/list`, `tools/call`.
//!
//! Tools exposed:
//!
//! - `denyx_run(script, task_id?)` — primary surface. The caller hands
//!   over a Starlark program; the server runs it through the host's
//!   `Runner` under the configured policy. Output is the script's
//!   printed lines.
//! - `denyx_fs_read(path)`, `denyx_fs_write(path, content)`,
//!   `denyx_fs_delete(path)` — sugar over `denyx_run` for hosts that
//!   prefer one MCP call per action.
//! - `denyx_subprocess_exec(argv)` — same.
//! - `denyx_net_http_get(url)`, `denyx_net_http_post(url, body)` — same.
//! - `denyx_env_read(name)` — same.
//! - `denyx_tool_routing(name?)` — read-only oracle. Returns the
//!   `[tools.X]` routing hints (capabilities, backend_url,
//!   backend_method, description, allowed flag) for a named tool,
//!   or all declared tools if no name is given. Lets a calling host
//!   like Claude Code consult the policy's tool surface without
//!   re-parsing the TOML itself.
//!
//! Each tool call goes through the same enforcement path the CLI uses:
//! pre-execution verifier, policy checks at every capability builtin,
//! audit log entry per attempt, requires-approval hook (see
//! `--confirm-mode`).
//!
//! ## Bidirectional dispatch
//!
//! The transport carries both client → server tool calls AND server
//! → client elicitation requests (when the configured `ConfirmHook`
//! needs to ask the user something). A reader thread demuxes each
//! incoming line: messages with a `method` field are dispatched to
//! the main tool-call loop; messages with a `result` or `error`
//! (i.e. responses to *our* outbound requests) are pushed to a
//! channel the elicitation hook is blocking on. Stdout is shared
//! via `Arc<Mutex<...>>` so the main loop and the elicitation hook
//! can interleave writes safely.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use clap::Parser;
use denyx_host::{
    AllowAllConfirm, AuditSink, ConfirmDecision, ConfirmHook, ConfirmRequest, DenyAllConfirm,
    DenyxError, JsonlAuditSink, RunOutcome, Runner, WasmRunner,
};

/// Either runner — the legacy in-process [`Runner`] or the Phase 5
/// wasmtime-sandboxed [`WasmRunner`]. denyx-mcp picks one at startup
/// based on `--use-wasm` and proxies the small surface every dispatch
/// site uses (`.run()` + `.policy()`). Kept local to this binary
/// until `denyx_host` grows a `ScriptRunner` trait.
enum AnyRunner {
    InProcess(Runner),
    Wasm(WasmRunner),
}

impl AnyRunner {
    fn run(
        &self,
        task_id: &str,
        source: &str,
        script_name: &str,
    ) -> Result<RunOutcome, DenyxError> {
        match self {
            AnyRunner::InProcess(r) => r.run(task_id, source, script_name),
            AnyRunner::Wasm(r) => r.run(task_id, source, script_name),
        }
    }

    fn policy(&self) -> &denyx_policy::Policy {
        match self {
            AnyRunner::InProcess(r) => r.policy(),
            AnyRunner::Wasm(r) => r.policy(),
        }
    }
}
use denyx_host::provider::{self, Revision};
use denyx_policy::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// MCP protocol version we advertise. `2025-06-18` is the first
/// version that includes `elicitation/create` in the spec; clients
/// that speak that version may advertise the elicitation capability,
/// in which case `--confirm-mode auto` (the default) routes
/// `requires_approval`-listed capabilities through real user prompts
/// instead of the auto-deny tag.
const PROTOCOL_VERSION: &str = "2025-06-18";
const SERVER_NAME: &str = "denyx-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How long an `ElicitConfirm` call waits for the user's response
/// before degrading to Deny. The user is being asked to approve a
/// real action; a generous timeout matches typical UI patterns. Past
/// this, we assume the prompt was missed (or the client swallowed
/// the elicitation in auto mode) and fail closed.
const ELICITATION_TIMEOUT: Duration = Duration::from_secs(300);

mod doctor;

#[derive(Parser, Debug)]
#[command(
    name = "denyx-mcp",
    version,
    about = "MCP server exposing the Denyx policy-gated runtime over stdio"
)]
struct Cli {
    /// Optional subcommand. When omitted, the binary runs in
    /// MCP-server mode using the flat flags below — preserving
    /// every existing `.mcp.json` invocation that doesn't pass a
    /// subcommand. Use `denyx-mcp doctor` for a read-only
    /// project-side preflight diagnostic.
    #[command(subcommand)]
    command: Option<Subcmd>,

    /// Socket-activated service. Requires a managed identity, pinned online policy and blocking spool.
    #[arg(long,conflicts_with_all=["config","policy","audit_log","no_wasm","confirm_mode"])]
    managed: bool,
    /// Explicit operator profile. Requires enforcement and uses its audit destinations.
    #[arg(long,conflicts_with_all=["policy","audit_log","no_wasm","confirm_mode"])]
    config: Option<PathBuf>,
    /// Maximum age of a remote snapshot at dispatch. Zero fetches on each tool request.
    #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(0..=86400))]
    policy_refresh_seconds: u64,

    /// Local policy. Takes precedence over DENYX_POLICY_URL. With neither,
    /// the built-in secure-defaults baseline denies all effects.
    #[arg(short, long)]
    policy: Option<PathBuf>,

    /// Append audit events to this file (JSON Lines). Default (when
    /// DENYX_AUDIT_URL is also unset): stderr.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    // ---- env-var-only fields (no CLI flag, see config cascade in
    // load_denyx_config_cascade): ----
    //
    // The control-plane URLs and bearer token are read from the
    // `DENYX_POLICY_URL`, `DENYX_AUDIT_URL`, and `DENYX_AUTH_TOKEN`
    // environment variables. We DO NOT take them on the command line
    // because:
    //
    //   - argv is visible via `ps`, `/proc/<pid>/cmdline`, shell
    //     history, IDE "recently run" lists. A bearer token leaks
    //     trivially that way.
    //   - URLs leak the same way and tell an attacker who's escaped
    //     the runtime sandbox where to send forged audit events.
    //
    // The values are sourced (highest priority first) from:
    //
    //   1. The process env when denyx-mcp launches (set by the
    //      shell, MCP host's `env` block, k8s pod spec, systemd
    //      unit, etc.).
    //   2. `$HOME/.config/denyx/.env` — per-user override.
    //   3. `/etc/denyx/.env` — system-wide, root-managed.
    //
    // The agent itself can never read any of them: the variable
    // names DENYX_AUTH_TOKEN / DENYX_TOKEN / DENYX_SERVER_TOKEN /
    // DENYX_JWT / DENYX_API_KEY / DENYX_POLICY_URL / DENYX_AUDIT_URL
    // are on the runtime's reserved list (see
    // `denyx_policy::DENYX_RESERVED_VAR_NAMES`); they're denied
    // from `env.read` and stripped from any subprocess env
    // unconditionally, regardless of policy. Both config files are
    // additionally denied at the filesystem level by
    // `secure-defaults` (`**/.env*` plus `~/.config/denyx/**`).
    #[arg(skip)]
    policy_url: Option<String>,

    #[arg(skip)]
    audit_url: Option<String>,

    #[arg(skip)]
    auth_token: Option<String>,

    /// How `requires_approval`-listed capabilities behave when invoked
    /// through this MCP server.
    ///
    /// - `auto` (default): negotiate per-client. If the client
    ///   advertises the MCP `elicitation` capability at initialize
    ///   time, we route every approval-required call through a real
    ///   user prompt via `elicitation/create`. If the client does
    ///   not advertise elicitation, we fall back to `auto-deny`.
    /// - `elicit`: force elicitation regardless of client capability
    ///   advertisement. If the client doesn't actually support it,
    ///   the elicitation request will time out (and the call denies
    ///   safely).
    /// - `auto-allow`: skip the approval check entirely. Every
    ///   approval-required call passes. **Use only for tests and
    ///   demos** — this defeats the purpose of `requires_approval`.
    /// - `auto-deny`: every approval-required call returns a tool
    ///   result with `isError: true` and an `denyx_error_kind:
    ///   "confirm_denied"` tag. The orchestrator can interpret that,
    ///   surface a UI prompt of its own, and edit the policy or
    ///   re-issue the call from a non-gated context.
    ///
    /// Caveat for "auto" with `claude --permission-mode auto` or
    /// opencode in unattended mode: those modes typically auto-
    /// respond to elicitation prompts without surfacing them to the
    /// user. In that configuration, `auto` effectively degrades to
    /// whatever the client's auto-response is — Denyx's request
    /// gets approved or declined without human review. See
    /// docs/09-claude-code.md and docs/06-policy-file.md for the
    /// honest deployment guidance.
    #[arg(long, default_value = "auto")]
    confirm_mode: ConfirmModeArg,

    /// Select the legacy in-process Starlark interpreter
    /// instead of the wasmtime-sandboxed runner. The wasm sandbox
    /// is the default in v0.4.0+; pass --no-wasm to opt out. The
    /// wasm path enforces the same Policy gate as the in-process
    /// runner and also enforces [runtime].max_seconds + wasmtime
    /// fuel-based preemption (see docs/wasm-sandbox.md).
    #[arg(long)]
    no_wasm: bool,

    /// Deprecated alias: the wasm sandbox is the default in v0.4.0+,
    /// so this flag is a no-op kept for backward compatibility with
    /// host-config entries that pass it explicitly. Emits a one-line
    /// stderr reminder when present; will be removed in a future
    /// release.
    #[arg(long)]
    use_wasm: bool,
}

#[derive(clap::Subcommand, Debug)]
enum Subcmd {
    /// Read-only project preflight: inspects `denyx.toml`,
    /// host-config files, audit-dir setup, `.gitignore` exclusion,
    /// and the host's built-in-tool lockdown. Prints fix
    /// instructions for anything that's off; never auto-fixes.
    Doctor(doctor::DoctorArgs),
}

#[derive(Copy, Clone, Debug, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
enum ConfirmModeArg {
    Auto,
    Elicit,
    AutoAllow,
    AutoDeny,
}

fn main() -> anyhow::Result<()> {
    // Dispatch on subcommand BEFORE the rest of serve-mode setup.
    // Doctor is a quick read-only check; it doesn't load the policy
    // or open any sockets.
    let parsed = Cli::parse();
    if let Some(Subcmd::Doctor(args)) = parsed.command {
        let code = doctor::run(args);
        std::process::exit(match code {
            c if c == std::process::ExitCode::from(0) => 0,
            c if c == std::process::ExitCode::from(1) => 1,
            _ => 2,
        });
    }
    denyx_host::team::initialize()?;
    denyx_host::telemetry::mark_mcp();
    serve_main(parsed)
}

struct Destinations(Vec<Arc<dyn AuditSink>>);
impl AuditSink for Destinations {
    fn try_emit(&self, event: denyx_host::AuditEvent) -> anyhow::Result<()> {
        let mut result = Ok(());
        for sink in &self.0 {
            result = result.and(sink.try_emit(event.clone()));
        }
        result
    }
    fn emit(&self, event: denyx_host::AuditEvent) {
        for sink in &self.0 {
            sink.emit(event.clone());
        }
    }
}

struct Session {
    revision: Revision,
    audit: Arc<dyn AuditSink>,
    blocked_state: Option<denyx_host::startup_block::BlockedState>,
    runner: Option<AnyRunner>,
}
fn build_session(
    cli: &Cli,
    setup: Option<&denyx_host::profile::Setup>,
    confirm_hook: Arc<dyn ConfirmHook>,
) -> anyhow::Result<Session> {
    let mut revision = Revision::default();
    let policy = if let Some(profile) = setup {
        profile.execution_policy()?.clone()
    } else if let Some(path) = cli.policy.as_deref() {
        Policy::load(path).map_err(|e| anyhow::anyhow!("load policy {path:?}: {e:#}"))?
    } else if let Some(url) = cli.policy_url.as_deref() {
        let (policy, stamp) =
            provider::fetch(url, cli.auth_token.as_deref(), &std::env::current_dir()?)?;
        revision = stamp;
        policy
    } else {
        eprintln!(
            "denyx-mcp: no --policy or DENYX_POLICY_URL provided; using built-in \
`secure-defaults` baseline. This denies every fs/net/subprocess/env capability — \
every tool call will fail until you launch with --policy <project.toml> or \
set DENYX_POLICY_URL. See examples/policies/ for templates."
        );
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Policy::secure_defaults_at(cwd)?
    };
    if cli.managed {
        anyhow::ensure!(
            revision.verified && !revision.offline,
            "managed worker requires a signed online release"
        );
        anyhow::ensure!(
            policy.check_function("subprocess.exec").is_err(),
            "managed worker refuses child process grants"
        );
    }
    denyx_host::team::guard(&policy)?;
    if setup.is_none() && revision.policy_source.is_empty() {
        revision = Revision::local(
            &policy,
            if cli.policy.is_some() {
                "local"
            } else {
                "builtin"
            },
        )?;
    }
    let audit: Arc<dyn AuditSink> = if let Some(profile) = setup {
        revision = profile.revision.clone();
        profile.sink()?
    } else {
        let mut sinks: Vec<Arc<dyn AuditSink>> = Vec::new();
        if let Some(url) = cli.audit_url.as_deref() {
            eprintln!("denyx-mcp: audit -> POST {url}");
            sinks.push(Arc::new(denyx_host::delivery::Delivery::new(
                url,
                cli.auth_token.as_deref(),
                Some(&policy),
            )?));
        }
        if let Some(path) = cli.audit_log.as_deref() {
            let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            policy
                .guard_audit_log(&canon)
                .map_err(|e| anyhow::anyhow!("audit-log path is reachable to the agent: {e}"))?;
            eprintln!("denyx-mcp: audit -> file {}", canon.display());
            sinks.push(Arc::new(JsonlAuditSink::file(path)?));
        }
        if sinks.is_empty() {
            eprintln!("denyx-mcp: WARNING: neither --audit-log nor DENYX_AUDIT_URL set; audit events will be written to stderr");
            sinks.push(Arc::new(JsonlAuditSink::stderr()));
        }
        revision.clone().wrap(Arc::new(Destinations(sinks)))
    };
    // Cross-cutting consistency check on the freshly-loaded policy
    // against the project's host configs. Critical-severity issues
    // put the server into BLOCKED mode: it stays alive (so the host
    // doesn't see a crashed process) but advertises only the
    // `denyx_blocked` tool whose description tells the agent to
    // surface the situation to the user. See `blocked.rs`.
    //
    // First-run guard lives inside `denyx_host::startup_block::compute`: when no
    // host-config files are present, there's nothing to be
    // inconsistent with, so the check is skipped. That keeps the
    // very first `denyx-mcp` startup before `denyx host-config` has
    // been run from locking itself out.
    let project_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let diagnosis = denyx_host::project_diagnosis::diagnose(&project_root);
    let blocked_state = denyx_host::startup_block::compute(&policy, &diagnosis);
    if let Some(ref state) = blocked_state {
        eprint!("{}", state.stderr_banner);
    }

    // Build the runner only when not blocked. In blocked mode we
    // never dispatch a real tool call, so there's no point owning
    // a `Runner` we can't use.
    if cli.use_wasm {
        eprintln!(
            "denyx-mcp: --use-wasm is a no-op as of v0.4.0; the wasm sandbox is the default. Pass --no-wasm to select the legacy in-process runner."
        );
    }
    let runner = if blocked_state.is_none() {
        if cli.no_wasm {
            Some(AnyRunner::InProcess(
                Runner::new(policy)
                    .with_audit(audit.clone())
                    .with_confirm_hook(confirm_hook),
            ))
        } else {
            Some(AnyRunner::Wasm(
                WasmRunner::new(policy)
                    .with_audit(audit.clone())
                    .with_confirm_hook(confirm_hook),
            ))
        }
    } else {
        None
    };

    if blocked_state.is_none() {
        revision.acknowledge()?;
    }
    Ok(Session {
        revision,
        audit,
        blocked_state,
        runner,
    })
}

fn serve_main(cli_in: Cli) -> anyhow::Result<()> {
    let mut cli = cli_in;
    anyhow::ensure!(
        cli.managed == denyx_host::team::identity().is_some_and(|i| i.managed),
        "managed enrollment and --managed must match"
    );
    if cli.managed {
        anyhow::ensure!(
            std::env::var_os("DENYX_POLICY_KEY").is_some()
                && std::env::var_os("DENYX_AUDIT_SPOOL").is_some()
                && denyx_host::delivery::blocking()?,
            "managed worker requires policy key and blocking audit spool"
        );
        anyhow::ensure!(
            std::env::var_os("DENYX_OFFLINE_SECONDS").is_none(),
            "managed worker requires online policy"
        );
        cli.confirm_mode = ConfirmModeArg::AutoDeny;
        cli.policy_refresh_seconds = 0;
    }
    use denyx_host::profile::{self, Feature};
    let config = cli.config.as_deref().map(profile::read).transpose()?;
    if let Some(profile) = &config {
        if !profile.enabled(Feature::Approval) {
            cli.confirm_mode = ConfirmModeArg::AutoDeny;
        }
    } else {
        // Cascade-load Denyx control-plane config (the DENYX_AUTH_TOKEN,
        // DENYX_POLICY_URL, DENYX_AUDIT_URL env vars) from dedicated
        // dotenv files. Order: process env > per-user file > system file.
        // Lives in dedicated files at well-known paths — NOT the project's
        // own `.env`, which is for project secrets and is denied to the
        // agent by `secure-defaults`. See `load_denyx_config_cascade`.
        if denyx_host::team::identity().is_none() {
            load_denyx_config_cascade();
        }

        cli.auth_token = denyx_host::team::token();
        cli.policy_url = denyx_host::team::endpoint("policy").ok().or(cli.policy_url);
        cli.audit_url = denyx_host::team::endpoint("audit").ok().or(cli.audit_url);
        if let Some(url) = cli.audit_url.as_deref() {
            denyx_host::audit::validate_control_endpoint(url, cli.auth_token.is_some())?;
        }
    }
    // Shared stdout. The main dispatch loop and the elicitation hook
    // both write to it; the mutex serialises lines so two concurrent
    // writes can't interleave mid-message.
    let stdout: Arc<Mutex<io::Stdout>> = Arc::new(Mutex::new(io::stdout()));

    // Demux channel pair: the reader thread parses each incoming line
    // and routes it to either the request channel (consumed by the
    // main loop) or the elicitation-response channel (consumed by the
    // hook).
    let (req_tx, req_rx) = mpsc::channel::<Value>();
    let (elicit_resp_tx, elicit_resp_rx) = mpsc::channel::<Value>();

    thread::spawn(move || reader_thread(req_tx, elicit_resp_tx));

    // Capability negotiation flag. Set to true at initialize-time if
    // the client advertised the MCP `elicitation` capability. The
    // `AutoConfirm` hook reads this on every confirm call to decide
    // whether to elicit or fall back to deny.
    let elicit_supported = Arc::new(AtomicBool::new(false));

    // Build the confirm hook based on the CLI flag. `Auto` and
    // `Elicit` both produce hooks that may send `elicitation/create`
    // upstream; they need handles to stdout, the response channel,
    // and (for `Auto`) the negotiation flag.
    let elicit_machinery = Arc::new(ElicitMachinery {
        stdout: stdout.clone(),
        rx: Mutex::new(elicit_resp_rx),
        next_id: AtomicU64::new(10_000),
    });

    let confirm_hook: Arc<dyn ConfirmHook> = match cli.confirm_mode {
        ConfirmModeArg::AutoAllow => Arc::new(AllowAllConfirm),
        ConfirmModeArg::AutoDeny => Arc::new(DenyAllConfirm),
        ConfirmModeArg::Elicit => Arc::new(ElicitConfirm {
            machinery: elicit_machinery.clone(),
        }),
        ConfirmModeArg::Auto => Arc::new(AutoConfirm {
            elicit_supported: elicit_supported.clone(),
            elicit: ElicitConfirm {
                machinery: elicit_machinery.clone(),
            },
            fallback: DenyAllConfirm,
        }),
    };

    let remote = config
        .as_ref()
        .map_or(cli.policy.is_none() && cli.policy_url.is_some(), |c| {
            c.remote_policy
        });
    let load = || -> anyhow::Result<Session> {
        let setup = cli
            .config
            .as_deref()
            .zip(config.as_ref())
            .map(|(path, c)| profile::Setup::resolve(path, c.clone()))
            .transpose()?;
        build_session(&cli, setup.as_ref(), confirm_hook.clone())
    };
    let mut session = load()?;
    let mut loaded = std::time::Instant::now();

    while let Ok(value) = req_rx.recv() {
        let resp = match serde_json::from_value::<Request>(value) {
            Ok(req) => {
                let due = remote
                    && matches!(req.method.as_str(), "tools/list" | "tools/call")
                    && (session.revision.expired()
                        || loaded.elapsed() >= Duration::from_secs(cli.policy_refresh_seconds));
                let refresh = if due {
                    load().map(|next| {
                        session = next;
                        loaded = std::time::Instant::now();
                    })
                } else {
                    Ok(())
                };
                let unavailable = refresh.is_err();
                let start = std::time::Instant::now();
                let arguments = req.params.get("arguments").cloned().unwrap_or_default();
                let record = |task: &str, label: &str, outcome: Option<&str>| {
                    let mut event = denyx_host::AuditEvent::tool(task, label, outcome);
                    if outcome.is_some() {
                        event.elapsed(start);
                    } else {
                        event.describe(&arguments);
                    }
                    if unavailable {
                        event.meta.revision.policy_source = "unavailable".into();
                    }
                    denyx_host::delivery::admit(session.audit.try_emit(event))
                };
                let tool = (req.method == "tools/call").then(|| {
                    // Unknown names may contain arbitrary user-provided data.
                    let name = req.params["name"].as_str().unwrap_or("");
                    let label = if tool_definitions()
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|d| d["name"] == name)
                    {
                        name
                    } else {
                        "unmapped"
                    };
                    let task = format!("mcp-{}", denyx_host::audit::new_id());
                    let admitted = record(&task, label, None);
                    (task, label.to_string(), admitted)
                });
                let response = if let Some((_, _, Err(e))) = &tool {
                    eprintln!("AUDIT GAP: {e}");
                    tool_error_response(req.id, &DenyxError::Policy("audit unavailable".into()))
                } else if let Err(e) = refresh {
                    eprintln!("denyx policy refresh failed: {e}");
                    if req.method == "tools/call" {
                        tool_error_response(
                            req.id,
                            &DenyxError::Policy("remote policy unavailable".into()),
                        )
                    } else {
                        Response::error(req.id, -32603, "remote policy unavailable".into(), None)
                    }
                } else {
                    match (&session.blocked_state, session.runner.as_ref()) {
                        (Some(state), _) => handle_blocked(state, req),
                        (None, Some(r)) => handle(
                            r,
                            tool.as_ref().map(|t| t.0.as_str()),
                            &elicit_supported,
                            req,
                        ),
                        (None, None) => unreachable!("runner is Some when not blocked"),
                    }
                };
                if let Some((task, label, admitted)) = tool {
                    let result = response.result.as_ref();
                    let outcome = if admitted.is_err() {
                        "audit_unavailable"
                    } else if unavailable {
                        "policy_unavailable"
                    } else if let Some(kind) = result.and_then(|r| r["denyx_error_kind"].as_str()) {
                        kind
                    } else if response.error.is_some()
                        || result.is_some_and(|r| r["isError"] == true)
                    {
                        "other"
                    } else {
                        "success"
                    };
                    if let Err(e) = record(&task, &label, Some(outcome)) {
                        eprintln!("AUDIT GAP: {e}");
                    }
                }
                response
            }
            Err(e) => Response::error(Value::Null, -32700, format!("parse error: {e}"), None),
        };
        let line = serde_json::to_string(&resp)?;
        let mut out = stdout.lock().unwrap();
        writeln!(out, "{line}")?;
        out.flush()?;
    }
    Ok(())
}

/// Dispatch table for blocked-startup mode. `initialize`,
/// `initialized`, and `ping` keep the JSON-RPC handshake working so
/// the host considers the server alive. `tools/list` returns only
/// `denyx_blocked`. `tools/call` for any tool name returns the same
/// block payload — the model has no path to a real capability.
fn handle_blocked(state: &denyx_host::startup_block::BlockedState, req: Request) -> Response {
    let _ = req.jsonrpc;
    let id = req.id.clone();
    match req.method.as_str() {
        "initialize" => {
            // Echo the client's protocol version when present so the
            // handshake completes; we don't negotiate elicitation in
            // blocked mode (no per-call confirms can fire).
            let proto = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(PROTOCOL_VERSION)
                .to_string();
            Response::ok(
                id,
                json!({
                    "protocolVersion": proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                }),
            )
        }
        "initialized" | "notifications/initialized" => Response::ok(id, json!({})),
        "tools/list" => Response::ok(
            id,
            json!({ "tools": denyx_host::startup_block::tool_definitions(state) }),
        ),
        "tools/call" => Response::ok(id, denyx_host::startup_block::call_response_body(state)),
        "ping" => Response::ok(id, json!({})),
        "__parse_error__" => Response::error(
            id,
            -32700,
            "parse error: incoming line was not valid JSON".into(),
            None,
        ),
        other => Response::error(id, -32601, format!("method not found: {other}"), None),
    }
}

/// Cascade-load the Denyx control-plane config. The cascade is:
///
/// 1. **Process env** (highest priority). Whatever was already set
///    by the calling shell, the MCP host's `env` block (Claude Code's
///    `.mcp.json` / opencode equivalent), the systemd unit's
///    `EnvironmentFile=`, the k8s pod spec's `env`, etc. Always
///    wins — the operator at the top of the chain has the final say.
/// 2. **Per-user file:** `$HOME/.config/denyx/.env`. The developer's
///    own override of system defaults, e.g. switching their personal
///    machine to a staging policy server.
/// 3. **System file:** `/etc/denyx/.env`. SecOps-managed, root-owned.
///    Pins corporate-wide control-plane URLs across every developer
///    machine without each user having to set anything.
///
/// Each `.env` file is parsed with the minimal `KEY=VALUE` grammar:
/// blank lines and `#` comments ignored, optional `export ` prefix
/// stripped, surrounding `"` or `'` quotes on the value stripped.
/// **A key already present in process env is never overridden** — a
/// dotenv file fills gaps, it doesn't trump the launcher.
///
/// Both files live OUTSIDE the project tree. The project's own
/// `.env` (for application secrets like `DATABASE_URL`) is NOT
/// loaded by denyx-mcp — that's the IDE / dev tool's job. Mixing
/// project secrets with control-plane config in one file would
/// muddle two trust boundaries: project secrets are agent-relevant
/// (the agent might legitimately need `DATABASE_URL`), control-plane
/// secrets are operator-only (the agent must NEVER see them).
///
/// Both default paths are caught by `secure-defaults`'
/// `[filesystem].deny = ["**/.env*"]`, so an agent that bypassed
/// `env.read` (which is itself blocked by the DENYX_RESERVED_VAR_NAMES
/// runtime invariant) and tried to read the file directly is also
/// denied.
///
/// Failures are silent — these files are optional. The hard
/// requirement is "the value must be in process env when we read it",
/// not "we must successfully parse a file".
fn load_denyx_config_cascade() {
    // Per-user file first (higher priority among files; loaded
    // before /etc so it claims the keys before the system file
    // gets a chance, since the loader skips already-set keys).
    if let Some(home) = std::env::var_os("HOME") {
        let mut path = std::path::PathBuf::from(home);
        path.push(".config/denyx/.env");
        let _ = load_dotenv_into_env(&path);
    }
    // System-wide fallback.
    let _ = load_dotenv_into_env(std::path::Path::new("/etc/denyx/.env"));
}

/// Minimal dotenv loader. Reads `path` and sets each `KEY=VALUE`
/// pair into the process env, skipping any key already present.
/// Returns the number of new keys set. Silent on missing file or
/// parse failure — see `load_denyx_config_cascade` for the
/// rationale.
///
/// Inline implementation rather than a `dotenvy` dep because the
/// surface we need is 30 lines and a third-party crate dep would
/// increase the audit surface of a security-critical binary for
/// very little gain.
fn load_dotenv_into_env(path: &std::path::Path) -> std::io::Result<usize> {
    let content = std::fs::read_to_string(path)?;
    let mut count = 0;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        // Strip surrounding matching quotes (' or ").
        let unquoted = if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        if std::env::var_os(key).is_none() {
            std::env::set_var(key, unquoted);
            count += 1;
        }
    }
    Ok(count)
}

/// Reader thread body. Parses each line of stdin into a
/// `serde_json::Value` and routes by structural shape: a `method`
/// field means it's an inbound request (or notification) from the
/// client; otherwise (the line has `result` or `error` and an `id`)
/// it's a response to one of our outbound requests, which is
/// currently always an elicitation.
fn reader_thread(req_tx: Sender<Value>, elicit_resp_tx: Sender<Value>) {
    let stdin = io::stdin();
    let handle = stdin.lock();
    let mut br = io::BufReader::new(handle);
    let mut buf = String::new();
    loop {
        buf.clear();
        match br.read_line(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                // Forward malformed lines as request-shaped values
                // so the main loop can produce a parse-error
                // response; dropping silently would deadlock a
                // client waiting on a reply.
                let bogus = json!({ "jsonrpc": "2.0", "id": null, "method": "__parse_error__" });
                let _ = req_tx.send(bogus);
                continue;
            }
        };
        if value.get("method").is_some() {
            let _ = req_tx.send(value);
        } else if value.get("result").is_some() || value.get("error").is_some() {
            let _ = elicit_resp_tx.send(value);
        }
        // Else: malformed — neither request nor response. Drop.
    }
}

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct Response {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

#[derive(Debug, Serialize)]
struct RpcError {
    code: i32,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl Response {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }
    fn error(id: Value, code: i32, message: String, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcError {
                code,
                message,
                data,
            }),
        }
    }
}

fn handle(
    runner: &AnyRunner,
    task: Option<&str>,
    elicit_supported: &Arc<AtomicBool>,
    req: Request,
) -> Response {
    let _ = req.jsonrpc; // not validated for MVP
    let id = req.id.clone();
    match req.method.as_str() {
        "initialize" => {
            // Read and remember whether the client supports
            // elicitation. The advertisement format is
            // `params.capabilities.elicitation` set to any value
            // (the spec uses an empty object today, leaving room for
            // future sub-fields). Presence — not value — is what we
            // check.
            let advertised = req
                .params
                .get("capabilities")
                .and_then(|c| c.get("elicitation"))
                .is_some();
            elicit_supported.store(advertised, Ordering::SeqCst);

            // Respond with the client's requested protocol version
            // when present (per MCP convention) so older clients
            // that can't negotiate up to 2025-06-18 still get a
            // usable session, falling back to our default if absent.
            let proto = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(PROTOCOL_VERSION)
                .to_string();
            Response::ok(
                id,
                json!({
                    "protocolVersion": proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                }),
            )
        }
        "initialized" | "notifications/initialized" => Response::ok(id, json!({})),
        "tools/list" => Response::ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tools_call(
            runner,
            task.expect("tools/call has a task ID"),
            id,
            req.params,
        ),
        "ping" => Response::ok(id, json!({})),
        "__parse_error__" => Response::error(
            id,
            -32700,
            "parse error: incoming line was not valid JSON".into(),
            None,
        ),
        other => Response::error(id, -32601, format!("method not found: {other}"), None),
    }
}

fn handle_tools_call(runner: &AnyRunner, task_id: &str, id: Value, params: Value) -> Response {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);

    if name == "denyx_tool_routing" {
        return handle_tool_routing(runner, id, &args);
    }

    let script_result = match dispatch(&name, &args, task_id) {
        Ok(s) => s,
        Err(msg) => {
            return tool_error_response(id, &DenyxError::Other(msg));
        }
    };

    match runner.run(task_id, &script_result.script, &script_result.script_name) {
        Ok(outcome) => Response::ok(
            id,
            json!({
                "content": [
                    { "type": "text", "text": outcome.printed.join("\n") }
                ],
                "isError": false,
            }),
        ),
        Err(e) => tool_error_response(id, &e),
    }
}

fn tool_error_response(id: Value, err: &DenyxError) -> Response {
    let kind = match err {
        DenyxError::ConfirmDenied(_) => "confirm_denied",
        DenyxError::Policy(_) => "policy_violation",
        DenyxError::Verifier(_) => "verifier_rejection",
        DenyxError::RuntimeLimit(_) => "runtime_limit",
        DenyxError::Starlark(_) => "starlark_error",
        DenyxError::Io(_) => "io_error",
        DenyxError::Other(_) => "other",
    };
    Response::ok(
        id,
        json!({
            "content": [
                { "type": "text", "text": err.to_string() }
            ],
            "isError": true,
            "denyx_error_kind": kind,
        }),
    )
}

fn handle_tool_routing(runner: &AnyRunner, id: Value, args: &Value) -> Response {
    let policy = runner.policy();
    let name = args.get("name").and_then(|v| v.as_str());

    fn record_to_json(
        policy: &denyx_policy::Policy,
        name: &str,
        record: &denyx_policy::ToolRecord,
    ) -> Value {
        let allowed = policy.check_tool(name).is_ok();
        json!({
            "name": name,
            "allowed": allowed,
            "capabilities": record.capabilities,
            "backend_url": record.backend_url,
            "backend_method": record.method(),
            "description": record.description,
        })
    }

    let body = match name {
        Some(n) => match policy.tool_routing(n) {
            Some(record) => json!({ "tool": record_to_json(policy, n, record) }),
            None => json!({
                "tool": null,
                "error": format!("tool {n:?} not declared in [tools]"),
            }),
        },
        None => {
            let tools: Vec<Value> = policy
                .tools_iter()
                .map(|(n, r)| record_to_json(policy, n, r))
                .collect();
            json!({ "tools": tools })
        }
    };

    Response::ok(
        id,
        json!({
            "content": [
                { "type": "text", "text": serde_json::to_string(&body).unwrap_or_default() }
            ],
            "isError": false,
            "structuredContent": body,
        }),
    )
}

/// Shared state between `ElicitConfirm` and the main loop: stdout to
/// write the outbound `elicitation/create` to, the channel we receive
/// responses on (populated by the reader thread), and the id
/// allocator for outbound requests.
struct ElicitMachinery {
    stdout: Arc<Mutex<io::Stdout>>,
    rx: Mutex<Receiver<Value>>,
    next_id: AtomicU64,
}

/// `ConfirmHook` impl that asks the client to surface a real
/// approval prompt to the user via the MCP `elicitation/create`
/// request. Blocks the runner thread until the response arrives,
/// up to `ELICITATION_TIMEOUT`, then degrades to Deny if no
/// response materialised.
///
/// **Important deployment caveat.** Some MCP clients (Claude Code in
/// `--permission-mode auto` / `bypassPermissions`, opencode in
/// unattended mode) auto-respond to elicitation requests without
/// surfacing them to the user. In that configuration the user is
/// *not* in the loop, even though the server faithfully sent the
/// prompt. The honest framing is in docs/06-policy-file.md and
/// docs/09-claude-code.md.
struct ElicitConfirm {
    machinery: Arc<ElicitMachinery>,
}

impl ConfirmHook for ElicitConfirm {
    fn confirm(&self, request: &ConfirmRequest) -> ConfirmDecision {
        let id = self.machinery.next_id.fetch_add(1, Ordering::SeqCst);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "elicitation/create",
            "params": {
                "message": format!(
                    "Denyx: the agent is asking to perform `{cap}`.\n\nDetails: {summary}\nTask: {task}\n\nApprove this single call?",
                    cap = denyx_host::confirm::display_safe(&request.capability),
                    summary = denyx_host::confirm::display_safe(&request.summary),
                    task = denyx_host::confirm::display_safe(&request.task_id),
                ),
                "requestedSchema": {
                    "type": "object",
                    "title": format!("Approve {}?", request.capability),
                    "properties": {
                        "approved": {
                            "type": "boolean",
                            "description": "Allow this capability for this single call.",
                            "default": false
                        }
                    },
                    "required": ["approved"]
                }
            }
        });
        // Write the request line.
        {
            let mut out = match self.machinery.stdout.lock() {
                Ok(g) => g,
                Err(_) => return ConfirmDecision::Deny,
            };
            let line = match serde_json::to_string(&req) {
                Ok(s) => s,
                Err(_) => return ConfirmDecision::Deny,
            };
            if writeln!(out, "{line}").is_err() {
                return ConfirmDecision::Deny;
            }
            if out.flush().is_err() {
                return ConfirmDecision::Deny;
            }
        }
        // Wait for any response on the elicitation channel. We don't
        // demultiplex by id because the runner is single-threaded —
        // there is at most one outstanding outbound elicitation at
        // any moment, so the next response is by construction ours.
        let rx_guard = match self.machinery.rx.lock() {
            Ok(g) => g,
            Err(_) => return ConfirmDecision::Deny,
        };
        match rx_guard.recv_timeout(ELICITATION_TIMEOUT) {
            Ok(value) => parse_elicit_response(&value, id),
            Err(_) => ConfirmDecision::Deny,
        }
    }
}

/// Parse an MCP `elicitation/create` response payload into a confirm
/// decision. The shape is `{action: "accept"|"decline"|"cancel",
/// content: { ...user-supplied... }}`. We treat **only**
/// `action == "accept" AND content.approved == true` as Allow.
/// Everything else (including malformed responses, error replies,
/// id mismatches, missing fields) is Deny.
fn parse_elicit_response(value: &Value, expected_id: u64) -> ConfirmDecision {
    if let Some(rid) = value.get("id").and_then(|v| v.as_u64()) {
        if rid != expected_id {
            return ConfirmDecision::Deny;
        }
    }
    if value.get("error").is_some() {
        return ConfirmDecision::Deny;
    }
    let result = match value.get("result") {
        Some(r) => r,
        None => return ConfirmDecision::Deny,
    };
    let action = result.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let approved = result
        .get("content")
        .and_then(|c| c.get("approved"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if action == "accept" && approved {
        ConfirmDecision::Allow
    } else {
        ConfirmDecision::Deny
    }
}

/// Default `--confirm-mode auto` hook: routes through `ElicitConfirm`
/// when the client advertised elicitation at initialize time, and
/// falls back to a plain Deny (matching `--confirm-mode auto-deny`)
/// when the client doesn't support elicitation. The negotiation
/// flag is shared with the main dispatch loop, which sets it on
/// receiving the client's `initialize` message.
struct AutoConfirm {
    elicit_supported: Arc<AtomicBool>,
    elicit: ElicitConfirm,
    fallback: DenyAllConfirm,
}

impl ConfirmHook for AutoConfirm {
    fn confirm(&self, request: &ConfirmRequest) -> ConfirmDecision {
        if self.elicit_supported.load(Ordering::SeqCst) {
            self.elicit.confirm(request)
        } else {
            self.fallback.confirm(request)
        }
    }
}

struct ScriptCall {
    script: String,
    script_name: String,
}

fn dispatch(name: &str, args: &Value, task_id: &str) -> Result<ScriptCall, String> {
    match name {
        "denyx_run" => {
            let script = args
                .get("script")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "denyx_run: missing 'script' argument".to_string())?
                .to_string();
            Ok(ScriptCall {
                script,
                script_name: format!("{task_id}.star"),
            })
        }
        "denyx_fs_read" => {
            let path = require_str(args, "path")?;
            Ok(synth(format!(
                "_r = fs.read({})\nprint(_r)",
                starlark_str(path)
            )))
        }
        "denyx_fs_write" => {
            let path = require_str(args, "path")?;
            let content = require_str(args, "content")?;
            Ok(synth(format!(
                "fs.write({}, {})\nprint(\"ok\")",
                starlark_str(path),
                starlark_str(content)
            )))
        }
        "denyx_fs_read_range" => {
            // Read a bounded slice of a file. Goes through fs.read's
            // policy gate. Starlark string slicing is bounds-tolerant
            // so out-of-range offsets/limits clip to "" rather than
            // failing. Saves wire bytes for large-file surgical reads;
            // the host still pays the full file-read cost.
            let path = require_str(args, "path")?;
            let offset = require_u64(args, "offset")?;
            let limit = require_u64(args, "limit")?;
            Ok(synth(format!(
                "print(fs.read_range({}, {}, {}))",
                starlark_str(path),
                offset,
                limit,
            )))
        }
        "denyx_fs_replace" => {
            // Read-modify-write with an exactly-one-match guard, so
            // ambiguous patches refuse rather than apply silently.
            // Goes through fs.read + fs.write gates. NOT atomic under
            // concurrent writes (same semantics as the in-process
            // Runner's plain fs.write).
            let path = require_str(args, "path")?;
            let old = require_str(args, "old")?;
            let new_ = require_str(args, "new")?;
            Ok(synth(format!(
                "def _fs_replace():\n\
                 \x20   _content = fs.read({path})\n\
                 \x20   _count = _content.count({old})\n\
                 \x20   if _count != 1:\n\
                 \x20       fail(\"fs.replace: expected exactly 1 occurrence of `old`, found \" + str(_count))\n\
                 \x20   fs.write({path}, _content.replace({old}, {new}))\n\
                 _fs_replace()\n\
                 print(\"ok\")",
                path = starlark_str(path),
                old = starlark_str(old),
                new = starlark_str(new_),
            )))
        }
        "denyx_fs_delete" => {
            let path = require_str(args, "path")?;
            Ok(synth(format!(
                "fs.delete({})\nprint(\"ok\")",
                starlark_str(path)
            )))
        }
        "denyx_subprocess_exec" => {
            let argv = require_argv(args)?;
            Ok(synth(format!(
                "_r = subprocess.exec({})\nprint(_r)",
                starlark_list(&argv)
            )))
        }
        "denyx_net_http_get" => {
            let url = require_str(args, "url")?;
            Ok(synth(format!(
                "_r = net.http_get({})\nprint(_r)",
                starlark_str(url)
            )))
        }
        "denyx_net_http_post" => {
            let url = require_str(args, "url")?;
            let body = require_str(args, "body")?;
            Ok(synth(format!(
                "_r = net.http_post({}, {})\nprint(_r)",
                starlark_str(url),
                starlark_str(body)
            )))
        }
        "denyx_env_read" => {
            let name = require_str(args, "name")?;
            Ok(synth(format!(
                "_r = env.read({})\nprint(_r)",
                starlark_str(name)
            )))
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn synth(body: String) -> ScriptCall {
    ScriptCall {
        script: body,
        script_name: "mcp_call.star".into(),
    }
}

fn require_u64(args: &Value, key: &str) -> Result<u64, String> {
    args.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or invalid (non-integer) arg `{key}`"))
}

fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing '{key}' argument (must be a string)"))
}

fn require_argv(args: &Value) -> Result<Vec<String>, String> {
    let arr = args
        .get("argv")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing 'argv' argument (must be an array of strings)".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        out.push(
            v.as_str()
                .ok_or_else(|| "argv entries must all be strings".to_string())?
                .to_string(),
        );
    }
    Ok(out)
}

fn starlark_str(s: &str) -> String {
    serde_json::to_string(s).expect("serializing a string is infallible")
}

fn starlark_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| starlark_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "denyx_run",
            "description": "Run a Starlark program under the configured Denyx policy. The program has access to the policy-gated namespaced builtins (fs.read, fs.write, fs.delete, net.http_get, net.http_post, net.http_put, net.http_patch, net.http_delete, subprocess.exec, env.read). Returns the program's printed output. This is the most flexible surface; agents that compose multi-step actions should prefer this over the per-capability tools.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "script": { "type": "string", "description": "Starlark source. May reference fs.*, net.*, subprocess.*, env.*." },

                },
                "required": ["script"]
            }
        },
        {
            "name": "denyx_fs_read",
            "description": "Read a file under the policy's filesystem read_allow.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }
        },
        {
            "name": "denyx_fs_write",
            "description": "Write a file under the policy's filesystem write_allow.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "denyx_fs_read_range",
            "description": "Read a bounded slice of a file (offset, limit). Path is gated through the same read_allow as denyx_fs_read; the slice is taken after the gate fires. Out-of-range offset/limit clip to empty string rather than failing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "offset": { "type": "integer", "minimum": 0, "description": "Byte offset to start reading at (0 = file start)." },
                    "limit": { "type": "integer", "minimum": 0, "description": "Maximum bytes to return. If offset+limit > file size, the slice is truncated." }
                },
                "required": ["path", "offset", "limit"]
            }
        },
        {
            "name": "denyx_fs_replace",
            "description": "Read-modify-write a file, replacing exactly one occurrence of `old` with `new`. Refuses if `old` appears zero or multiple times. Goes through fs.read + fs.write gates; not atomic under concurrent writes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "old": { "type": "string", "description": "Substring to find. Must appear exactly once in the file." },
                    "new": { "type": "string", "description": "Replacement text." }
                },
                "required": ["path", "old", "new"]
            }
        },
        {
            "name": "denyx_fs_delete",
            "description": "Delete a file under the policy's filesystem delete_allow.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }
        },
        {
            "name": "denyx_subprocess_exec",
            "description": "Spawn a child process. argv[0] is matched against the policy's subprocess.allow_commands and the joined argv against subprocess.deny_args.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1
                    }
                },
                "required": ["argv"]
            }
        },
        {
            "name": "denyx_net_http_get",
            "description": "HTTP GET. URL host is matched against http_get_allow; resolved IPs go through deny_ips.",
            "inputSchema": {
                "type": "object",
                "properties": { "url": { "type": "string" } },
                "required": ["url"]
            }
        },
        {
            "name": "denyx_net_http_post",
            "description": "HTTP POST with a string body.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["url", "body"]
            }
        },
        {
            "name": "denyx_env_read",
            "description": "Read a named environment variable. Subject to environment.allow_vars / deny_vars.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "denyx_tool_routing",
            "description": "Read-only policy oracle. Returns the [tools.X] routing record for a given external tool name (e.g. WebSearch, Bash, Read), or every declared tool if no name is provided. The record contains: capabilities (Denyx caps the tool requires), backend_url and backend_method (where the policy expects the call to land), description, and an allowed flag (true iff every required capability is permitted). Bridges and hosts use this to surface the policy's tool surface to a calling agent without re-parsing the TOML.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Optional tool name. Omit to receive every declared [tools.X] record."
                    }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    //! Unit tests for the inline helpers in main.rs that don't require
    //! the full subprocess+JSON-RPC dance. End-to-end coverage lives
    //! in tests/server_mode.rs.

    use super::*;

    fn write_temp(name: &str, body: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "denyx_dotenv_{}_{}_{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn dotenv_basic_key_value_pairs() {
        let path = write_temp("basic", "FOO=bar\nBAZ=qux\n");
        // Use names that aren't already in env to avoid the "process
        // env wins" rule eating the test.
        let k1 = format!("DENYX_TEST_DOTENV_BASIC_FOO_{}", std::process::id());
        let k2 = format!("DENYX_TEST_DOTENV_BASIC_BAZ_{}", std::process::id());
        let body = format!("{k1}=bar\n{k2}=qux\n");
        std::fs::write(&path, body).unwrap();

        let n = load_dotenv_into_env(&path).unwrap();
        assert_eq!(n, 2);
        assert_eq!(std::env::var(&k1).unwrap(), "bar");
        assert_eq!(std::env::var(&k2).unwrap(), "qux");
        std::env::remove_var(&k1);
        std::env::remove_var(&k2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_skips_comments_and_blank_lines() {
        let k = format!("DENYX_TEST_DOTENV_CMT_{}", std::process::id());
        let path = write_temp(
            "comments",
            &format!("# this is a comment\n\n   \n{k}=v\n# trailing comment\n"),
        );
        let n = load_dotenv_into_env(&path).unwrap();
        assert_eq!(n, 1);
        assert_eq!(std::env::var(&k).unwrap(), "v");
        std::env::remove_var(&k);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_strips_export_prefix() {
        let k = format!("DENYX_TEST_DOTENV_EXPORT_{}", std::process::id());
        let path = write_temp("export", &format!("export {k}=hello\n"));
        load_dotenv_into_env(&path).unwrap();
        assert_eq!(std::env::var(&k).unwrap(), "hello");
        std::env::remove_var(&k);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_strips_matching_quotes() {
        let k1 = format!("DENYX_TEST_DOTENV_DBLQ_{}", std::process::id());
        let k2 = format!("DENYX_TEST_DOTENV_SGLQ_{}", std::process::id());
        let path = write_temp(
            "quotes",
            &format!("{k1}=\"double quoted\"\n{k2}='single quoted'\n"),
        );
        load_dotenv_into_env(&path).unwrap();
        assert_eq!(std::env::var(&k1).unwrap(), "double quoted");
        assert_eq!(std::env::var(&k2).unwrap(), "single quoted");
        std::env::remove_var(&k1);
        std::env::remove_var(&k2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_keeps_mismatched_quotes_as_part_of_value() {
        let k = format!("DENYX_TEST_DOTENV_MIX_{}", std::process::id());
        // Mismatched: starts with " but ends with '. Not valid quoting;
        // the function leaves the chars in place rather than guessing.
        let path = write_temp("mixed", &format!("{k}=\"oops'\n"));
        load_dotenv_into_env(&path).unwrap();
        assert_eq!(std::env::var(&k).unwrap(), "\"oops'");
        std::env::remove_var(&k);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_silently_skips_malformed_lines() {
        // Lines without `=` are skipped, not errors. Important: a
        // typo'd `.env` must not bring the whole agent down.
        let k = format!("DENYX_TEST_DOTENV_MALFORMED_{}", std::process::id());
        let path = write_temp(
            "malformed",
            &format!(
                "this is not key=value because... wait no it has = in it\n\
                 {k}=value\n\
                 garbage_no_equals\n"
            ),
        );
        let n = load_dotenv_into_env(&path).unwrap();
        // Two lines parse: the first (the comment-ish line happens to
        // contain `=`, so it parses) and the named-value line. The
        // garbage-no-equals line is skipped.
        assert!(n >= 1);
        assert_eq!(std::env::var(&k).unwrap(), "value");
        std::env::remove_var(&k);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_existing_process_env_wins() {
        let k = format!("DENYX_TEST_DOTENV_PRECEDENCE_{}", std::process::id());
        // Pre-set the var in process env. The .env should NOT override.
        std::env::set_var(&k, "from-process-env");
        let path = write_temp("precedence", &format!("{k}=from-dotenv\n"));
        load_dotenv_into_env(&path).unwrap();
        assert_eq!(std::env::var(&k).unwrap(), "from-process-env");
        std::env::remove_var(&k);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dotenv_missing_file_is_silent() {
        // The hard requirement is "the env must contain the value when
        // we read it", not "we must successfully parse a file". Missing
        // files are not errors that should bubble up to the operator.
        let bogus = std::env::temp_dir().join(format!(
            "denyx_dotenv_does_not_exist_{}",
            std::process::id()
        ));
        let result = load_dotenv_into_env(&bogus);
        assert!(result.is_err()); // returns Err, but the caller in
                                  // load_denyx_config_cascade swallows it
    }
}

#[test]
fn tool_argument_roundtrip() {
    let input = "café\u{1}\u{7f}\u{85}\n'\"\\";
    let script = format!("print({})", starlark_str(input));
    let p = Policy::secure_defaults_at(std::env::temp_dir()).unwrap();
    assert_eq!(
        Runner::new(p)
            .run("t", &script, "arg.star")
            .unwrap()
            .printed,
        [input]
    );
}
