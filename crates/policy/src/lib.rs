//! Denyx policy types and runtime matchers.
//!
//! Policy is parsed configuration data, not executable code, so an agent
//! script cannot mutate or rewrite the policy from inside the sandbox.
//! Three sections: filesystem (gitignore-style path rules), network
//! (host/IP allowlist + denylist), and functions (Starlark builtin
//! allowlist).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub mod presets;

#[cfg(target_os = "linux")]
mod landlock_probe;

/// Environment-variable names reserved by the Denyx runtime itself
/// for control-plane configuration (the bearer token used to fetch
/// policies and post audit events; the policy and audit URLs).
///
/// These are denied to agent scripts **unconditionally** — no policy
/// can grant `env.read` of any of these, and no `allow_vars` /
/// `local_only_vars` entry can put any of them in a child process's
/// environment. The deny lives in `Policy::check_env_read` and
/// `Policy::subprocess_env`, so it applies regardless of inheritance,
/// negation (e.g. `!DENYX_AUTH_TOKEN`), or directly-authored allow
/// lists.
///
/// The list is an explicit set rather than a prefix (`DENYX_*`)
/// because well-formed test fixtures, examples, and operator scripts
/// legitimately use `DENYX_*`-prefixed env var names that are NOT
/// runtime credentials (e.g. `DENYX_DEMO_SECRET` in the exfil probe).
/// Restricting to a curated list keeps those flows working while
/// closing the credential-exfiltration surface.
pub const DENYX_RESERVED_VAR_NAMES: &[&str] = &[
    "DENYX_AUTH_TOKEN",
    "DENYX_TOKEN",
    "DENYX_SERVER_TOKEN",
    "DENYX_JWT",
    "DENYX_API_KEY",
    "DENYX_POLICY_URL",
    "DENYX_AUDIT_URL",
];

/// Whether the given env var name is on the reserved list. See
/// [`DENYX_RESERVED_VAR_NAMES`] for the rationale.
pub fn is_denyx_reserved_var(name: &str) -> bool {
    DENYX_RESERVED_VAR_NAMES.contains(&name)
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy denies {action} on path {path:?}: {reason}")]
    PathDenied {
        action: &'static str,
        path: PathBuf,
        reason: String,
    },
    #[error("policy denies {action} on host {host:?}: {reason}")]
    HostDenied {
        action: &'static str,
        host: String,
        reason: String,
    },
    #[error("policy denies call to function {name:?}: {reason}")]
    FunctionDenied { name: String, reason: String },
    #[error("policy denies tool {name:?}: {reason}")]
    ToolDenied { name: String, reason: String },
    #[error("policy denies env var {name:?}: {reason}")]
    EnvDenied { name: String, reason: String },
    #[error("policy denies subprocess command {command:?}: {reason}")]
    CommandDenied { command: String, reason: String },
    #[error("policy denies subprocess command {command:?} with forbidden argument pattern {pattern:?}: {reason}")]
    ArgsDenied {
        command: String,
        pattern: String,
        reason: String,
    },
    #[error("policy file is invalid: {0}")]
    Invalid(String),
    #[error(
        "policy file at {policy_path:?} is itself matched by [filesystem].{action}_allow; refusing to load — an agent that can {action} its own policy can disable every other rule. Tighten your allow patterns or add the policy file to [filesystem].deny."
    )]
    SelfWritable {
        policy_path: PathBuf,
        action: &'static str,
    },
    #[error(
        "{role} at {path:?} is matched by [filesystem].{action}_allow; refusing to load — the {role} must be unreachable to the agent so it can't tamper with the evidentiary trail or the runtime contract. Tighten your allow patterns or add the path to [filesystem].deny."
    )]
    ProtectedPath {
        role: &'static str,
        path: PathBuf,
        action: &'static str,
    },
    #[error("runtime cap exceeded: {kind} ({detail})")]
    RuntimeLimit { kind: &'static str, detail: String },
}

/// Top-level policy. Loaded from a TOML file. The `source_path` is
/// retained so the runtime can re-read on every call (defeats in-memory
/// tampering).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Optional schema version. Consumers that pin to a major version
    /// should reject files whose `version` mismatches. Absent = "I'll
    /// take whatever you parse".
    #[serde(default)]
    pub version: Option<String>,

    /// Inherit from a named built-in preset. The preset is loaded as
    /// the base and this file's fields are merged on top: list fields
    /// (allow/deny lists) concat with dedup; map fields (deny_args)
    /// key-merge with per-key concat; scalars are "this file wins".
    /// Currently supported: `"secure-defaults"`.
    #[serde(default)]
    pub inherits: Option<String>,

    /// Free-form metadata for humans / CI. Not interpreted.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,

    #[serde(default)]
    pub filesystem: FilesystemPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub environment: EnvironmentPolicy,
    #[serde(default)]
    pub subprocess: SubprocessPolicy,
    /// Resource caps applied to the Starlark evaluator itself, not
    /// to any specific capability. Optional; absent ⇒ unlimited.
    #[serde(default)]
    pub runtime: RuntimePolicy,
    /// Map from external tool names (as exposed by an MCP host or an
    /// IDE agent runtime) to the dotted Denyx capability names the
    /// tool requires. A consuming host that receives a tool call (e.g.
    /// `Bash {command: "ls"}`) looks up `Bash` here, gets back
    /// `["subprocess.exec"]`, and verifies each capability against the
    /// derived capability set before invoking the tool.
    ///
    /// Default-deny: a tool not declared here is rejected by
    /// `Policy::check_tool`.
    ///
    /// The TOML accepts two forms per entry — a bare list of
    /// capability names (`Read = ["fs.read"]`) or a full
    /// [`ToolRecord`] table with optional `backend_url` /
    /// `backend_method` / `description` routing hints.
    #[serde(default, deserialize_with = "deserialize_tools")]
    pub tools: std::collections::BTreeMap<String, ToolRecord>,
    #[serde(default)]
    pub requires_approval: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPolicy {
    #[serde(default)]
    pub read_allow: Vec<String>,
    /// Paths whose CONTENTS are readable by the script but whose value
    /// must never leave the runtime back to the calling host. A read
    /// matching a `local_only_read` pattern succeeds and the returned
    /// content is tainted: every output sink (printed lines, audit
    /// payloads, MCP tool results) is scrubbed for any occurrence of
    /// the value before crossing the runtime boundary. Local-only wins
    /// over a plain `read_allow` if both match.
    #[serde(default)]
    pub local_only_read: Vec<String>,
    #[serde(default)]
    pub write_allow: Vec<String>,
    #[serde(default)]
    pub delete_allow: Vec<String>,
    /// Belt-and-suspenders denylist applied to all three actions. Deny
    /// wins over allow.
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub http_get_allow: Vec<String>,
    #[serde(default)]
    pub http_post_allow: Vec<String>,
    /// Reserved for future enforcement; included in the schema so
    /// portable policy files can declare PUT/PATCH/DELETE intent today.
    #[serde(default)]
    pub http_put_allow: Vec<String>,
    #[serde(default)]
    pub http_patch_allow: Vec<String>,
    #[serde(default)]
    pub http_delete_allow: Vec<String>,
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    #[serde(default)]
    pub deny_ips: Vec<String>,
    /// Hosts whose HTTP response bodies are readable by the script but
    /// must never leave the runtime back to the calling host. A
    /// response from any `local_only_hosts` host (regardless of verb)
    /// is tainted at the runtime boundary. The host must additionally
    /// be in the appropriate `http_*_allow` list (or in
    /// `local_only_hosts` is treated as the allow source — see
    /// resolution rules in EnvironmentPolicy::local_only_vars docs).
    #[serde(default)]
    pub local_only_hosts: Vec<String>,
    /// Per-call HTTP timeout in seconds. Applies to every
    /// `net.http_*` builtin uniformly. `None` (the default) means
    /// "use the built-in default of 30s"; set to a positive value
    /// to tighten or loosen, set to a very small value (e.g. 1) to
    /// keep an unhealthy backend from hanging the agent.
    ///
    /// Note: this is the *total* request timeout, not connect/read
    /// individually. A request that fails to complete within the
    /// budget surfaces as a runtime error from the affected
    /// builtin.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

// FunctionPolicy was removed. Capabilities are now derived from the
// resource sections alone — populating `[filesystem].read_allow`
// implies `fs.read` is permitted, populating
// `[subprocess].allow_commands` implies `subprocess.exec`, and so on.
// See `derive_capabilities` below.

/// Resource caps that apply to the Starlark evaluator itself.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimePolicy {
    /// Wall-time cap, in seconds. Checked at every effecting
    /// capability call (`fs.read`, `net.http_*`, `subprocess.exec`,
    /// `env.read`); a call past the deadline returns a
    /// `RuntimeLimit` error before the action runs. Pure
    /// computation (loops with no I/O) is NOT caught by this — it
    /// runs inside Starlark's evaluator and there is no public
    /// per-statement abort hook. Run inside a container if you
    /// need total isolation.
    ///
    /// `None` (default) ⇒ no time limit.
    #[serde(default)]
    pub max_seconds: Option<u64>,
    /// Maximum Starlark call-stack depth. Defends against recursion
    /// bombs. Forwarded to `Evaluator::set_max_callstack_size`.
    /// `None` (default) ⇒ Starlark's built-in default
    /// (typically a few hundred).
    #[serde(default)]
    pub max_callstack_size: Option<usize>,
    /// When `true`, once ANY local-only read (`fs.read`/`env.read`
    /// of a `local_only_*`-marked resource, or subprocess stdout/
    /// stderr from a `local_only_commands` entry) has occurred
    /// anywhere in a script's execution, every subsequent
    /// host call and print is refused. This includes reads because
    /// their arguments can reach audit and confirmation consumers.
    /// The same rule applies to local-only HTTP responses and file
    /// ranges, even for empty values.
    ///
    /// This is strictly stronger than the default per-value taint
    /// scrub: the runtime taint layer (`crates/host/src/taint.rs`)
    /// only recognizes a documented, finite set of transforms
    /// (reverse, hex, XOR, base64, ROT-N) plus chunking — a script
    /// that transforms a secret some other way (a script-generated
    /// key, compression, any keyed cipher) can still leak it past
    /// that layer. This flag stops later explicit outputs. Earlier
    /// effects, timing, and success or failure remain observable.
    /// This mode applies only within the current execution.
    ///
    /// `false` (default) ⇒ today's per-value taint scrub only,
    /// unchanged behavior.
    #[serde(default)]
    pub no_output_after_local_only_read: bool,
    /// Per-capability call-count cap (e.g. `net.http_get = 20`). The
    /// (N+1)th call to a capped capability is refused with
    /// `RuntimeLimit`, regardless of wall-time or fuel remaining. Only
    /// bounds call *count* — `[runtime].max_seconds` and (on the wasm
    /// path) fuel already bound time/CPU; nothing previously bounded
    /// repetition, so a runaway loop calling an individually-harmless,
    /// allow-listed capability many times sailed through unmodified.
    /// This targets exactly that "agentic mistake" shape (a loop, not
    /// a single dangerous call), not malice.
    ///
    /// Empty map (default) ⇒ no per-capability cap.
    #[serde(default)]
    pub max_calls_per_capability: BTreeMap<String, u64>,
    /// Global cap on the total number of effecting capability calls
    /// (summed across every capability) in a single run. Same
    /// motivation as `max_calls_per_capability`, at the whole-script
    /// level instead of per-capability.
    ///
    /// `None` (default) ⇒ no total-call cap.
    #[serde(default)]
    pub max_total_calls: Option<u64>,
}

/// Full record for a `[tools.X]` entry: the capabilities it requires
/// plus optional routing hints (where the tool's outbound call should
/// go, how it should be made). The routing fields are *informational*
/// — the network policy is still the enforcement layer; a `backend_url`
/// must additionally satisfy `[network].http_*_allow` at call time.
///
/// Two TOML forms are accepted (see custom deserializer):
///
/// ```toml
/// # Short form — just a list of required capabilities:
/// Read = ["fs.read"]
///
/// # Long form — full record with routing hints:
/// [tools.WebSearch]
/// capabilities  = ["net.http_get"]
/// backend_url   = "https://searx.be/search"
/// backend_method = "GET"
/// description   = "Privacy-respecting open-source meta-search."
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolRecord {
    /// Denyx capabilities the tool requires. The tool is permitted iff
    /// every entry here has a populated resource section.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Routing hint: the URL this tool's outbound HTTP call is
    /// expected to target. Bridges (e.g. the local-executor harness)
    /// can read this to inject "for WebSearch, GET this URL" into the
    /// system prompt, instead of leaving the local model to guess.
    #[serde(default)]
    pub backend_url: Option<String>,
    /// Routing hint: HTTP method. "GET" / "POST" / "PUT" / "PATCH" /
    /// "DELETE". Defaults to GET when absent.
    #[serde(default)]
    pub backend_method: Option<String>,
    /// Free-form human / system-prompt description.
    #[serde(default)]
    pub description: Option<String>,
}

impl ToolRecord {
    /// Convenience: HTTP method as an uppercase &str, defaulting to
    /// "GET" when not declared.
    pub fn method(&self) -> &str {
        self.backend_method.as_deref().unwrap_or("GET")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentPolicy {
    /// Exact env var names the script may read. Default-deny.
    #[serde(default)]
    pub allow_vars: Vec<String>,
    /// Names that are never readable, even if present in `allow_vars`.
    /// Belt-and-suspenders against typos that leak credentials.
    #[serde(default)]
    pub deny_vars: Vec<String>,
    /// Names readable by the script but whose values must NEVER leave
    /// the runtime back to the calling host. The runtime taints values
    /// returned from `env.read` for these names: every script output
    /// (printed lines, audit-log payloads, MCP tool results) is
    /// scanned and any occurrence of the value is replaced with
    /// `[REDACTED]` before it crosses the runtime boundary.
    ///
    /// Use case: a cloud orchestrator delegates to a local executor;
    /// the local executor needs the user's API key to call a remote
    /// service, but the key must not bubble up to the cloud
    /// orchestrator. The local model can still pass the key into a
    /// `net.http_get` / `net.http_post` call (an outbound effect
    /// gated by the network policy); only the *return path* out of
    /// the runtime is scrubbed.
    ///
    /// Resolution (deny wins, taint wins over plain allow):
    ///   - in `deny_vars`        → read fails
    ///   - in `local_only_vars`  → read succeeds, value is tainted
    ///   - in `allow_vars` only  → read succeeds, value is plain
    ///   - in none of the above  → read fails
    #[serde(default)]
    pub local_only_vars: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SubprocessPolicy {
    /// Commands the script may exec, matched against the basename of
    /// argv[0]. Empty means "no commands at all", even if the
    /// `subprocess.exec` capability is otherwise allowed.
    #[serde(default)]
    pub allow_commands: Vec<String>,
    /// Commands whose stdout/stderr the script may read but must
    /// never leave the runtime back to the calling host. Subprocess
    /// output from any local-only command is tainted; its bytes will
    /// be redacted in printed output, audit payloads, and MCP results.
    /// Local-only wins over plain `allow_commands` if both match.
    #[serde(default)]
    pub local_only_commands: Vec<String>,
    /// Commands that are never permitted; deny wins over allow.
    #[serde(default)]
    pub deny_commands: Vec<String>,
    /// Per-command argument denylist. Map keys are commands (basename
    /// match), values are forbidden argument patterns (substring match
    /// against the joined argv). Examples: `"git" = ["push --force",
    /// "reset --hard"]`. Reserved for future enforcement; declared in
    /// the spec so portable policies can capture intent today.
    #[serde(default)]
    pub deny_args: std::collections::BTreeMap<String, Vec<String>>,
    /// Per-command argument approval list. Map keys are commands
    /// (basename match), values are argument patterns (substring
    /// match against the joined argv) that trigger the confirm hook
    /// before the call proceeds. Same matching shape as `deny_args`,
    /// but the outcome is a per-call human prompt instead of an
    /// unconditional deny.
    ///
    /// Useful when an operator trusts a binary in general but wants
    /// a human-in-the-loop for specific dangerous subcommands. For
    /// example, `"git" = ["push", "reset --hard"]` lets the agent
    /// run `git add` / `git commit` / `git diff` freely but prompts
    /// before any `git push` or `reset --hard`. This is the finer-
    /// grained complement to the top-level `requires_approval` list,
    /// which fires the hook for **every** call of a capability.
    ///
    /// If `"subprocess.exec"` is already in the top-level
    /// `requires_approval`, the per-argv list is a no-op (the
    /// capability-level catch-all already fires for every call).
    #[serde(default)]
    pub requires_approval_args: std::collections::BTreeMap<String, Vec<String>>,
    /// OS-level isolation mode for subprocess.exec. "none" (default)
    /// runs the child as a normal process inheriting the parent's
    /// filesystem and (filtered) env. "bwrap" wraps every call with
    /// bubblewrap, building a fresh namespaced jail per call whose
    /// view of the filesystem is exactly what the policy permits —
    /// at the OS layer, not just at the argv-scan layer. The child
    /// literally cannot reach paths Denyx didn't bind in.
    ///
    /// Linux-only for v1. macOS / Windows operators get the
    /// language-runtime defenses (argv path gate + deny lists);
    /// platform-specific sandbox backends (sandbox-exec, Job
    /// Objects) are future work.
    ///
    /// When set to "bwrap", policy load verifies the bubblewrap
    /// binary is on PATH and refuses to start otherwise.
    #[serde(default)]
    pub sandbox: SandboxMode,
}

/// OS-level isolation backend for `subprocess.exec`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    /// Apply the strongest confinement this host supports: on Linux
    /// with Landlock available, the same filesystem + TCP restriction
    /// as `Landlock` plus the `seccomp` syscall denylist, installed
    /// best-effort (a child the kernel can't confine still runs). On a
    /// host without Landlock it is equivalent to `None`. The default,
    /// so subprocesses are confined out of the box. Set `none` to opt
    /// a trusted policy out (e.g. a dev policy whose build children
    /// legitimately need broad toolchain access); set `landlock` or
    /// `bwrap` to REQUIRE that backend and fail load if it is absent.
    #[default]
    Auto,
    /// Run the child as a regular process. Denyx's argv path-gate
    /// + deny lists are the defense. Cross-platform.
    None,
    /// Wrap each call with bubblewrap. Linux-only. The child
    /// receives a constructed filesystem view; paths outside the
    /// policy's allow lists do not exist for it.
    Bwrap,
    /// Restrict the child in-process via Landlock (Linux 5.13+,
    /// unprivileged — no user namespaces, no external binary,
    /// applied via `landlock_restrict_self` in the forked child
    /// before exec). A narrower guarantee than bwrap: Landlock scopes
    /// filesystem access (and, on kernels new enough for Landlock ABI
    /// v4+, TCP bind/connect) but has no PID/UTS/IPC namespace
    /// isolation and no bind-mount view construction — the child
    /// still sees the real filesystem tree, just denied access
    /// outside the granted paths. Complementary to bwrap, not a
    /// replacement: prefer this when bwrap's namespace requirements
    /// aren't available (containers, hardened kernels disabling
    /// unprivileged user namespaces) but Landlock is. See
    /// `docs/landlock-evaluation.md`.
    Landlock,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxMode::Auto => "auto",
            SandboxMode::None => "none",
            SandboxMode::Bwrap => "bwrap",
            SandboxMode::Landlock => "landlock",
        }
    }
}

impl PolicyFile {
    pub fn from_toml_str(s: &str) -> Result<Self> {
        if let Ok(table) = s.parse::<toml::Table>() {
            if table.contains_key("functions") {
                anyhow::bail!(
                    "parse policy TOML: the [functions] block is no longer supported and \
                     restricts nothing; capabilities derive from the resource sections \
                     ([filesystem], [network], [environment], [subprocess]). Remove \
                     [functions] and leave empty any resource list whose capability \
                     should stay denied."
                );
            }
        }
        toml::from_str(s).context("parse policy TOML")
    }

    /// Merge `over` on top of `self`. List fields concat with dedup
    /// and gitignore-style negation (`"!X"` strips `X`); map fields
    /// (`tools`, `subprocess.deny_args`) merge per-key with the same
    /// negation rules; scalars favor `over` when set.
    ///
    /// Public so embedding hosts can layer policies programmatically
    /// (for example, a per-task overlay on top of a project policy).
    pub fn merge_with(self, over: PolicyFile) -> PolicyFile {
        merge_policy_files(self, over)
    }

    /// Resolve `inherits` by loading the named preset, parsing it, and
    /// merging this file on top. If `inherits` is `None`, returns self
    /// unchanged. Errors if the preset name is unknown.
    pub fn resolve_inheritance(self) -> Result<Self> {
        let Some(name) = self.inherits.clone() else {
            return Ok(self);
        };
        let preset_src = presets::lookup(&name).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown policy preset: {name:?}; known presets: {:?}",
                presets::names()
            )
        })?;
        let base = PolicyFile::from_toml_str(preset_src)
            .with_context(|| format!("parse built-in preset {name:?}"))?;
        Ok(merge_policy_files(base, self))
    }
}

/// Merge an inherited list (`base`) with a user-file list (`over`),
/// supporting gitignore-style negation:
///
/// - `"X"` adds `X` (with dedup against base).
/// - `"!X"` removes `X` from the result if present. If `X` wasn't in
///   the base, this is a silent no-op.
///
/// Negations are intentional weakening of an inherited deny — they're
/// visible in the policy file (`!~/.aws/**` is hard to mistake for a
/// typo) and survive every code review the policy goes through.
/// Within a single user file, order matters: `["!X", "X"]` ends with
/// `X` present; `["X", "!X"]` ends with `X` absent.
fn concat_dedup(mut base: Vec<String>, over: Vec<String>) -> Vec<String> {
    for v in over {
        if let Some(target) = v.strip_prefix('!') {
            base.retain(|item| item != target);
        } else if !base.contains(&v) {
            base.push(v);
        }
    }
    base
}

/// Merge `[tools]` maps. Capability lists merge per-key with
/// concat-dedup-and-negation (`"!fs.write"` strips that capability
/// from an inherited entry). Routing hints (`backend_url`,
/// `backend_method`, `description`) merge as scalar overlays — `over`
/// wins when set, otherwise `base` wins.
fn merge_tools(
    mut base: std::collections::BTreeMap<String, ToolRecord>,
    over: std::collections::BTreeMap<String, ToolRecord>,
) -> std::collections::BTreeMap<String, ToolRecord> {
    for (k, v) in over {
        let entry = base.entry(k).or_default();
        // Capabilities: gitignore-style negation merge.
        for item in v.capabilities {
            if let Some(target) = item.strip_prefix('!') {
                entry.capabilities.retain(|s| s != target);
            } else if !entry.capabilities.contains(&item) {
                entry.capabilities.push(item);
            }
        }
        // Routing hints: scalar overlay (over wins when set).
        if v.backend_url.is_some() {
            entry.backend_url = v.backend_url;
        }
        if v.backend_method.is_some() {
            entry.backend_method = v.backend_method;
        }
        if v.description.is_some() {
            entry.description = v.description;
        }
    }
    base
}

/// Custom deserializer for `[tools]`. Accepts two forms per entry —
/// a bare list of capability strings (`Read = ["fs.read"]`) or a
/// table with `capabilities` plus optional routing hints — and
/// normalizes both to [`ToolRecord`].
fn deserialize_tools<'de, D>(
    d: D,
) -> Result<std::collections::BTreeMap<String, ToolRecord>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Caps(Vec<String>),
        Full(ToolRecord),
    }
    let raw: std::collections::BTreeMap<String, Either> =
        std::collections::BTreeMap::deserialize(d)?;
    Ok(raw
        .into_iter()
        .map(|(k, v)| match v {
            Either::Caps(caps) => (
                k,
                ToolRecord {
                    capabilities: caps,
                    ..Default::default()
                },
            ),
            Either::Full(rec) => (k, rec),
        })
        .collect())
}

/// Merge two call-count-cap maps with "most restrictive wins": for a
/// key present on both sides, keep the smaller value; a key present
/// on only one side keeps that side's value unchanged. See the merge
/// arm's comment in `merge_policy_files` for why this direction (not
/// override, not concat) is the safe one for a numeric cap.
fn merge_min_u64_map(
    mut base: BTreeMap<String, u64>,
    over: BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    for (k, v) in over {
        base.entry(k).and_modify(|b| *b = (*b).min(v)).or_insert(v);
    }
    base
}

/// `Option<u64>` counterpart of [`merge_min_u64_map`]: `Some` on both
/// sides keeps the smaller value; `Some` on only one side keeps it.
fn merge_min_opt_u64(base: Option<u64>, over: Option<u64>) -> Option<u64> {
    match (base, over) {
        (Some(b), Some(o)) => Some(b.min(o)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn merge_deny_args(
    mut base: std::collections::BTreeMap<String, Vec<String>>,
    over: std::collections::BTreeMap<String, Vec<String>>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    for (k, v) in over {
        let entry = base.entry(k).or_default();
        for item in v {
            if let Some(target) = item.strip_prefix('!') {
                entry.retain(|s| s != target);
            } else if !entry.contains(&item) {
                entry.push(item);
            }
        }
    }
    base
}

fn merge_policy_files(base: PolicyFile, over: PolicyFile) -> PolicyFile {
    PolicyFile {
        version: over.version.or(base.version),
        // `inherits` does not chain; user file's value (or absence)
        // wins outright.
        inherits: over.inherits,
        name: over.name.or(base.name),
        description: over.description.or(base.description),
        filesystem: FilesystemPolicy {
            read_allow: concat_dedup(base.filesystem.read_allow, over.filesystem.read_allow),
            write_allow: concat_dedup(base.filesystem.write_allow, over.filesystem.write_allow),
            delete_allow: concat_dedup(base.filesystem.delete_allow, over.filesystem.delete_allow),
            local_only_read: concat_dedup(
                base.filesystem.local_only_read,
                over.filesystem.local_only_read,
            ),
            deny: concat_dedup(base.filesystem.deny, over.filesystem.deny),
        },
        network: NetworkPolicy {
            http_get_allow: concat_dedup(base.network.http_get_allow, over.network.http_get_allow),
            http_post_allow: concat_dedup(
                base.network.http_post_allow,
                over.network.http_post_allow,
            ),
            http_put_allow: concat_dedup(base.network.http_put_allow, over.network.http_put_allow),
            http_patch_allow: concat_dedup(
                base.network.http_patch_allow,
                over.network.http_patch_allow,
            ),
            http_delete_allow: concat_dedup(
                base.network.http_delete_allow,
                over.network.http_delete_allow,
            ),
            deny_hosts: concat_dedup(base.network.deny_hosts, over.network.deny_hosts),
            deny_ips: concat_dedup(base.network.deny_ips, over.network.deny_ips),
            local_only_hosts: concat_dedup(
                base.network.local_only_hosts,
                over.network.local_only_hosts,
            ),
            timeout_seconds: over
                .network
                .timeout_seconds
                .or(base.network.timeout_seconds),
        },
        environment: EnvironmentPolicy {
            allow_vars: concat_dedup(base.environment.allow_vars, over.environment.allow_vars),
            deny_vars: concat_dedup(base.environment.deny_vars, over.environment.deny_vars),
            local_only_vars: concat_dedup(
                base.environment.local_only_vars,
                over.environment.local_only_vars,
            ),
        },
        subprocess: SubprocessPolicy {
            allow_commands: concat_dedup(
                base.subprocess.allow_commands,
                over.subprocess.allow_commands,
            ),
            deny_commands: concat_dedup(
                base.subprocess.deny_commands,
                over.subprocess.deny_commands,
            ),
            local_only_commands: concat_dedup(
                base.subprocess.local_only_commands,
                over.subprocess.local_only_commands,
            ),
            deny_args: merge_deny_args(base.subprocess.deny_args, over.subprocess.deny_args),
            // Per-argv approval list uses the same map+`!`-negation
            // merge as deny_args — semantics are identical, only the
            // runtime effect differs (prompt vs deny).
            requires_approval_args: merge_deny_args(
                base.subprocess.requires_approval_args,
                over.subprocess.requires_approval_args,
            ),
            // Sandbox is a scalar; over wins if it's not the default
            // (None). User explicitly setting `sandbox = "none"` to
            // override an inherited "bwrap" is currently
            // distinguishable only via "is the user file's value
            // identical to the base's value?" — which we can't tell
            // through serde defaults. Practical compromise: take
            // over.sandbox unless it's the default; this means
            // a user can't silently turn off an inherited sandbox
            // by writing `sandbox = "none"`, which is the safe
            // direction.
            sandbox: if over.subprocess.sandbox == SandboxMode::default() {
                base.subprocess.sandbox
            } else {
                over.subprocess.sandbox
            },
        },
        runtime: RuntimePolicy {
            // Scalar overlay: user-file value wins when set, else
            // base preset wins. A user that wants to remove an
            // inherited cap must set the field explicitly to 0
            // (interpreted as no-limit if needed) or null — but
            // `Option<u64>` already gives that knob via absence.
            max_seconds: over.runtime.max_seconds.or(base.runtime.max_seconds),
            max_callstack_size: over
                .runtime
                .max_callstack_size
                .or(base.runtime.max_callstack_size),
            // OR, not override: this flag only ever makes execution
            // MORE restrictive, so a base preset that enables it
            // can't be silently loosened by an inheriting policy that
            // doesn't mention it. A policy that genuinely wants it
            // off despite an inherited "on" isn't a case this schema
            // supports today (no explicit-false-wins escape hatch),
            // matching how deny-lists already can't be un-denied by
            // omission.
            no_output_after_local_only_read: base.runtime.no_output_after_local_only_read
                || over.runtime.no_output_after_local_only_read,
            // Min-wins, not override: a call-count cap only ever makes
            // execution MORE restrictive (like the deny-lists and the
            // no-output flag above), so a base preset's cap can't be
            // silently loosened by an inheriting policy that sets a
            // higher number. A key present in only one side keeps that
            // side's value.
            max_calls_per_capability: merge_min_u64_map(
                base.runtime.max_calls_per_capability,
                over.runtime.max_calls_per_capability,
            ),
            max_total_calls: merge_min_opt_u64(
                base.runtime.max_total_calls,
                over.runtime.max_total_calls,
            ),
        },
        tools: merge_tools(base.tools, over.tools),
        requires_approval: concat_dedup(base.requires_approval, over.requires_approval),
    }
}

/// A loaded policy plus the resolved root directory all relative path
/// patterns are evaluated against.
#[derive(Debug, Clone)]
pub struct Policy {
    file: PolicyFile,
    root: PathBuf,
    /// Canonical path of the file this policy was loaded from, when it
    /// came from a file. No subprocess may name it as an argument.
    source_path: Option<PathBuf>,
    fs_read: PathMatcher,
    fs_local_only_read: PathMatcher,
    fs_write: PathMatcher,
    fs_delete: PathMatcher,
    fs_deny: PathMatcher,
    net_get_hosts: HostMatcher,
    net_post_hosts: HostMatcher,
    net_put_hosts: HostMatcher,
    net_patch_hosts: HostMatcher,
    net_delete_hosts: HostMatcher,
    net_deny_hosts: HostMatcher,
    net_local_only_hosts: HostMatcher,
    /// Parsed deny_ips entries, each held as an `IpNet`. Literal IPs
    /// (`169.254.169.254`) are stored as host networks (`/32` or
    /// `/128`); CIDR ranges (`10.0.0.0/8`) are stored as-is.
    net_deny_ips: Vec<IpNet>,
    env_allow: Vec<String>,
    env_deny: Vec<String>,
    env_local_only: Vec<String>,
    subprocess_allow: Vec<String>,
    subprocess_deny: Vec<String>,
    subprocess_local_only: Vec<String>,
    subprocess_deny_args: std::collections::BTreeMap<String, Vec<String>>,
    subprocess_requires_approval_args: std::collections::BTreeMap<String, Vec<String>>,
    /// Capabilities derived from the populated resource sections.
    /// Single source of truth for what `check_function` permits.
    fn_derived: Vec<&'static str>,
    tools: std::collections::BTreeMap<String, ToolRecord>,
    requires_approval: Vec<String>,
}

impl Policy {
    /// Load a policy file, anchoring relative path patterns at the
    /// **policy file's own directory**. This is the portable default:
    /// `read_allow = ["src/**"]` means "the `src/` next to this
    /// policy file", regardless of where the operator invoked denyx
    /// from. A policy file shipped with a project keeps working when
    /// the project moves, gets cloned, or runs in CI; the user does
    /// not need to leak their personal directory structure into the
    /// policy.
    ///
    /// Both absolute (`/etc/passwd`, `/tmp/**`) and relative
    /// (`src/**`, `*.toml`) patterns are supported. Relative ones
    /// resolve against the policy file's parent directory.
    ///
    /// To override the anchor (e.g. to load the same policy file
    /// against a different working tree), use `load_with_root`.
    pub fn load(path: &Path) -> Result<Self> {
        let anchor = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::load_with_root(path, anchor)
    }

    /// Load a policy file with an explicit `root` for relative-path
    /// pattern resolution. `root` is also where relative path
    /// arguments at runtime are resolved against.
    pub fn load_with_root(path: &Path, root: PathBuf) -> Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read policy file {path:?}"))?;
        let file = PolicyFile::from_toml_str(&raw)?.resolve_inheritance()?;
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        let mut policy = Self::from_file(file, root)?;
        let policy_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        policy.guard_self_writable(&policy_path)?;
        policy.source_path = Some(policy_path);
        // Sandbox preflight: refuse to start if the operator asked
        // for bwrap but the binary isn't available — silent
        // fall-through to non-sandboxed execution would be worse
        // than failing loudly.
        policy.guard_sandbox_available()?;
        Ok(policy)
    }

    /// If `[subprocess].sandbox = "bwrap"` is configured, verify the
    /// `bwrap` binary is on PATH. Without this check, an operator
    /// who set sandbox = "bwrap" expecting OS-level isolation could
    /// silently run un-sandboxed if bwrap isn't installed — exactly
    /// the wrong direction. Refuse to load instead.
    pub fn guard_sandbox_available(&self) -> Result<()> {
        match self.sandbox_mode() {
            // Auto never blocks policy load: it confines at runtime if
            // the kernel can, else runs the child unconfined.
            SandboxMode::Auto => Ok(()),
            SandboxMode::None => Ok(()),
            SandboxMode::Bwrap => {
                if which_on_path("bwrap").is_none() {
                    // Tailor the hint to the running OS. The bwrap
                    // binary itself is Linux-only; on macOS/Windows
                    // the supported path is a Linux VM (Lima/WSL2)
                    // with bwrap inside, not a native bwrap port.
                    let hint = if cfg!(target_os = "macos") {
                        "You're on macOS, where bwrap doesn't run natively. The \
                         supported path is to run `denyx-mcp` inside a Lima VM \
                         that has bubblewrap installed — see \
                         docs/macos-deployment.md for the full guide and a \
                         ready-made Lima template at \
                         examples/macos/denyx.lima.yaml. \
                         To opt out of OS-level isolation entirely, set \
                         `sandbox = \"none\"`."
                    } else if cfg!(target_os = "windows") {
                        "You're on Windows, where bwrap doesn't run natively. The \
                         supported path is to run `denyx-mcp` inside WSL2 \
                         (`wsl --install -d Ubuntu-24.04`) and install \
                         bubblewrap there — see docs/windows-deployment.md for \
                         the full guide. To opt out of OS-level isolation \
                         entirely, set `sandbox = \"none\"`."
                    } else {
                        "Install bubblewrap (Debian/Ubuntu: `apt install \
                         bubblewrap`; Fedora: `dnf install bubblewrap`; Arch: \
                         `pacman -S bubblewrap`) or set `sandbox = \"none\"`."
                    };
                    anyhow::bail!(
                        "policy sets `[subprocess].sandbox = \"bwrap\"` but the \
                         `bwrap` binary is not on PATH. {hint}"
                    );
                }
                Ok(())
            }
            SandboxMode::Landlock => {
                #[cfg(target_os = "linux")]
                {
                    if !landlock_probe::is_available() {
                        anyhow::bail!(
                            "policy sets `[subprocess].sandbox = \"landlock\"` but this \
                             kernel does not support Landlock (needs Linux 5.13+ with \
                             Landlock enabled — some containers and hardened configs \
                             disable it even on a new-enough kernel). Set \
                             `sandbox = \"none\"` or, if bubblewrap is available, \
                             `sandbox = \"bwrap\"` instead."
                        );
                    }
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    anyhow::bail!(
                        "policy sets `[subprocess].sandbox = \"landlock\"`, but Landlock \
                         is a Linux kernel feature — it doesn't exist on this platform. \
                         Set `sandbox = \"none\"`, or run inside a Linux VM/WSL2 (see \
                         docs/macos-deployment.md / docs/windows-deployment.md) and set \
                         `sandbox = \"landlock\"` there instead."
                    );
                }
            }
        }
    }

    /// Refuse to load a policy that grants write or delete on its own
    /// file. An agent that can rewrite the policy that controls it can
    /// disable every other rule on the next run; the trust boundary
    /// has to start outside the agent's reach.
    ///
    /// `Policy::load` and `Policy::load_with_root` call this
    /// automatically. Direct embedders that build a `Policy` via
    /// `from_file` and know the on-disk policy path should call it
    /// themselves.
    pub fn guard_self_writable(&self, policy_path: &Path) -> Result<(), PolicyError> {
        // Note: deny still wins here, so a file appearing in both
        // write_allow and deny is fine (deny will block the write at
        // runtime). We probe with the actual `check_fs_*` methods so
        // the guard reflects the real enforcement decision.
        if self.check_fs_write(policy_path).is_ok() {
            return Err(PolicyError::SelfWritable {
                policy_path: policy_path.to_path_buf(),
                action: "write",
            });
        }
        if self.check_fs_delete(policy_path).is_ok() {
            return Err(PolicyError::SelfWritable {
                policy_path: policy_path.to_path_buf(),
                action: "delete",
            });
        }
        Ok(())
    }

    /// Refuse to load a policy that grants the agent any access to
    /// the audit log file — write, delete, OR read. The audit log
    /// is the operator's evidentiary trail; an agent that can write
    /// it can fabricate history, an agent that can delete it can
    /// erase its own actions, and an agent that can READ it can
    /// compute valid hash-chain `prev_hash` values to forge events
    /// (the chain check would still flag in-place mutation, but a
    /// careful append with the right prev_hash would slip past
    /// without read-protection).
    ///
    /// The CLI and MCP server call this automatically when an
    /// `--audit-log` path is configured.
    pub fn guard_audit_log(&self, audit_path: &Path) -> Result<(), PolicyError> {
        if self.check_fs_write(audit_path).is_ok() {
            return Err(PolicyError::ProtectedPath {
                role: "audit log",
                path: audit_path.to_path_buf(),
                action: "write",
            });
        }
        if self.check_fs_delete(audit_path).is_ok() {
            return Err(PolicyError::ProtectedPath {
                role: "audit log",
                path: audit_path.to_path_buf(),
                action: "delete",
            });
        }
        if self.check_fs_read(audit_path).is_ok() {
            return Err(PolicyError::ProtectedPath {
                role: "audit log",
                path: audit_path.to_path_buf(),
                action: "read",
            });
        }
        Ok(())
    }

    /// Construct a policy from the built-in `secure-defaults` preset
    /// alone, with no user file layered on top. This is the fallback
    /// used by the CLI and MCP server when invoked without a policy
    /// argument.
    ///
    /// The preset is purely a denylist (credentials paths, RFC1918 +
    /// metadata IPs, secret env-var names, destructive commands) and
    /// has no allow lists, so the resulting policy denies every
    /// effecting capability. Pure computation and `print()` are the
    /// only things that succeed. Loud-and-safe: any project that wants
    /// to actually do something must declare it explicitly.
    pub fn secure_defaults_at(root: PathBuf) -> Result<Self> {
        let preset_src =
            presets::lookup("secure-defaults").expect("built-in secure-defaults preset");
        let file = PolicyFile::from_toml_str(preset_src)
            .context("parse built-in secure-defaults preset")?;
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        Self::from_file(file, root)
    }

    pub fn from_file(file: PolicyFile, root: PathBuf) -> Result<Self> {
        let fs_read = PathMatcher::build(&root, &file.filesystem.read_allow)?;
        let fs_local_only_read = PathMatcher::build(&root, &file.filesystem.local_only_read)?;
        let fs_write = PathMatcher::build(&root, &file.filesystem.write_allow)?;
        let fs_delete = PathMatcher::build(&root, &file.filesystem.delete_allow)?;
        let denies = file.filesystem.deny.as_slice();
        #[cfg(target_os = "linux")]
        let denies = &[denies, &["/proc".into()]].concat();
        let fs_deny = PathMatcher::build(&root, denies)?;
        let net_get_hosts = HostMatcher::build(&file.network.http_get_allow)?;
        let net_post_hosts = HostMatcher::build(&file.network.http_post_allow)?;
        let net_put_hosts = HostMatcher::build(&file.network.http_put_allow)?;
        let net_patch_hosts = HostMatcher::build(&file.network.http_patch_allow)?;
        let net_delete_hosts = HostMatcher::build(&file.network.http_delete_allow)?;
        let net_deny_hosts = HostMatcher::build(&file.network.deny_hosts)?;
        let net_local_only_hosts = HostMatcher::build(&file.network.local_only_hosts)?;
        let net_deny_ips = file
            .network
            .deny_ips
            .iter()
            .map(|s| {
                parse_ip_or_cidr(s)
                    .with_context(|| format!("invalid [network].deny_ips entry {s:?}"))
            })
            .collect::<Result<Vec<IpNet>>>()?;
        let env_allow = file.environment.allow_vars.clone();
        let env_deny = file.environment.deny_vars.clone();
        let env_local_only = file.environment.local_only_vars.clone();
        let subprocess_allow = file.subprocess.allow_commands.clone();
        let subprocess_deny = file.subprocess.deny_commands.clone();
        let subprocess_local_only = file.subprocess.local_only_commands.clone();
        let subprocess_deny_args = file.subprocess.deny_args.clone();
        let subprocess_requires_approval_args = file.subprocess.requires_approval_args.clone();
        let fn_derived = derive_capabilities(&file);
        let tools = file.tools.clone();
        let requires_approval = file.requires_approval.clone();
        Ok(Self {
            file,
            root,
            fs_read,
            fs_local_only_read,
            fs_write,
            fs_delete,
            fs_deny,
            net_get_hosts,
            net_post_hosts,
            net_put_hosts,
            net_patch_hosts,
            net_delete_hosts,
            net_deny_hosts,
            net_local_only_hosts,
            net_deny_ips,
            env_allow,
            env_deny,
            env_local_only,
            subprocess_allow,
            subprocess_deny,
            subprocess_local_only,
            subprocess_deny_args,
            source_path: None,
            subprocess_requires_approval_args,
            fn_derived,
            tools,
            requires_approval,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn requires_approval(&self, capability: &str) -> bool {
        self.requires_approval.iter().any(|c| c == capability)
    }

    /// Look up `name` in `[tools]`. Returns the list of capabilities
    /// the tool requires if it's declared AND every capability is
    /// permitted by `[functions].allow`. Default-deny: an undeclared
    /// tool is rejected.
    ///
    /// This is the entry point for hosts that consult Denyx as a
    /// policy oracle — they receive a tool call by name (Bash, Read,
    /// Edit, WebFetch, WebSearch...) and want a yes/no plus the full
    /// [`ToolRecord`] (capabilities + routing hints) to act on.
    pub fn check_tool(&self, name: &str) -> Result<&ToolRecord, PolicyError> {
        let record = self
            .tools
            .get(name)
            .ok_or_else(|| PolicyError::ToolDenied {
                name: name.to_string(),
                reason: "tool not declared in [tools]".into(),
            })?;
        for cap in &record.capabilities {
            self.check_function(cap)
                .map_err(|e| PolicyError::ToolDenied {
                    name: name.to_string(),
                    reason: format!("required capability {cap:?} not allowed: {e}"),
                })?;
        }
        Ok(record)
    }

    /// Look up a tool's routing hint (URL + method + description) by
    /// name without checking capability permission. Useful for
    /// bridges that surface available tools to a model — they want
    /// the routing info even if the tool happens to fail the
    /// capability check (so they can show a clear "not enabled"
    /// reason).
    pub fn tool_routing(&self, name: &str) -> Option<&ToolRecord> {
        self.tools.get(name)
    }

    /// Iterate every declared `[tools.X]` entry by `(name, record)`.
    /// Bridges and MCP servers use this to surface the policy's
    /// declared toolset (with routing hints) to a calling host so the
    /// host doesn't have to re-parse the TOML itself.
    pub fn tools_iter(&self) -> impl Iterator<Item = (&str, &ToolRecord)> {
        self.tools.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Whether the named capability is permitted by the policy. A
    /// capability is permitted exactly when the corresponding resource
    /// section is populated — `read_allow` or `local_only_read` for
    /// `fs.read`, `allow_commands` or `local_only_commands` for
    /// `subprocess.exec`, etc. There is no separate `[functions]`
    /// allowlist; populating a resource section is the declaration of
    /// intent.
    pub fn check_function(&self, name: &str) -> Result<(), PolicyError> {
        if self.fn_derived.contains(&name) {
            return Ok(());
        }
        Err(PolicyError::FunctionDenied {
            name: name.to_string(),
            reason: format!(
                "no resource section enables {name:?} \
                 (populate [filesystem].read_allow / write_allow / \
                 delete_allow / local_only_read for fs.* capabilities; \
                 [network].http_*_allow / local_only_hosts for net.*; \
                 [environment].allow_vars / local_only_vars for \
                 env.read; [subprocess].allow_commands / \
                 local_only_commands for subprocess.exec)"
            ),
        })
    }

    /// The capabilities currently enabled. Useful for diagnostics
    /// ("what can my agent actually do?") and for hosts that want to
    /// surface the effective permission set.
    pub fn effective_functions(&self) -> Vec<&str> {
        self.fn_derived.to_vec()
    }

    pub fn check_fs_read(&self, path: &Path) -> Result<PathBuf, PolicyError> {
        self.check_fs_with_rule(path, FsAction::Read).0
    }
    pub fn check_fs_write(&self, path: &Path) -> Result<PathBuf, PolicyError> {
        self.check_fs_with_rule(path, FsAction::Write).0
    }
    pub fn check_fs_delete(&self, path: &Path) -> Result<PathBuf, PolicyError> {
        self.check_fs_with_rule(path, FsAction::Delete).0
    }

    /// Authorization and audit share one resolution and one set of matcher results.
    pub fn check_fs_with_rule(&self, path: &Path, action: FsAction) -> FsDecision<'_> {
        let resolved = resolve_path(&self.root, path);
        let fs = &self.file.filesystem;
        let denied = |p: &Path| {
            p.ancestors()
                .find_map(|part| self.fs_deny.set.matches(part).first().copied())
        };
        if let Some(i) = denied(&resolved).or_else(|| denied(&lexical_path(&self.root, path))) {
            let rule = match fs.deny.get(i) {
                Some(pattern) => ("filesystem.deny", Some(pattern.as_str())),
                None => ("filesystem.platform_deny", None),
            };
            return (
                Err(PolicyError::PathDenied {
                    action: action.as_str(),
                    path: path.to_owned(),
                    reason: "matches [filesystem].deny pattern".into(),
                }),
                rule,
            );
        }
        let (allow, patterns, rule) = match action {
            FsAction::Read => (&self.fs_read, &fs.read_allow, "filesystem.read_allow"),
            FsAction::Write => (&self.fs_write, &fs.write_allow, "filesystem.write_allow"),
            FsAction::Delete => (&self.fs_delete, &fs.delete_allow, "filesystem.delete_allow"),
        };
        if let Some(&i) = allow.set.matches(&resolved).first() {
            return (Ok(resolved), (rule, Some(&patterns[i])));
        }
        if matches!(action, FsAction::Read) {
            if let Some(&i) = self.fs_local_only_read.set.matches(&resolved).first() {
                return (
                    Ok(resolved),
                    ("filesystem.local_only_read", Some(&fs.local_only_read[i])),
                );
            }
        }
        (
            Err(PolicyError::PathDenied {
                action: action.as_str(),
                path: path.to_owned(),
                reason: format!("not in [filesystem].{}_allow", action.as_str()),
            }),
            (rule, None),
        )
    }

    pub fn check_http_get(&self, url: &str) -> Result<Url, PolicyError> {
        self.check_http(url, HttpVerb::Get)
    }
    pub fn check_http_post(&self, url: &str) -> Result<Url, PolicyError> {
        self.check_http(url, HttpVerb::Post)
    }
    pub fn check_http_put(&self, url: &str) -> Result<Url, PolicyError> {
        self.check_http(url, HttpVerb::Put)
    }
    pub fn check_http_patch(&self, url: &str) -> Result<Url, PolicyError> {
        self.check_http(url, HttpVerb::Patch)
    }
    pub fn check_http_delete(&self, url: &str) -> Result<Url, PolicyError> {
        self.check_http(url, HttpVerb::Delete)
    }

    fn check_http(&self, url: &str, verb: HttpVerb) -> Result<Url, PolicyError> {
        let parsed = Url::parse(url).map_err(|e| PolicyError::HostDenied {
            action: verb.as_str(),
            host: url.to_string(),
            reason: format!("invalid URL: {e}"),
        })?;
        let host = parsed
            .host_str()
            .ok_or_else(|| PolicyError::HostDenied {
                action: verb.as_str(),
                host: url.to_string(),
                reason: "URL has no host".into(),
            })?
            .to_string();
        // If the host is itself an IP literal, run it through the
        // CIDR-aware deny check immediately (no DNS step needed).
        //
        // Round-4 pentest finding: this used to re-parse `host`
        // (the string from `Url::host_str()`) as an `IpAddr`. For
        // EVERY IPv6 literal, `host_str()` returns the bracketed
        // form (`"[::1]"`, `"[::ffff:169.254.169.254]"`) — and
        // `IpAddr::from_str` never accepts brackets, so
        // `host.parse::<IpAddr>()` always failed silently for IPv6
        // literals. This branch never ran for any IPv6 literal URL;
        // whether the request was denied depended entirely on
        // whether the bracketed string happened to also fail the
        // hostname allow-list match below — coincidentally true for
        // narrow allow-lists (masking the bug), false the moment an
        // operator's allow-list is a wildcard or an IPv6-shaped
        // pattern. `Url::host()` returns the already-typed
        // `url::Host` the parser built internally — no string
        // round-trip, no bracket-stripping needed, and it's what we
        // should have used from the start.
        match parsed.host() {
            Some(url::Host::Ipv4(v4)) => {
                self.check_resolved_ip(verb.as_str(), &host, IpAddr::V4(v4))?;
            }
            Some(url::Host::Ipv6(v6)) => {
                self.check_resolved_ip(verb.as_str(), &host, IpAddr::V6(v6))?;
            }
            _ => {}
        }
        if self.net_deny_hosts.is_match(&host) {
            return Err(PolicyError::HostDenied {
                action: verb.as_str(),
                host,
                reason: "matches [network].deny_hosts".into(),
            });
        }
        let allow = match verb {
            HttpVerb::Get => &self.net_get_hosts,
            HttpVerb::Post => &self.net_post_hosts,
            HttpVerb::Put => &self.net_put_hosts,
            HttpVerb::Patch => &self.net_patch_hosts,
            HttpVerb::Delete => &self.net_delete_hosts,
        };
        // Hosts in `local_only_hosts` are also permitted (their
        // response bodies will be tainted at output boundaries).
        if !allow.is_match(&host) && !self.net_local_only_hosts.is_match(&host) {
            return Err(PolicyError::HostDenied {
                action: verb.as_str(),
                host,
                reason: format!("not in [network].{}_allow", verb.as_str()),
            });
        }
        Ok(parsed)
    }

    /// Pure CIDR-aware check of an already-resolved IP against
    /// `[network].deny_ips`. Pass any IP returned by DNS resolution
    /// for a request's hostname through this call before initiating
    /// the network IO. The `host_label` is used in the error and audit
    /// fields so denials carry the original hostname (e.g.
    /// `evil.example.com → 192.168.1.1 in deny_ips`).
    pub fn check_resolved_ip(
        &self,
        action: &'static str,
        host_label: &str,
        ip: IpAddr,
    ) -> Result<(), PolicyError> {
        // Normalize an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to
        // its IPv4 form before matching. `ipnet::IpNet::contains`
        // matches strictly within one address family — an `Ipv4Net`
        // never matches a V6-typed `IpAddr`, even one that encodes
        // the exact same host. Without this, a hostname whose AAAA
        // record resolves to `::ffff:169.254.169.254` sails past a
        // `169.254.0.0/16` deny entirely: same metadata-service host,
        // different Rust type, silently unmatched. This is a known
        // SSRF blocklist-bypass class (IPv4-mapped-IPv6 evading an
        // IPv4-only denylist); normalizing here closes it for every
        // caller of this function (both DNS-resolved and literal-IP
        // URLs route through it).
        // The deprecated IPv4-compatible form (`::a.b.c.d`) embeds an
        // IPv4 host the same way; `::` and `::1` share its prefix but are
        // IPv6's own unspecified and loopback addresses.
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .or_else(|| {
                    let compatible = v6.segments()[..6] == [0; 6]
                        && v6 != std::net::Ipv6Addr::UNSPECIFIED
                        && v6 != std::net::Ipv6Addr::LOCALHOST;
                    compatible.then(|| v6.to_ipv4().expect("first 96 bits are zero"))
                })
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        // Connecting to the unspecified address reaches the local host
        // on Linux, so it is loopback under another name. No policy
        // has a legitimate reason to allow it.
        if ip.is_unspecified() {
            return Err(PolicyError::HostDenied {
                action,
                host: format!("{host_label} ({ip})"),
                reason: format!("resolved IP {ip} is the unspecified address"),
            });
        }
        for net in &self.net_deny_ips {
            if net.contains(&ip) {
                return Err(PolicyError::HostDenied {
                    action,
                    host: format!("{host_label} ({ip})"),
                    reason: format!("resolved IP {ip} matches [network].deny_ips entry {net}"),
                });
            }
        }
        Ok(())
    }

    pub fn check_env_read(&self, name: &str) -> Result<(), PolicyError> {
        // Runtime invariant: a fixed list of variable names is
        // reserved for the runtime itself (DENYX_AUTH_TOKEN,
        // DENYX_POLICY_URL, DENYX_AUDIT_URL, and a few aliases for
        // the bearer token). These MUST NOT be readable by an agent
        // script under any policy. The check fires BEFORE any
        // allow_vars / local_only_vars / negation logic — there is no
        // way for an inherited or user-authored policy to undo this.
        // A `!DENYX_AUTH_TOKEN` negation in a user file removes the
        // entry from `deny_vars` but cannot reach this hard-coded
        // gate. See [`DENYX_RESERVED_VAR_NAMES`].
        if is_denyx_reserved_var(name) {
            return Err(PolicyError::EnvDenied {
                name: name.to_string(),
                reason: "name is on the reserved-variable list (Denyx runtime \
                         control-plane credentials); cannot be read by agent \
                         scripts under any policy"
                    .into(),
            });
        }
        if self.env_deny.iter().any(|n| n == name) {
            return Err(PolicyError::EnvDenied {
                name: name.to_string(),
                reason: "matches [environment].deny_vars".into(),
            });
        }
        let in_allow = self.env_allow.iter().any(|n| n == name);
        let in_local_only = self.env_local_only.iter().any(|n| n == name);
        if !in_allow && !in_local_only {
            return Err(PolicyError::EnvDenied {
                name: name.to_string(),
                reason: "not in [environment].allow_vars or local_only_vars".into(),
            });
        }
        Ok(())
    }

    /// Whether reading the env var should yield a tainted value.
    /// Local-only wins over plain allow when the same name appears in
    /// both lists.
    pub fn env_is_local_only(&self, name: &str) -> bool {
        self.env_local_only.iter().any(|n| n == name)
    }

    /// Whether the resolved filesystem path's CONTENTS, once read,
    /// should be tainted at output boundaries. Path must already have
    /// passed `check_fs_read`. Local-only wins over plain `read_allow`.
    pub fn fs_read_is_local_only(&self, resolved: &Path) -> bool {
        self.fs_local_only_read.is_match(resolved)
    }

    /// Whether subprocess output (stdout/stderr) from this command
    /// should be tainted at output boundaries. Matched by basename of
    /// argv[0], or against the full literal argv[0] for absolute-path
    /// entries.
    pub fn subprocess_is_local_only(&self, argv0: &str) -> bool {
        let basename = std::path::Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(argv0);
        // Round-4 pentest finding: same asymmetry as deny_commands /
        // deny_args. A full-path local_only_commands entry (an
        // operator marking one specific binary's output as sensitive)
        // must also match a bare-name invocation of the same binary,
        // or a policy that ALSO allows that basename via
        // allow_commands lets the bare spelling through as a
        // regular, untainted command — silently defeating the
        // operator's intent to have its output scrubbed. Tainting
        // more broadly is the safe direction here, mirroring why
        // deny_commands/deny_args scan by either side's basename.
        self.subprocess_local_only.iter().any(|c| {
            c == basename
                || c == argv0
                || std::path::Path::new(c).file_name().and_then(|s| s.to_str()) == Some(basename)
        })
    }

    /// Whether HTTP response bodies from this host should be tainted
    /// at output boundaries.
    pub fn host_is_local_only(&self, host: &str) -> bool {
        self.net_local_only_hosts.is_match(host)
    }

    /// Wall-time deadline cap, in seconds, for the script's
    /// effecting capability calls. `None` ⇒ no limit.
    pub fn runtime_max_seconds(&self) -> Option<u64> {
        self.file.runtime.max_seconds
    }

    /// Resolved HTTP per-call timeout. Defaults to 30 seconds when
    /// `[network].timeout_seconds` is unset; otherwise honors the
    /// configured value. The host crate calls this for every
    /// `net.http_*` request to keep an unhealthy backend from
    /// hanging the agent indefinitely.
    pub fn network_timeout(&self) -> std::time::Duration {
        let secs = self.file.network.timeout_seconds.unwrap_or(30);
        std::time::Duration::from_secs(secs)
    }

    /// Max Starlark call-stack depth. `None` ⇒ Starlark's default.
    pub fn runtime_max_callstack_size(&self) -> Option<usize> {
        self.file.runtime.max_callstack_size
    }

    /// Whether `[runtime].no_output_after_local_only_read` is set.
    /// See `RuntimePolicy::no_output_after_local_only_read`'s docs.
    pub fn no_output_after_local_only_read(&self) -> bool {
        self.file.runtime.no_output_after_local_only_read
    }

    /// `[runtime].max_calls_per_capability` map. Empty when unset.
    pub fn max_calls_per_capability(&self) -> &BTreeMap<String, u64> {
        &self.file.runtime.max_calls_per_capability
    }

    /// `[runtime].max_total_calls`, if set.
    pub fn max_total_calls(&self) -> Option<u64> {
        self.file.runtime.max_total_calls
    }

    /// Compute the (name, value) env pairs to pass to a subprocess
    /// child for the given `argv0`. The child sees ONLY what this
    /// returns — the parent's full environment is NOT inherited.
    ///
    /// Inclusion rules:
    /// - Every name in `[environment].allow_vars` (plain reads).
    /// - Every name in `[environment].local_only_vars`, but **only**
    ///   when `argv0` is in `[subprocess].local_only_commands`. This
    ///   lets a local-only subprocess use a tainted secret (e.g. an
    ///   API key) for an authenticated call; its stdout/stderr will
    ///   be tainted at the runtime boundary so the value cannot
    ///   bubble up to the orchestrator.
    /// - Names in `[environment].deny_vars` are excluded defensively
    ///   even if they somehow appear in an allow list.
    ///
    /// Empty parent-side values are skipped. The caller should
    /// `env_clear()` before applying these — otherwise the child
    /// would inherit *both* the filtered set and whatever the
    /// process default contains, defeating the whole point.
    pub fn subprocess_env(&self, argv0: &str) -> Vec<(String, String)> {
        let local_only_command = self.subprocess_is_local_only(argv0);
        let mut names: Vec<&str> = self.env_allow.iter().map(|s| s.as_str()).collect();
        if local_only_command {
            for n in &self.env_local_only {
                names.push(n.as_str());
            }
        }
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            // Runtime invariant: same as check_env_read — reserved
            // names are never propagated to children, even if a
            // policy somehow lists them in allow_vars / local_only_vars.
            // See [`DENYX_RESERVED_VAR_NAMES`].
            if is_denyx_reserved_var(name) {
                continue;
            }
            if self.env_deny.iter().any(|d| d == name) {
                continue;
            }
            if let Ok(value) = std::env::var(name) {
                out.push((name.to_string(), value));
            }
        }
        out
    }

    /// The OS-level sandbox backend the policy declares for
    /// `subprocess.exec`. See [`SandboxMode`].
    pub fn sandbox_mode(&self) -> SandboxMode {
        self.file.subprocess.sandbox
    }

    /// Whether HTTP builtins have network grants. These never extend to children.
    pub fn any_network_capability_granted(&self) -> bool {
        !self.file.network.http_get_allow.is_empty()
            || !self.file.network.http_post_allow.is_empty()
            || !self.file.network.http_put_allow.is_empty()
            || !self.file.network.http_patch_allow.is_empty()
            || !self.file.network.http_delete_allow.is_empty()
            || !self.file.network.local_only_hosts.is_empty()
    }

    /// Concrete filesystem prefixes derived from `[filesystem]` allow
    /// lists, for building an OS-level subprocess sandbox (bwrap bind
    /// mounts, Landlock rules): `(read_paths, write_paths)`, where
    /// `read_paths` includes `local_only_read` and `write_paths`
    /// includes `delete_allow` — the same grouping `bwrap_argv`
    /// already uses for `--ro-bind-try` vs `--bind-try`.
    ///
    /// A prefix that contains a `[filesystem].deny` match is replaced by
    /// its children, recursively, so no grant covers a denied entry:
    /// both backends can only add access, never subtract it. A writable
    /// directory split this way no longer accepts new files directly
    /// inside it.
    pub fn sandbox_fs_paths(&self) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let fs = &self.file.filesystem;
        let read_paths = self.split_around_denied(
            collect_concrete_prefixes(&self.root, &fs.read_allow)
                .into_iter()
                .chain(collect_concrete_prefixes(&self.root, &fs.local_only_read)),
        );
        let write_paths = self.split_around_denied(
            collect_concrete_prefixes(&self.root, &fs.write_allow)
                .into_iter()
                .chain(collect_concrete_prefixes(&self.root, &fs.delete_allow)),
        );
        (read_paths, write_paths)
    }

    fn split_around_denied(&self, prefixes: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut budget = SANDBOX_SPLIT_BUDGET;
        for p in prefixes {
            let p = std::fs::canonicalize(&p).unwrap_or(p);
            self.split_one(&p, &mut out, &mut budget);
        }
        if budget == 0 {
            eprintln!(
                "denyx: warning: more than {SANDBOX_SPLIT_BUDGET} filesystem entries under the \
                 sandbox grants; entries past that limit are not granted to the subprocess"
            );
        }
        out
    }

    fn split_one(&self, p: &Path, out: &mut Vec<PathBuf>, budget: &mut usize) {
        if *budget == 0 || self.fs_deny.matches_ancestor(p) {
            return;
        }
        *budget -= 1;
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            // Not created yet: nothing inside it can be denied.
            out.push(p.to_path_buf());
            return;
        };
        if meta.file_type().is_symlink() {
            // A rule on a symlink grants its target. Access through it
            // is checked against the target's own grants instead.
            return;
        }
        if !meta.is_dir() || !self.subtree_has_denied(p, budget) {
            out.push(p.to_path_buf());
            return;
        }
        let Ok(entries) = std::fs::read_dir(p) else {
            return;
        };
        for entry in entries.flatten() {
            self.split_one(&entry.path(), out, budget);
        }
    }

    /// Whether any entry below `dir` matches `[filesystem].deny`. An
    /// exhausted budget counts as a match, so the caller keeps splitting
    /// (and then stops granting) rather than granting unexamined trees.
    fn subtree_has_denied(&self, dir: &Path, budget: &mut usize) -> bool {
        // A deny pattern can only match below `dir` if its concrete
        // prefix lies inside `dir` or `dir` lies inside it.
        let overlaps = collect_concrete_prefixes(&self.root, &self.file.filesystem.deny)
            .into_iter()
            .map(|c| std::fs::canonicalize(&c).unwrap_or(c))
            .any(|c| c.starts_with(dir) || dir.starts_with(&c));
        if !overlaps {
            return false;
        }
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                continue;
            };
            for entry in entries.flatten() {
                if *budget == 0 {
                    return true;
                }
                *budget -= 1;
                let path = entry.path();
                if self.fs_deny.matches_ancestor(&path) {
                    return true;
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(path);
                }
            }
        }
        false
    }

    /// Build the `bwrap` argv that wraps `user_argv` with the
    /// bind-mount layout derived from this policy. Pass `env` as
    /// the (name, value) pairs the child should see — typically
    /// `policy.subprocess_env(argv0)`.
    ///
    /// The returned `Vec<String>` is meant to be handed to
    /// `std::process::Command::new(<vec[0]>).args(<vec[1..]>)`.
    /// Only valid when `sandbox_mode() == Bwrap`.
    ///
    /// Layout (kept minimal — we'd rather break a niche binary than
    /// silently expose a path the policy didn't permit):
    ///
    /// - `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` read-only
    ///   (binaries + libs the child needs to exec at all).
    /// - `/etc/ld.so.cache`, `/etc/ld.so.conf*`, `/etc/alternatives`,
    ///   `/etc/resolv.conf` read-only (linker + DNS).
    /// - `/proc`, `/dev` (special mounts; `--proc` and `--dev` give
    ///   the child a working but minimal view).
    /// - For each concrete prefix derived from the policy's
    ///   read-side fs lists (read_allow + local_only_read): `--ro-bind-try`.
    /// - For each concrete prefix from write_allow / delete_allow:
    ///   `--bind-try` (read-write).
    /// - Network: isolate children even when HTTP builtins are enabled.
    /// - Process isolation: `--die-with-parent`, `--new-session`,
    ///   `--unshare-pid`, `--unshare-uts`, `--unshare-ipc`.
    /// - `--clearenv` then `--setenv` per declared var (mirrors the
    ///   existing env_clear() filter — the bwrap pass is also
    ///   responsible for env scoping when this mode is on).
    pub fn bwrap_argv(&self, user_argv: &[String], env: &[(String, String)]) -> Vec<String> {
        let mut a: Vec<String> = vec!["bwrap".into()];

        // System dirs needed for the child to exec at all.
        for sys in &[
            "/usr",
            "/lib",
            "/lib64",
            "/bin",
            "/sbin",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/hosts",
        ] {
            a.push("--ro-bind-try".into());
            a.push((*sys).into());
            a.push((*sys).into());
        }

        a.push("--proc".into());
        a.push("/proc".into());
        a.push("--dev".into());
        a.push("/dev".into());

        // Bind mounts derived from policy patterns, split around
        // [filesystem].deny entries (see `sandbox_fs_paths`).
        let (read_paths, write_paths) = self.sandbox_fs_paths();
        for p in &read_paths {
            if let Some(s) = p.to_str() {
                a.push("--ro-bind-try".into());
                a.push(s.into());
                a.push(s.into());
            }
        }

        // Write-side: write_allow + delete_allow.
        for p in &write_paths {
            if let Some(s) = p.to_str() {
                a.push("--bind-try".into());
                a.push(s.into());
                a.push(s.into());
            }
        }

        a.push("--unshare-net".into());

        // Process isolation.
        a.push("--die-with-parent".into());
        a.push("--new-session".into());
        a.push("--unshare-pid".into());
        a.push("--unshare-uts".into());
        a.push("--unshare-ipc".into());

        // Env: clear, then set explicitly.
        a.push("--clearenv".into());
        for (k, v) in env {
            a.push("--setenv".into());
            a.push(k.clone());
            a.push(v.clone());
        }

        // Working directory inside the sandbox: policy root if it's
        // bind-mounted (it usually is via read_allow / write_allow).
        if let Some(s) = self.root.to_str() {
            a.push("--chdir".into());
            a.push(s.into());
        }

        // The user's argv follows the bwrap separator.
        a.push("--".into());
        a.extend(user_argv.iter().cloned());

        a
    }

    /// Match argv[0] against the subprocess command policy. Both lists
    /// match against the *basename* of argv[0] (so "/usr/bin/git" and
    /// "git" both match "git"). Deny wins. Empty allowlist means "no
    /// commands at all".
    pub fn check_subprocess_command(&self, argv0: &str) -> Result<(), PolicyError> {
        let basename = std::path::Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(argv0);
        // Deny matches if: the deny entry equals argv0's basename, OR
        // equals argv0 verbatim, OR — and this is the round-3 fix —
        // the deny entry's OWN basename equals argv0's basename. That
        // last arm is what makes a full-path deny entry
        // (`deny_commands = ["/usr/bin/cat"]`) actually block the
        // binary it names, however the script invokes it (bare "cat",
        // a different absolute path, a symlink alias). Without it, a
        // full-path deny entry was matched by exact string equality
        // only, so `subprocess.exec(["cat", ...])` sailed straight
        // past a deny_commands entry that named that exact binary by
        // its full path — an operator's attempt to carve out a
        // specific denial was silently ineffective the moment the
        // script (or the model writing it) used the bare form
        // instead, which is the *ordinary*, unremarkable way to
        // invoke an allowed command, not an adversarial trick.
        // `allow_commands` deliberately keeps the narrower, exact-
        // match semantics for full-path entries (an operator pinning
        // one specific binary means exactly that one); the safe
        // direction for `deny_commands` is the opposite — broader is
        // safer, so deny goes fail-closed here on purpose.
        if self.subprocess_deny.iter().any(|c| {
            c == basename
                || c == argv0
                || std::path::Path::new(c).file_name().and_then(|s| s.to_str()) == Some(basename)
        }) {
            return Err(PolicyError::CommandDenied {
                command: argv0.to_string(),
                reason: "matches [subprocess].deny_commands".into(),
            });
        }
        if self
            .subprocess_allow
            .iter()
            .any(|c| c == basename || c == argv0)
        {
            return Ok(());
        }
        if self
            .subprocess_local_only
            .iter()
            .any(|c| c == basename || c == argv0)
        {
            // local-only command — permitted; output will be tainted.
            return Ok(());
        }
        Err(PolicyError::CommandDenied {
            command: argv0.to_string(),
            reason: "not in [subprocess].allow_commands".into(),
        })
    }

    /// Apply [subprocess.deny_args] to a fully-resolved argv. Looks up
    /// the entry by basename of argv[0] (and falls back to the literal
    /// argv[0] for absolute-path keys). Each forbidden pattern is
    /// substring-matched against the space-joined argv[1..]. First
    /// match wins.
    ///
    /// The substring discipline is deliberate: simple, predictable,
    /// auditable. It has known false-positive cases (the pattern `add`
    /// matches `bundle config add` even though the intent was to block
    /// `bundle add`). Mitigation: write more specific patterns
    /// (`"add "` with a trailing space, or `"add gem-name"`).
    pub fn check_subprocess_args(&self, argv: &[String]) -> Result<(), PolicyError> {
        if argv.is_empty() {
            return Ok(());
        }
        let argv0 = &argv[0];
        let basename = std::path::Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(argv0);
        let joined = argv[1..].join(" ");
        // Round-4 pentest finding: looking up only the exact basename
        // or literal argv0 as a map key misses a full-path deny_args
        // key (e.g. `"/usr/bin/git" = ["push --force"]`) when the
        // script invokes the SAME binary by bare name (`"git"`,
        // resolved via $PATH) — the two spellings never collide via a
        // direct key lookup, so the pattern was silently never
        // checked. Mirrors the round-3 fix to `deny_commands`'
        // basename matching: deny_args is deny-side, so we scan every
        // key whose own basename matches argv0's basename too, not
        // just keys textually identical to argv0 or its basename.
        for (key, patterns) in &self.subprocess_deny_args {
            let key_basename = std::path::Path::new(key)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(key.as_str());
            if key != basename && key != argv0.as_str() && key_basename != basename {
                continue;
            }
            for pattern in patterns {
                if joined.contains(pattern) || short_flag_in_cluster(pattern, &argv[1..]) {
                    return Err(PolicyError::ArgsDenied {
                        command: argv0.clone(),
                        pattern: pattern.clone(),
                        reason: format!("argument matches [subprocess.deny_args].{key}"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Apply [subprocess.requires_approval_args] to a fully-resolved
    /// argv. Returns `Some(matched_pattern)` if the joined argv
    /// contains any pattern listed under the basename or full argv0,
    /// or `None` if no per-argv approval is configured / required.
    /// Caller uses the returned pattern to render the confirm-hook
    /// summary so the operator sees WHICH pattern triggered.
    ///
    /// Matching semantics are identical to `check_subprocess_args`:
    /// substring match against the joined argv (excluding argv[0]).
    /// Empty argv returns `None`.
    pub fn subprocess_argv_requires_approval(&self, argv: &[String]) -> Option<&str> {
        if argv.is_empty() {
            return None;
        }
        let argv0 = &argv[0];
        let basename = std::path::Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(argv0);
        let joined = argv[1..].join(" ");
        // Same round-4 fix as check_subprocess_args: a full-path key
        // (e.g. an operator pinning `"/usr/bin/git"`) must also match
        // a bare-name invocation of the same binary, or the human-
        // approval prompt silently never fires for that spelling.
        for (key, patterns) in &self.subprocess_requires_approval_args {
            let key_basename = std::path::Path::new(key)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(key.as_str());
            if key != basename && key != argv0.as_str() && key_basename != basename {
                continue;
            }
            for pattern in patterns {
                if joined.contains(pattern) || short_flag_in_cluster(pattern, &argv[1..]) {
                    return Some(pattern.as_str());
                }
            }
        }
        None
    }

    /// Walk argv — INCLUDING argv[0], the command itself — and reject
    /// the call if any element *that looks like a path* would point
    /// at a resource the script itself couldn't reach via the fs
    /// builtins. This is what stops `subprocess.exec(["cat",
    /// "/etc/passwd"])` from being a bypass for `[filesystem]`-denied
    /// paths.
    ///
    /// argv[0] is in scope for a reason found by the round-3 pentest:
    /// `check_subprocess_command` matches `allow_commands` against
    /// argv[0]'s *basename only* (`Path::new(argv0).file_name()`), by
    /// design, so that a bare `"cat"` entry resolves through the
    /// operator's own trusted `$PATH` at exec time. But that basename
    /// check alone let a script pass a *path-shaped* argv[0] — e.g.
    /// `/tmp/attacker-controlled/cat` — straight through: the
    /// basename `"cat"` matched `allow_commands`, and nothing checked
    /// where that path actually pointed. Any executable file whose
    /// filename happened to match an allowed command name, anywhere
    /// on the filesystem, was one `subprocess.exec` call away from
    /// running — full code execution, not merely a policy bypass on
    /// what that command could read/write. Folding argv[0] into this
    /// same path gate closes it: a path-shaped command must resolve
    /// inside the same `[filesystem]` allow surface as any other path
    /// the script touches. A bare command name (no path separator,
    /// e.g. `"cat"`) is unaffected — it's still resolved by the OS via
    /// the host process's own inherited `$PATH`, which the script
    /// never gets to redefine (only the *child's* env is rebuilt from
    /// `[environment]`, after resolution).
    ///
    /// Rules per argv element:
    /// 1. Skip elements that don't look like paths (`-` meaning
    ///    stdin/stdout, bare names that don't exist as files at the
    ///    policy root, anything not containing `/` and not starting
    ///    with a path-like prefix). For an option, the attached value
    ///    (`--out=/x`, `-o/x`) is checked instead, when it is written
    ///    with explicit path syntax (`/`, `./`, `../`, `~`).
    /// 2. Resolve the argument against the policy root (handles
    ///    `~/`, `./`, absolute paths, and `..` normalization).
    /// 3. Reject if the resolved path matches `[filesystem].deny`.
    /// 4. Reject if the resolved path doesn't match ANY allow list
    ///    (read_allow, local_only_read, write_allow, delete_allow).
    ///    The argument may be either read or written by the binary;
    ///    we don't know which, so passing in any allow list is
    ///    sufficient.
    ///
    /// Known limitations (documented in 06-policy-file.md):
    /// - Paths embedded inside a quoted string argument
    ///   (`sh -c "cat /etc/passwd"`) are NOT extracted. Defense:
    ///   don't list shell evaluators in `allow_commands`.
    /// - Bare names of files that don't exist at the policy root
    ///   are NOT checked. A binary that *creates* a new file via
    ///   such an argument can write outside `write_allow`. Defense:
    ///   prefer absolute or `./`-prefixed paths in agent code; deny
    ///   binaries that take bare-name destinations (`tee`, `cp`,
    ///   `mv`).
    /// - Paths read from env vars or stdin by the binary aren't
    ///   visible to argv scan. Defense: don't grant the binary
    ///   access to those env vars (`[environment].allow_vars`
    ///   filtering already covers env; stdin is the operator's
    ///   problem).
    /// - **Residual risk, still real after this fix**: if the
    ///   operator's `read_allow`/`write_allow` covers a directory an
    ///   allowed package manager (`npm`, `pip`, `cargo`, `make`, ...)
    ///   writes into, an executable dropped there by that tool (a
    ///   dependency's postinstall script, a build artifact) with a
    ///   basename matching another allowed command *is* reachable by
    ///   this check, because it's genuinely inside the policy's own
    ///   allow surface. This is the same class of risk as an
    ///   over-broad `**` glob: an operator-side scoping decision, not
    ///   a gap this check can close without banning build tooling
    ///   outright. Scope `allow_commands` and `read_allow`/
    ///   `write_allow` narrowly if this is in your threat model.
    pub fn check_subprocess_argv_paths(&self, argv: &[String]) -> Result<(), PolicyError> {
        if argv.is_empty() {
            return Ok(());
        }
        for (i, raw) in argv.iter().enumerate() {
            let arg = match flag_attached_value(raw) {
                Some(value) if has_explicit_path_syntax(value) => value,
                Some(_) => continue,
                None if looks_like_path_arg(raw, &self.root) => raw.as_str(),
                None => continue,
            };
            let resolved = resolve_path(&self.root, Path::new(arg));
            let what = if i == 0 { "command" } else { "argv element" };
            if self.source_path.as_deref() == Some(resolved.as_path()) {
                return Err(PolicyError::PathDenied {
                    action: "subprocess.exec",
                    path: PathBuf::from(arg),
                    reason: format!(
                        "{what} {arg:?} is the loaded policy file; a subprocess \
                         cannot be handed the rules that confine it"
                    ),
                });
            }
            if self.fs_deny.matches_ancestor(&resolved)
                || self
                    .fs_deny
                    .matches_ancestor(&lexical_path(&self.root, Path::new(arg)))
            {
                return Err(PolicyError::PathDenied {
                    action: "subprocess.exec",
                    path: PathBuf::from(arg),
                    reason: format!(
                        "{what} {arg:?} resolves to a path matched by \
                         [filesystem].deny — subprocess cannot reach what \
                         the script itself cannot reach"
                    ),
                });
            }
            let permitted = self.fs_read.is_match(&resolved)
                || self.fs_local_only_read.is_match(&resolved)
                || self.fs_write.is_match(&resolved)
                || self.fs_delete.is_match(&resolved);
            if !permitted {
                return Err(PolicyError::PathDenied {
                    action: "subprocess.exec",
                    path: PathBuf::from(arg),
                    reason: format!(
                        "{what} {arg:?} resolves to a path that's not in any \
                         [filesystem] allow list (read_allow, local_only_read, \
                         write_allow, delete_allow) — subprocess cannot reach what \
                         the script itself cannot reach"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Snapshot of the underlying file for audit log provenance.
    pub fn file_snapshot(&self) -> &PolicyFile {
        &self.file
    }
}

/// The value carried inside an option argument: after `=` in
/// `--opt=value` / `-o=value`, or the remainder of a short option
/// written together with its value (`-o/path`). `None` for anything
/// that is not an option.
fn flag_attached_value(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix('-')?;
    if let Some((_, value)) = arg.split_once('=') {
        return Some(value);
    }
    if rest.starts_with('-') || rest.len() < 2 {
        return Some("");
    }
    Some(&rest[1..])
}

/// A flag value is gated only when it is written as a path: option
/// values such as `--format=%H/%s` contain `/` without naming a file.
fn has_explicit_path_syntax(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with("~/")
        || value == "~"
        || value == ".."
}

/// Heuristic: does this argv element look like a path Denyx should
/// gate? Conservative — we'd rather miss a bare-name file than
/// reject `git log` (which has "log" as a subcommand, not a path).
///
/// Returns true if:
/// - starts with `/`            (absolute path)
/// - starts with `./` or `../`  (explicit relative)
/// - starts with `~/` or is `~` (home expansion)
/// - contains `/`               (multi-component relative, e.g. `src/main.py`)
/// - is a bare name that exists as a file/dir at the policy root
///
/// Returns false for flags (`-x`, `--foo`), `-` (stdin/stdout
/// convention), and bare strings that don't name an existing root
/// entry.
fn looks_like_path_arg(arg: &str, root: &Path) -> bool {
    if arg.is_empty() || arg == "-" {
        return false;
    }
    if arg.starts_with('-') {
        return false;
    }
    if arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/")
        || arg == "~"
    {
        return true;
    }
    if arg.contains('/') {
        return true;
    }
    // Bare name: only treat as a path if it actually exists at root.
    // Prevents `git log` / `make build` / `echo hello` from tripping
    // the gate while still catching `cat README.md` when README.md
    // is real.
    root.join(arg).exists()
}

pub type FsDecision<'a> = (
    Result<PathBuf, PolicyError>,
    (&'static str, Option<&'a str>),
);
#[derive(Copy, Clone, Debug)]
pub enum FsAction {
    Read,
    Write,
    Delete,
}
impl FsAction {
    fn as_str(self) -> &'static str {
        match self {
            FsAction::Read => "read",
            FsAction::Write => "write",
            FsAction::Delete => "delete",
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum HttpVerb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}
impl HttpVerb {
    fn as_str(self) -> &'static str {
        match self {
            HttpVerb::Get => "http_get",
            HttpVerb::Post => "http_post",
            HttpVerb::Put => "http_put",
            HttpVerb::Patch => "http_patch",
            HttpVerb::Delete => "http_delete",
        }
    }
}

#[derive(Debug, Clone)]
struct PathMatcher {
    set: GlobSet,
}

impl PathMatcher {
    fn build(root: &Path, patterns: &[String]) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for raw in patterns {
            let pattern = raw
                .strip_suffix('/')
                .filter(|s| !s.is_empty())
                .unwrap_or(raw);
            let translated = translate_pattern(root, pattern);
            let glob = globset::GlobBuilder::new(&translated)
                .literal_separator(true)
                .build()
                .with_context(|| format!("policy pattern {raw:?}"))?;
            builder.add(glob);
        }
        Ok(Self {
            set: builder.build()?,
        })
    }
    fn matches_ancestor(&self, path: &Path) -> bool {
        path.ancestors().any(|entry| self.is_match(entry))
    }
    fn is_match(&self, path: &Path) -> bool {
        self.set.is_match(path)
    }
}

#[derive(Debug, Clone)]
struct HostMatcher {
    set: GlobSet,
}

impl HostMatcher {
    fn build(patterns: &[String]) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for raw in patterns {
            let glob = Glob::new(&canonical_host(raw))
                .with_context(|| format!("policy host pattern {raw:?}"))?;
            builder.add(glob);
        }
        Ok(Self {
            set: builder.build()?,
        })
    }
    fn is_match(&self, host: &str) -> bool {
        self.set.is_match(canonical_host(host))
    }
}

/// DNS names are case-insensitive and `example.com.` (the fully
/// qualified form with the root label) names the same host as
/// `example.com`. Patterns and hosts are both reduced to this form so a
/// spelling difference cannot slip past a deny or local-only entry.
/// Upper bound on filesystem entries examined when splitting sandbox
/// grants around denied entries, per subprocess spawn.
const SANDBOX_SPLIT_BUDGET: usize = 100_000;

/// For a single short-flag pattern (`-c`), whether any argument is a
/// combined short-option cluster carrying that flag (`-Ic`, `-lc`).
/// Shells and interpreters accept such clusters, so a substring match
/// on `-c` alone misses them.
fn short_flag_in_cluster(pattern: &str, args: &[String]) -> bool {
    let mut chars = pattern.chars();
    let (Some('-'), Some(flag), None) = (chars.next(), chars.next(), chars.next()) else {
        return false;
    };
    if !flag.is_ascii_alphanumeric() {
        return false;
    }
    args.iter().any(|a| {
        a.strip_prefix('-').is_some_and(|rest| {
            !rest.starts_with('-')
                && !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_alphanumeric())
                && rest.contains(flag)
        })
    })
}

fn canonical_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Translate a user-facing path pattern into an absolute globset pattern.
///
/// Rules:
/// - `~/foo` → `<home>/foo`
/// - `/abs/foo` → unchanged
/// - relative pattern with no `/` (e.g. `.env`) → `<root>/**/<pattern>`
///   so it matches anywhere under root, mirroring gitignore behavior.
/// - relative pattern with `/` (e.g. `src/**`) → `<root>/<pattern>`
fn translate_pattern(root: &Path, raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return format!("{}/{}", home.display(), rest);
        }
    }
    if raw == "~" {
        if let Some(home) = home_dir() {
            return home.display().to_string();
        }
    }
    if raw.starts_with('/') {
        return raw.to_string();
    }
    // `./X` is X relative to the root, anchored there: it must not fall
    // through to the bare-name rule below, which matches X at any depth.
    if let Some(rest) = raw.strip_prefix("./") {
        return format!("{}/{}", root.display(), rest.trim_start_matches("./"));
    }
    if !raw.contains('/') {
        return format!("{}/**/{}", root.display(), raw);
    }
    format!("{}/{}", root.display(), raw)
}

/// Parse an entry from `[network].deny_ips` into an `IpNet`. Accepts
/// both literal IPs (`"169.254.169.254"`, `"::1"`) — coerced to a host
/// network with the appropriate prefix length — and CIDR ranges
/// (`"10.0.0.0/8"`, `"fc00::/7"`).
fn parse_ip_or_cidr(s: &str) -> Result<IpNet> {
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net);
    }
    let ip: IpAddr = s
        .parse()
        .with_context(|| format!("not a valid IP or CIDR: {s:?}"))?;
    Ok(match ip {
        IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).expect("valid /32")),
        IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).expect("valid /128")),
    })
}

/// Compute the set of capabilities implied by populated resource
/// sections. Used when `[functions].allow` is absent: any non-empty
/// resource list is read as the operator declaring intent to use the
/// matching capability.
///
/// Local-only and plain allow lists both count: if you list any host
/// in `local_only_hosts`, you implicitly intend the corresponding
/// HTTP verbs to be usable.
fn derive_capabilities(file: &PolicyFile) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let fs = &file.filesystem;
    if !fs.read_allow.is_empty() || !fs.local_only_read.is_empty() {
        out.push("fs.read");
    }
    if !fs.write_allow.is_empty() {
        out.push("fs.write");
    }
    if !fs.delete_allow.is_empty() {
        out.push("fs.delete");
    }
    let net = &file.network;
    let any_local_only_host = !net.local_only_hosts.is_empty();
    if !net.http_get_allow.is_empty() || any_local_only_host {
        out.push("net.http_get");
    }
    if !net.http_post_allow.is_empty() || any_local_only_host {
        out.push("net.http_post");
    }
    if !net.http_put_allow.is_empty() || any_local_only_host {
        out.push("net.http_put");
    }
    if !net.http_patch_allow.is_empty() || any_local_only_host {
        out.push("net.http_patch");
    }
    if !net.http_delete_allow.is_empty() || any_local_only_host {
        out.push("net.http_delete");
    }
    let env = &file.environment;
    if !env.allow_vars.is_empty() || !env.local_only_vars.is_empty() {
        out.push("env.read");
    }
    let sub = &file.subprocess;
    if !sub.allow_commands.is_empty() || !sub.local_only_commands.is_empty() {
        out.push("subprocess.exec");
    }
    out
}

/// For a list of allow-list patterns, derive the set of concrete
/// filesystem prefixes the bwrap sandbox should bind in. Each
/// pattern's prefix is the part up to the first glob character
/// (`*`, `?`, `[`, `{`), trimmed back to a `/` boundary so the
/// result is a directory or file path. Tilde-prefixed patterns are
/// home-expanded; relative patterns are root-anchored; absolute
/// patterns are taken as-is.
///
/// Output is deduped and pruned: if `/foo` and `/foo/bar` both
/// appear, only `/foo` is kept (the broader binding subsumes the
/// narrower one).
fn collect_concrete_prefixes(root: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for raw in patterns {
        // Skip negation entries (handled at merge time but defensive).
        let Some(prefix) = concrete_prefix_of(raw) else {
            // No concrete prefix at all (pattern is just `**` or
            // `*.json`): bind the whole policy root.
            out.push(root.to_path_buf());
            continue;
        };
        let resolved = if let Some(rest) = prefix.strip_prefix("~/") {
            match home_dir() {
                Some(h) => h.join(rest),
                None => continue,
            }
        } else if prefix == "~" {
            match home_dir() {
                Some(h) => h,
                None => continue,
            }
        } else if prefix.starts_with('/') {
            PathBuf::from(prefix)
        } else if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };
        out.push(resolved);
    }
    // Dedup + prune children of broader paths.
    out.sort();
    out.dedup();
    let mut pruned: Vec<PathBuf> = Vec::with_capacity(out.len());
    for p in out {
        let covered = pruned.iter().any(|existing| p.starts_with(existing));
        if !covered {
            pruned.push(p);
        }
    }
    pruned
}

/// Concrete-prefix extractor: walk the pattern character by
/// character and return the part before the first glob metachar
/// (`*`, `?`, `[`, `{`), trimmed back to the last `/` so the
/// result is a directory boundary. Returns `None` if the pattern
/// has no concrete prefix at all (e.g. `**`).
///
/// Examples:
///   `src/**`        → Some("src")
///   `src/foo/*.py`  → Some("src/foo")
///   `*.json`        → None
///   `**`            → None
///   `/etc/passwd`   → Some("/etc/passwd")  (no glob, used as-is)
///   `~/.aws/**`     → Some("~/.aws")
fn concrete_prefix_of(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return None;
    }
    // Strip leading `!` (gitignore-style negation; defensive — by
    // the time this runs, merge has already consumed them, but if
    // someone calls with a raw list, behave sensibly).
    let raw = raw.strip_prefix('!').unwrap_or(raw);
    let glob_at = raw.find(['*', '?', '[', '{']);
    let head = match glob_at {
        Some(p) => &raw[..p],
        None => raw,
    };
    if head.is_empty() {
        return None;
    }
    // Trim back to the last `/` (or keep whole if no `/`, which
    // means it's a bare name).
    if let Some(idx) = head.rfind('/') {
        if idx == 0 {
            // Like `/foo*` → keep `/`. Caller handles "bind /".
            // Returning Some("") would lose the absolute marker.
            // Empty-after-/ is fine: caller resolves accordingly.
            return Some(&head[..1]);
        }
        Some(&head[..idx])
    } else {
        // bare name with no slash — concrete prefix is the bare
        // name (resolved against root).
        Some(head)
    }
}

/// Look up a binary on PATH. Returns the first matching path, or
/// `None` if no entry of `$PATH` contains an executable file with
/// the given name. Used at policy load to check that the configured
/// sandbox backend is actually available.
/// Whether this kernel supports Landlock (Linux 5.13+), independent
/// of whether any policy actually requests `sandbox = "landlock"`.
/// Exposed for `denyx doctor`-style diagnostics and for `denyx-host`'s
/// own tests, mirroring `which_on_path("bwrap")`'s role for the bwrap
/// backend — `denyx-host` needs this too since it's the crate that
/// actually applies Landlock restrictions per subprocess call, and a
/// test there shouldn't need to re-derive the same probe logic.
#[cfg(target_os = "linux")]
pub fn landlock_available() -> bool {
    landlock_probe::is_available()
}

fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let full = dir.join(name);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Resolve a user-supplied path to an absolute, **canonicalized**
/// path. Steps:
/// - `~/...` expands to `$HOME/...` (and a bare `~` to `$HOME`).
/// - relative paths are joined with `root`.
/// - `.` and `..` components are normalized.
/// - Symlinks at every component are resolved via `canonicalize`,
///   so a symlink at `<root>/src/secret` pointing to `/etc/passwd`
///   resolves to `/etc/passwd` BEFORE the policy check runs. The
///   policy then evaluates the canonical target, not the source.
///
/// Behavior when the path doesn't exist (e.g. `fs.write` of a new
/// file): canonicalize the deepest existing ancestor, then append
/// the unresolved tail. This canonicalizes whatever symlinks are
/// in the existing prefix while still permitting writes that
/// create new leaves.
///
/// If even the policy root cannot be canonicalized, fall back to
/// the lexical normalization (existing behavior). The fallback
/// loses symlink resolution but doesn't make anything worse.
fn resolve_path(root: &Path, p: &Path) -> PathBuf {
    canonicalize_with_unresolved_tail(&lexical_path(root, p))
}

fn lexical_path(root: &Path, p: &Path) -> PathBuf {
    let raw = if let Some(s) = p.to_str() {
        if s == "~" {
            home_dir().unwrap_or_else(|| p.to_path_buf())
        } else if let Some(rest) = s.strip_prefix("~/") {
            home_dir()
                .map(|h| h.join(rest))
                .unwrap_or_else(|| p.to_path_buf())
        } else if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    } else if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };

    let mut lexical = PathBuf::new();
    for c in raw.components() {
        match c {
            Component::ParentDir => {
                lexical.pop();
            }
            Component::CurDir => {}
            other => lexical.push(other.as_os_str()),
        }
    }
    lexical
}

/// Canonicalize `path` so that any symlinks in its existing prefix
/// are resolved BEFORE the policy check. Behavior:
///
/// - If the whole path exists: `fs::canonicalize(path)` directly.
///   Symlinks throughout are resolved.
/// - If the path doesn't exist (e.g. fs.write of a new file):
///   walk back to the deepest existing ancestor, canonicalize
///   that, then append the unresolved tail. This still resolves
///   symlinks in the existing prefix while letting `fs.write` of
///   genuinely new files proceed.
/// - If even the deepest ancestor can't be canonicalized (the
///   path's root is gone, or a permission error), fall back to
///   the lexical path. The fallback doesn't introduce any new
///   bypass — at worst it preserves the pre-canonicalization
///   behavior for that one call.
fn canonicalize_with_unresolved_tail(path: &Path) -> PathBuf {
    resolve_unresolved_tail(path, 0)
}

/// Kernel limit on symlinks followed while resolving one path.
const MAX_SYMLINK_HOPS: usize = 40;

fn resolve_unresolved_tail(path: &Path, hops: usize) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    // Walk back component by component until we find an ancestor
    // that does exist; canonicalize that and re-append the tail. A
    // component that exists only as a dangling symlink is not a new
    // name: the kernel creates through it, so it is replaced by its
    // target and resolution restarts from there.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        if hops < MAX_SYMLINK_HOPS {
            if let Some(target) = dangling_link_target(&current, hops) {
                let mut next = target;
                for t in tail.iter().rev() {
                    next.push(t);
                }
                return resolve_unresolved_tail(&next, hops + 1);
            }
        }
        let Some(name) = current.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !current.pop() {
            break;
        }
        if let Ok(c) = std::fs::canonicalize(&current) {
            let mut out = c;
            for t in tail.iter().rev() {
                out.push(t);
            }
            return out;
        }
    }
    path.to_path_buf()
}

/// If `link` is a symlink, the absolute, lexically normalised path it
/// points to, with its parent resolved first so a relative target's
/// `..` steps are taken from a symlink-free directory.
fn dangling_link_target(link: &Path, hops: usize) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(link).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let target = std::fs::read_link(link).ok()?;
    let joined = if target.is_absolute() {
        target
    } else {
        resolve_unresolved_tail(link.parent()?, hops + 1).join(target)
    };
    let mut normal = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                normal.pop();
            }
            Component::CurDir => {}
            other => normal.push(other.as_os_str()),
        }
    }
    Some(normal)
}

#[cfg(test)]
mod helpers_tests {
    //! Direct unit tests for private helpers used by the policy
    //! engine. These complement the integration tests in `tests/`
    //! by exercising helpers that the public API hides — mutation
    //! testing showed those helpers' behaviour is under-constrained
    //! by integration-only coverage because their effects often
    //! collapse before reaching the public surface.
    use super::*;
    use std::sync::Mutex;

    /// `HOME` and `PATH` are process-global. Tests that mutate
    /// them must not run concurrently with each other.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Generate a unique, ad-hoc temp directory rooted under
    /// `std::env::temp_dir()`. Mirrors the pattern used in
    /// `host/src/project_diagnosis.rs` so we don't pull in the
    /// `tempfile` crate just for these helper tests.
    fn unique_tempdir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "denyx-policy-helpers-{}-{}-{}",
            label,
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    // --- concrete_prefix_of ---

    #[test]
    fn concrete_prefix_of_empty_input_returns_none() {
        assert_eq!(concrete_prefix_of(""), None);
    }

    #[test]
    fn concrete_prefix_of_glob_only_returns_none() {
        assert_eq!(concrete_prefix_of("**"), None);
        assert_eq!(concrete_prefix_of("*.json"), None);
        assert_eq!(concrete_prefix_of("?abc"), None);
        assert_eq!(concrete_prefix_of("[ab]xyz"), None);
        assert_eq!(concrete_prefix_of("{a,b}"), None);
    }

    #[test]
    fn concrete_prefix_of_relative_pattern_with_glob() {
        assert_eq!(concrete_prefix_of("src/**"), Some("src"));
    }

    #[test]
    fn concrete_prefix_of_nested_relative_pattern_with_glob() {
        assert_eq!(concrete_prefix_of("src/foo/*.py"), Some("src/foo"));
    }

    #[test]
    fn concrete_prefix_of_absolute_root_only_returns_root() {
        // Kills (== → !=): mutant takes the else-branch and
        // returns &head[..0] = "" instead of "/".
        assert_eq!(concrete_prefix_of("/foo*"), Some("/"));
    }

    #[test]
    fn concrete_prefix_of_no_glob_no_slash_returns_bare_name() {
        assert_eq!(concrete_prefix_of("envvar"), Some("envvar"));
    }

    #[test]
    fn concrete_prefix_of_strips_leading_negation() {
        assert_eq!(concrete_prefix_of("!src/**"), Some("src"));
    }

    #[test]
    fn concrete_prefix_of_tilde_pattern() {
        assert_eq!(concrete_prefix_of("~/.aws/**"), Some("~/.aws"));
    }

    // --- collect_concrete_prefixes ---

    #[test]
    fn collect_concrete_prefixes_returns_root_for_globless_relative() {
        let root = PathBuf::from("/policy_root");
        let out = collect_concrete_prefixes(&root, &["src".to_string()]);
        assert_eq!(out, vec![PathBuf::from("/policy_root/src")]);
    }

    #[test]
    fn collect_concrete_prefixes_returns_policy_root_for_pure_glob() {
        let root = PathBuf::from("/policy_root");
        let out = collect_concrete_prefixes(&root, &["**".to_string()]);
        assert_eq!(out, vec![PathBuf::from("/policy_root")]);
    }

    #[test]
    fn collect_concrete_prefixes_resolves_tilde_only_via_home_dir() {
        // Kills (== → !=): mutant flips so prefix == "~"
        // skips the home_dir branch.
        let _g = ENV_LOCK.lock().unwrap();
        let saved = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", "/test_home");
        }
        let root = PathBuf::from("/policy_root");
        let out = collect_concrete_prefixes(&root, &["~".to_string()]);
        match saved {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        assert_eq!(out, vec![PathBuf::from("/test_home")]);
    }

    #[test]
    fn collect_concrete_prefixes_keeps_disjoint_paths_and_dedups_children() {
        // Kills (delete `!` on `if !covered`): mutant only
        // keeps already-covered paths → vec![] for this input.
        let root = PathBuf::from("/r");
        let out = collect_concrete_prefixes(
            &root,
            &[
                "src/foo/**".to_string(),
                "src/bar/**".to_string(),
                "src/foo/baz/*.txt".to_string(),
            ],
        );
        assert_eq!(
            out,
            vec![PathBuf::from("/r/src/bar"), PathBuf::from("/r/src/foo")]
        );
    }

    // --- which_on_path ---

    #[test]
    fn which_on_path_finds_existing_binary() {
        // Kills FnValue Some(Default::default()) — Default is empty
        // PathBuf, which `is_file()` rejects.
        //
        // Holds ENV_LOCK even though this test doesn't itself mutate
        // PATH: guard_sandbox_available_errors_when_bwrap_missing
        // temporarily clears PATH to "" under the same lock, and
        // cargo test runs tests in parallel threads sharing one
        // process's env — without this lock, that test's window
        // could race this one and make "sh" transiently
        // unresolvable, an intermittent CI failure (confirmed live).
        let _g = ENV_LOCK.lock().unwrap();
        let r = which_on_path("sh");
        assert!(r.is_some(), "sh should be on PATH");
        let p = r.unwrap();
        assert!(!p.as_os_str().is_empty(), "result must be non-empty: {p:?}");
        assert!(p.is_file(), "result must be a real file: {p:?}");
    }

    #[test]
    fn which_on_path_returns_none_for_missing_binary() {
        // Kills Some(Default::default()) — mutant returns Some
        // (empty PathBuf) for ANY name. Same ENV_LOCK reasoning as
        // which_on_path_finds_existing_binary above.
        let _g = ENV_LOCK.lock().unwrap();
        let r = which_on_path("denyx_definitely_not_a_real_bin_xyzzy_42");
        assert_eq!(r, None);
    }

    // --- home_dir ---

    #[test]
    fn home_dir_returns_some_when_home_set() {
        let _g = ENV_LOCK.lock().unwrap();
        let saved = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", "/test_home_42");
        }
        let r = home_dir();
        match saved {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        assert_eq!(r, Some(PathBuf::from("/test_home_42")));
    }

    #[test]
    fn home_dir_returns_none_when_home_unset() {
        // Kills FnValue Some(Default::default()) — empty PathBuf is
        // Some, not None.
        let _g = ENV_LOCK.lock().unwrap();
        let saved = std::env::var_os("HOME");
        unsafe {
            std::env::remove_var("HOME");
        }
        let r = home_dir();
        match saved {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        assert_eq!(r, None);
    }

    // --- canonicalize_with_unresolved_tail ---

    #[test]
    fn canonicalize_with_unresolved_tail_resolves_symlink_in_existing_prefix() {
        // Kills (delete `!` on `if !current.pop()`): mutant
        // breaks on FIRST successful pop → never reaches the
        // canonicalize-after-pop block → returns the unresolved
        // input. Original walks back through nonexistent components,
        // canonicalizes the existing prefix, and reattaches the tail.
        let tmp = unique_tempdir("canon_tail");
        let real = tmp.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = tmp.join("link");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let probe = link.join("foo").join("bar");
            let got = canonicalize_with_unresolved_tail(&probe);
            let canon_real = std::fs::canonicalize(&real).unwrap();
            let expected = canon_real.join("foo").join("bar");
            assert_eq!(got, expected, "symlink in existing prefix must resolve");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // --- translate_pattern ---

    #[test]
    fn translate_pattern_relative_no_slash_uses_recursive_glob() {
        // Kills (delete `!`): mutant inverts the condition →
        // a no-slash pattern would route to the final
        // `<root>/<pattern>` form (no `**/`).
        let root = PathBuf::from("/p");
        assert_eq!(translate_pattern(&root, ".env"), "/p/**/.env");
    }

    #[test]
    fn translate_pattern_relative_with_slash_root_anchors() {
        // Kills in the other direction: a slash-bearing
        // relative pattern would become `<root>/**/<pattern>`,
        // changing match semantics (matches at any nesting depth).
        let root = PathBuf::from("/p");
        assert_eq!(translate_pattern(&root, "src/foo"), "/p/src/foo");
    }

    #[test]
    fn translate_pattern_absolute_passes_through() {
        let root = PathBuf::from("/p");
        assert_eq!(translate_pattern(&root, "/etc/passwd"), "/etc/passwd");
    }

    // --- merge_policy_files sandbox overlay ---

    #[test]
    fn merge_policy_files_sandbox_default_keeps_base() {
        // Kills (== → !=): mutant flips the predicate and
        // would take OVER's default value, dropping base's bwrap.
        let base = PolicyFile::from_toml_str(
            r#"
[subprocess]
sandbox = "bwrap"
"#,
        )
        .unwrap();
        let over = PolicyFile::from_toml_str("").unwrap();
        let merged = merge_policy_files(base, over);
        assert_eq!(merged.subprocess.sandbox, SandboxMode::Bwrap);
    }

    #[test]
    fn merge_policy_files_sandbox_explicit_over_wins() {
        let base = PolicyFile::from_toml_str(
            r#"
[subprocess]
sandbox = "none"
"#,
        )
        .unwrap();
        let over = PolicyFile::from_toml_str(
            r#"
[subprocess]
sandbox = "bwrap"
"#,
        )
        .unwrap();
        let merged = merge_policy_files(base, over);
        assert_eq!(merged.subprocess.sandbox, SandboxMode::Bwrap);
    }

    // --- guard_sandbox_available ---

    #[test]
    fn guard_sandbox_available_errors_when_bwrap_missing() {
        // Kills FnValue `Result<()> with Ok(())` — mutant would
        // silently approve a misconfigured policy where
        // sandbox=bwrap but bwrap is not on PATH.
        let _g = ENV_LOCK.lock().unwrap();
        let saved = std::env::var_os("PATH");
        unsafe {
            std::env::set_var("PATH", "");
        }

        let file = PolicyFile::from_toml_str(
            r#"
[subprocess]
sandbox = "bwrap"
"#,
        )
        .unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        let result = policy.guard_sandbox_available();

        match saved {
            Some(v) => unsafe { std::env::set_var("PATH", v) },
            None => unsafe { std::env::remove_var("PATH") },
        }

        assert!(
            result.is_err(),
            "guard_sandbox_available must Err when bwrap is not on PATH"
        );
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("bwrap"), "error must mention bwrap: {msg}");
    }

    #[test]
    fn guard_sandbox_available_ok_when_sandbox_none() {
        let file = PolicyFile::from_toml_str(
            r#"
[subprocess]
sandbox = "none"
"#,
        )
        .unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        assert!(policy.guard_sandbox_available().is_ok());
    }

    // --- guard_audit_log ---

    #[test]
    fn guard_audit_log_errors_when_policy_grants_write() {
        // Kills FnValue `Result<(), PolicyError> with Ok(())` —
        // mutant would silently approve any path.
        let file = PolicyFile::from_toml_str(
            r#"
[filesystem]
write_allow = ["**"]
"#,
        )
        .unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        let r = policy.guard_audit_log(&PathBuf::from("/tmp/audit.jsonl"));
        assert!(matches!(
            r,
            Err(PolicyError::ProtectedPath {
                role: "audit log",
                action: "write",
                ..
            })
        ));
    }

    #[test]
    fn guard_audit_log_errors_when_policy_grants_delete() {
        let file = PolicyFile::from_toml_str(
            r#"
[filesystem]
delete_allow = ["**"]
"#,
        )
        .unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        let r = policy.guard_audit_log(&PathBuf::from("/tmp/audit.jsonl"));
        assert!(matches!(
            r,
            Err(PolicyError::ProtectedPath {
                role: "audit log",
                action: "delete",
                ..
            })
        ));
    }

    #[test]
    fn guard_audit_log_errors_when_policy_grants_read() {
        let file = PolicyFile::from_toml_str(
            r#"
[filesystem]
read_allow = ["**"]
"#,
        )
        .unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        let r = policy.guard_audit_log(&PathBuf::from("/tmp/audit.jsonl"));
        assert!(matches!(
            r,
            Err(PolicyError::ProtectedPath {
                role: "audit log",
                action: "read",
                ..
            })
        ));
    }

    #[test]
    fn guard_audit_log_ok_when_policy_grants_no_access() {
        let file = PolicyFile::from_toml_str("").unwrap();
        let policy = Policy::from_file(file, PathBuf::from("/tmp")).unwrap();
        assert!(policy
            .guard_audit_log(&PathBuf::from("/tmp/audit.jsonl"))
            .is_ok());
    }
}
