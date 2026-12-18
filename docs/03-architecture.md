# Architecture

> ← [Back to docs README](README.md)

## Where requests enter

The CLI and MCP server share policy and audit code. Native hooks and
runtime calls have different evidence and enforcement paths.

| Entry point | Decision | Evidence |
|---|---|---|
| `denyx hook --config` | All five [native adapters](onboarding.md) support Observe without policy. On Claude Code, Advisor evaluates policy and Protect can ask or veto. | A submitted attempt with unknown host outcome. |
| `denyx run --config` | Protect or Strict runs the script under policy. | Recorded runtime effects. |
| `denyx-mcp --config` | The runtime checks Denyx tools on behalf of an MCP client. | A decoded call can produce a request, multiple effects and a result. |
| `denyx-mcp --managed` | The worker requires an online signed assignment and local queue admission. | Worker events and receipts, subject to delivery gaps. |

The [team guide](11-denyx-for-teams.md) describes independent policy
and audit destinations. The [producer protocol](server-protocol.md)
defines identifiers and coverage. A client connecting to other tools
can act outside these paths.

## Script execution

The diagram follows a script through the verifier and runtime.
The native hook does not evaluate Starlark.

```
       Starlark source
              │
              ▼
   ┌───────────────────────┐
   │   pre-execution       │   1. verifier.rs:
   │   verifier            │      walks the source, rejects the script
   │                       │      if it references any capability not
   └───────────────────────┘      derived from a populated resource
                                  section.
              │
              ▼  pass
   ┌───────────────────────┐
   │   embedded Starlark   │   2. evaluator runs the script with
   │   evaluator           │      capability-typed builtins registered
   │                       │      as globals.
   └───────────────────────┘
              │
              ▼  call e.g. fs.read("/etc/passwd")
   ┌───────────────────────┐
   │   runtime gate +      │   3. each builtin re-checks the policy
   │   audit emit          │      via Policy::check_*; on success emits
   │                       │      an AuditEvent; on failure raises a
   └───────────────────────┘      typed PolicyError that surfaces as a
                                  non-zero exit code.
```

The verifier can reject a script before its first read. A computed path
may become known only at runtime. The host checks it when the script
calls the builtin. See the [two-read example](08-quickstart.md).

## Capabilities

A capability is a `(dotted-name, raw-builtin-name)` pair. The dotted name
(`fs.read`) is what the policy file and audit events use. The raw name
(`_denyx_fs_read`) is what the host actually registers as a Starlark
global. A small **prelude** evaluated before the user script binds the
dotted form onto the underscored builtins via `struct(...)` values:

```starlark
# Denyx prelude (auto-injected, not part of user code)
fs = struct(
    read = _denyx_fs_read,
    read_range = _denyx_fs_read_range,
    write = _denyx_fs_write,
    delete = _denyx_fs_delete,
)
net = struct(
    http_get = _denyx_net_http_get,
    http_post = _denyx_net_http_post,
    http_put = _denyx_net_http_put,
    http_patch = _denyx_net_http_patch,
    http_delete = _denyx_net_http_delete,
)
subprocess = struct(exec = _denyx_subprocess_exec)
env = struct(read = _denyx_env_read)
```

The [runtime](../crates/host/src/runtime.rs) maps `fs.read_range` to the same read capability. The primary operations are listed below.

| Dotted name        | Effect                               |
|--------------------|--------------------------------------|
| `fs.read`          | Read a file, return contents         |
| `fs.write`         | Write a file (creates if needed)     |
| `fs.delete`        | Remove a file                        |
| `net.http_get`     | HTTP GET, return body                |
| `net.http_post`    | HTTP POST with body, return body     |
| `net.http_put`     | HTTP PUT with body, return body      |
| `net.http_patch`   | HTTP PATCH with body, return body    |
| `net.http_delete`  | HTTP DELETE, return body             |
| `subprocess.exec`  | Run argv (no shell), return stdout   |
| `env.read`         | Read an env var, return value        |

Pure computation (string ops, arithmetic, list/dict, function definitions)
needs no capability and is always permitted, even in the empty default
policy.

## The policy crate

`crates/policy/src/lib.rs` defines:

- `PolicyFile` — the parsed TOML schema (filesystem, network, environment,
  subprocess, functions, tools, confirm-per-call sections).
- `Policy` — a loaded policy plus precompiled matchers. `check_*` methods
  return `Result<T, PolicyError>` per capability.
- `presets::SECURE_DEFAULTS` — the universal-deny baseline embedded as a
  TOML string. Loaded via `inherits = "secure-defaults"` or via
  `Policy::secure_defaults_at(root)` for the no-policy CLI fallback.
- `merge_policy_files` (`PolicyFile::merge_with`) — concat-with-dedup
  and gitignore-style negation (`"!X"` strips an inherited entry).
- `Policy::guard_self_writable(path)` — load-time guard that refuses
  any policy whose `write_allow` or `delete_allow` matches the policy
  file's own path. Called automatically by `Policy::load`.

Relative patterns in a policy file anchor at the policy file's own
parent directory (the portable default). This means policies travel
with the project they govern; `read_allow = ["src/**"]` works whether
the operator runs `denyx` from the project root, a subdirectory, or
CI, and the policy never has to spell out user-specific absolute
paths. Both relative and absolute patterns work.

Path matching uses the `globset` crate (gitignore-style). Network host
matching uses the same matcher over hostnames. CIDR ranges in
`[network].deny_ips` are parsed into `IpNet` (the `ipnet` crate); literal
IPs become `/32` or `/128` host networks. DNS resolution is done at HTTP-
call time via `std::net::ToSocketAddrs`, and each resolved IP is run
through `check_resolved_ip` before the request fires (defends SSRF where
a hostname resolves to an internal IP).

## The host crate

The default [Wasm runner](../crates/host/src/wasm_runner.rs) and the
[in-process runner](../crates/host/src/runtime.rs) share the
[verifier](../crates/host/src/verifier.rs) and [effect implementation](../crates/host/src/effects.rs).
They differ in interpreter isolation, memory handling and error paths.
See the [parity tests and limits](hardening-review.md).

### Audit log

Profile events go to `.denyx/events.jsonl` when local auditing is enabled.
Standalone `denyx run --policy` defaults to stderr unless given
`--audit-log`. Embedders should attach an explicit sink. A verifier refusal
can precede all effects. A sink failure after an effect cannot undo it.
Protect the log and queue because legacy records may contain sensitive details.

**Tamper-evidence.** Every line written to the file sink is
SHA-256-chained. Each entry carries `denyx_seq` (monotonic from 1)
and `denyx_prev_hash` (hex SHA-256 of the previous line, or
`GENESIS_PREV_HASH = "0".repeat(64)` for the first). On open of an
existing log, the sink reads the tail to recover the resume point;
the chain continues across runs. `denyx audit verify <path>`
replays the chain and reports any line whose hash doesn't match or
whose seq isn't `prev + 1`, with line numbers and a reason —
useful as a CI lint or a one-shot integrity check after a run.

**Audit-log protected-path guard.** At policy-load time (when the
CLI or MCP server is launched with `--audit-log`), the runtime
refuses to start if the policy grants the agent ANY access (read,
write, or delete) to the audit-log path. Write/delete would let
the agent fabricate or erase history; read would let the agent
compute valid `denyx_prev_hash` values for forged appends. Same
shape as the policy file's self-writable guard, applied to the
log.

**Limits.** A shorter chain can still verify. An independent sequence
count detects a shorter log but cannot distinguish a forged replacement
of equal length. Keep [checkpoints](11-denyx-for-teams.md#independent-audit-checkpoints)
under separate control to verify a previously observed prefix.

### Confirm hook

The `ConfirmHook` trait lets a host plug in interactive approval for
capabilities listed in `requires_approval`. Four implementations ship:

- **`TtyConfirm`** — used by `denyx run` interactively. Reads a
  yes/no answer on stdin.
- **`AllowAllConfirm`** — `denyx run --yes` and
  `denyx-mcp --confirm-mode auto-allow`. Tests and demos only.
- **`DenyAllConfirm`** — `denyx-mcp --confirm-mode auto-deny`,
  and the fallback path of the `auto` mode when the client doesn't
  advertise elicitation. Returns `isError: true` with
  `denyx_error_kind: "confirm_denied"` so the orchestrator can
  surface its own approval UX.
- **`ElicitConfirm`** — `denyx-mcp --confirm-mode {auto, elicit}`.
  Sends an MCP `elicitation/create` request to the connecting
  client and blocks for the user's reply (timeout 300 s →
  `Deny`). The bidirectional dispatch needed for this lives in
  the MCP server's reader thread; see `crates/mcp/src/main.rs`.

The default is `auto`: capability negotiation at `initialize` time
picks `ElicitConfirm` when the client advertises
`capabilities.elicitation`, and `DenyAllConfirm` otherwise. As of
mid-2026 most MCP clients (including Claude Code in `-p` mode) do
not advertise elicitation, so `auto` degrades to `DenyAllConfirm`
in those configurations — the structured `confirm_denied` tag is
what the orchestrator branches on. See
[06-policy-file.md](06-policy-file.md#approval-flow-under-mcp--what-actually-happens-with-each-client)
for the empirical findings.

In-process embedders that want a different prompt UX (a desktop
dialog, a browser-based confirmation flow, …) implement
`ConfirmHook` against their own surface.

### Local-only reads (taint)

`crates/host/src/taint.rs` implements the runtime-boundary redaction:

- `TaintRegistry` lives on `HostCtx`. It accumulates values returned by
  any read the policy classified as local-only (`fs.read` of
  `local_only_read` paths, `env.read` of `local_only_vars`,
  `subprocess.exec` of `local_only_commands`, HTTP responses from
  `local_only_hosts`).
- `redact(input, taints)` is a longest-first substring replace. Every
  occurrence of every registered tainted value is replaced with
  `[REDACTED]` before the string crosses the runtime boundary.
- `redact_json(value, taints)` walks `serde_json::Value` and applies the
  same redaction to every string leaf — used for audit-event payloads.

The boundary points where redaction fires:

- `RunOutcome::printed` — captured `print()` lines, scrubbed before being
  returned from `Runner::run`.
- `HostCtx::emit` — every `AuditEvent` is scrubbed before reaching the
  sink (whether file, stderr, or a custom sink).
- `denyx-mcp` tool results — already protected because they consist of
  the `outcome.printed` lines.

The runtime checks known transformations and some split outputs. Custom
encodings and side channels remain possible. Strict flow settings impose
additional limits after local-only reads. See [the threat model](04-security-threat-model.md).

## The CLI crate

`crates/cli/src/main.rs` is a clap-based subcommand dispatcher:

- `denyx run [--policy PATH] [--audit-log PATH] [--task-id ID] [--yes]
  <script>` — load policy, run script, exit with a typed exit code:
  - `0` ok
  - `1` Starlark eval error
  - `2` policy violation at runtime
  - `3` pre-execution verifier rejection
  - `4` confirm hook denied
  - `5` I/O or configuration error
  - `6` runtime limit
- `denyx init --lang <LANG> [--output PATH] [--force]` — emit a starter
  policy. See [06-policy-file.md](06-policy-file.md#the-denyx-init-generator).
- `denyx policy validate <PATH>` — parse + resolve inheritance + run
  the load-time guards (including the self-writable check) without
  running any script. Exits 0 on OK; non-zero with a clear error
  otherwise. Useful as a CI lint step.
- `denyx policy show <PATH>` — print a human-readable summary of
  the resolved policy: derived capabilities, every populated rule
  section, declared tools (with routing hints), runtime caps,
  confirm-gated capabilities. Useful for "what is my agent
  actually allowed to do?".

Without `--config` or `--policy`, standalone `denyx run` falls back to
`secure-defaults`. For profiles, start with [onboarding](onboarding.md).

## The MCP crate

The [stdio server](../crates/mcp/src/main.rs) provides `denyx_run` and
individual tool wrappers. Query `tools/list` for the running configuration.
An explicit legacy `--policy` takes precedence over `DENYX_POLICY_URL`.
Profile and managed launches have [different source rules](11-denyx-for-teams.md#select-a-policy-source).

## Layout

The workspace also includes the [local executor](../crates/local-mcp/),
[WASI interpreter](../crates/interpreter/) and [embedded runtime](../crates/runtime-starlark/).
Unit tests live alongside Rust code. Integration tests live in crate
`tests/` directories and [scripts](../scripts/).
