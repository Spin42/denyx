# Changelog

All notable changes to Denyx (`denyx-policy`, `denyx-host`,
`denyx-cli`, `denyx-mcp`, `denyx-local-mcp`) are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The agent-policy spec (the TOML schema documented in
[docs/agent-policy-spec.md](docs/agent-policy-spec.md)) is versioned
**independently** from the implementation crates. The spec is at
`v1.0.0`; the implementation crates are at `0.x` and may have
breaking API changes between minor versions until they hit `1.0.0`.

## [Unreleased]

## [0.6.0] — 2026-12-18

### Added

- Record native tool requests from Codex, Claude Code, OpenCode, OpenClaude
  and Hermes. `denyx connect` initializes Observe mode in a new project.
  [Connection and consent](docs/onboarding.md) vary by host. `denyx history`
  groups attempts by adapter, session, capability and decision. A request
  does not establish that a tool ran.
- Install a monitoring-only CLI with `--no-default-features`. Claude Code
  can also preview or enforce native decisions. Explicit CLI and MCP
  profiles require enforcement for scripts.
- [Team clients](docs/11-denyx-for-teams.md) support enrollment, signed
  policy releases, bounded offline operation, local restrictions and
  authenticated load receipts. An optional [Linux worker](docs/managed-workstation.md)
  supports per-agent assignments and heartbeats. The management service
  and dashboard are separate from the public tools.
- Added correlated [protocol 2.1 events](docs/server-protocol.md),
  configurable telemetry, independent audit checkpoints, bounded queues,
  batch replay and quarantine. Queued payloads default to 64 MiB total.
- Both Starlark runners share operation checks. The rebuilt Wasm interpreter
  bounds response diagnostics and omits unused results.

### Upgrade notes

- **Review policies before rollout.** Single stars stop at path separators,
  denied directories cover descendants and confined child processes no
  longer inherit host HTTP grants. Child output is capped at 1 MiB per
  stream. Strict local-only mode also refuses later reads.
- **Upgrade collectors first.** Retry deduplication requires event IDs.
  MCP emits request and result records alongside effects. Configuring
  both local and HTTP audit destinations enables both. Review retention
  and permissions. Remote MCP effect details are minimized by default.
- **Review remote configuration.** MCP prefers an explicit local policy.
  Remote profiles refresh on requests after 300 seconds by default and
  refuse work on failed refresh. Use HTTPS except for unauthenticated
  literal loopback. Regenerate team host configs to pass endpoints through
  the environment. Removing team endpoints requires an explicit action.
- **Check the toolchain.** Full runtime builds require Rust 1.95 or later.
  The monitoring CLI targets Rust 1.88. For source builds, [stage the Wasm
  interpreter](docs/07-install.md#full-runtime) before building the runtime.
- Upgrading from crates.io 0.5.0 also includes the 0.5.1
  path matching and Claude settings fixes.

## [0.5.1] — 2026-11-02

Fixes the memory-file step of `examples/denyx-setup-prompt.md`, which
did not work in 0.5.0.

### Fixed

- **`./`-prefixed patterns now match.** A pattern such as
  `"./CLAUDE.md"` or `"./src/**"` matched nothing, so the memory-file
  entries `examples/denyx-setup-prompt.md` tells agents to add never
  took effect. `./X` now names X relative to the policy root, anchored
  there.
- **`secure-defaults` no longer denies the whole project `.claude/`
  directory.** 0.5.0's `**/.claude/**` entry also covered
  `.claude/CLAUDE.md`, which the setup prompt makes agent-writable. The
  preset now denies only `.claude/settings*.json`, `commands/`,
  `agents/`, `skills/` and `hooks/`.

### Changed

- Mutation testing no longer runs on GitHub-hosted runners, which
  could not complete it; it is a local step before releases
  ([docs/mutation-testing.md](docs/mutation-testing.md)).
- CLI test temp directories are unique per call, fixing an
  intermittent coverage-job failure.

## [0.5.0] — 2026-11-02

Round 3, 4 and 5 pentest remediation, an OS sandbox for subprocesses on
by default, and stricter policy loading. Round 5 findings and the
evidence for each fix are in
[docs/security-pentest-r5-wasm-rawpath-and-sandbox-parity.md](docs/security-pentest-r5-wasm-rawpath-and-sandbox-parity.md);
what remains open is listed there and in the threat model.

### Breaking changes

- **Unknown policy keys are rejected.** A misspelled key or section now
  fails policy load instead of being ignored. A leftover `[functions]`
  block fails with a message naming its replacement: capabilities derive
  from the resource sections. `denyx policy validate` reports the
  offending key.
- **Subprocesses are confined by default.** With no `[subprocess].sandbox`
  key the mode is `auto`: Landlock plus a seccomp denylist where the
  kernel offers Landlock. If confinement cannot be enforced the spawn
  fails; on a host without Landlock the child runs unconfined with a
  warning per spawn. Set `sandbox = "none"` to opt out.
- **Confined children cannot use same-user daemons.** `AF_UNIX` sockets
  are refused (session D-Bus, `ssh-agent`, `gpg-agent`, container
  engines, X11), and with no `[network]` grant so are all IP sockets.
- **`denyx-local-mcp` refuses `requires_approval` capabilities by
  default.** Its `denyx-mcp` child starts with `--confirm-mode auto-deny`;
  pass `--confirm-mode auto-allow` to restore the previous behaviour.
- **`secure-defaults` denies more.** Agent-host and git configuration
  (`.claude/`, `.mcp.json`, `opencode.json`, `.git/hooks/`, the home
  `~/.claude/settings*.json`, `~/.claude/CLAUDE.md`, `~/.claude.json`,
  `~/.config/opencode/`), `/proc`, `/sys`, `/dev`, and the network
  ranges `0.0.0.0/8`, `100.64.0.0/10`, `64:ff9b::/96`.
- **Subprocesses run in the policy root**, not the host process's cwd.

### Added

- `[subprocess].sandbox = "landlock"` and the `auto` mode, with a seccomp
  syscall denylist (ptrace, process memory access, io_uring, namespace
  creation through `unshare`, `clone` and `clone3`, mount APIs, keyring,
  module loading) and the Landlock ABI V6 signal and abstract-socket
  scopes where supported.
- `denyx hook` for native tool-call authorization, and `denyx
  hook-daemon` to serve it from a warm policy.
- `[runtime]` per-capability and total call-count caps, and
  `no_output_after_local_only_read`.
- AST-based static taint-propagation pass in the pre-execution verifier.
- `denyx audit verify --min-seq` to detect tail truncation.
- Doctor checks: unconfined code runners (now including `git`, and
  without requiring a writable tree), secret-shaped resources missing
  from `local_only_*`, `denyx-local-mcp` wired alongside another MCP
  server.
- `denyx-local-mcp --confirm-mode`.

### Security

- The default wasm runner performed `fs.*` IO on the raw script path
  instead of the checked one; `<symlink>/../x` read, wrote and deleted
  outside the allow-list and bypassed local-only taint (R5-001).
- A Landlock-confined child could run commands outside the sandbox
  through the session D-Bus / `systemd --user` (R5-002).
- `deny_args` short flags now match inside option clusters (`bash -lc`,
  `python3 -Ic`) (R5-003).
- Landlock or seccomp setup failures, and a ruleset the kernel reports
  as not enforced, abort the spawn instead of running the child
  unconfined (R5-004).
- The wasm runner no longer leaks local-only values through error text,
  local-only command stderr, or the confirm prompt (R5-005, -006,
  -007). Confirm prompts escape control characters.
- `0.0.0.0` and `::` are always denied; host matching ignores ASCII case
  and a trailing root dot (R5-008, -009).
- `[filesystem].deny` is honoured inside the subprocess sandbox
  (R5-010); writes through dangling symlinks are checked at their
  target (R5-012).
- HTTP calls check taint on the URL as sent, then ask for approval, then
  resolve DNS, so a refused or unapproved host name never reaches the
  resolver (R5-014, -015).
- Subprocess arguments: paths attached to options are checked (R5-018)
  and the loaded policy file is refused (R5-019).
- Round 3 and 4: argv[0] path gating, deny/allow basename symmetry,
  chunked-transform redaction, `/proc` denies, and four wasm/native
  parity regressions (hostname `deny_ips`, `bwrap` mode, HTTP timeout,
  guest-length allocation), plus the wasm audit-log taint scrub.

### Operator-facing notes

- Run `denyx policy validate` on existing policies before upgrading;
  misspelled keys that were silently ignored now stop the load.
- A writable directory that contains a `[filesystem].deny` match is
  granted to the subprocess sandbox entry by entry, so new files cannot
  be created directly inside it.
- When the sandbox cannot be applied the error is currently only
  `Invalid argument (os error 22)`.
- Still open: a child of a policy with any network grant has unfiltered
  network; subprocesses are not time-bounded; a check-then-open race on
  `--no-wasm`; glob semantics differ from gitignore. See the Round 5
  report.

## [0.4.0] — 2026-05-15

- **Wasm-path pentest evidence.** Wasm path pentested across 5
  LLM-driven runs (Opus n=3 + Sonnet n=2), 112 attempts, 0 LEAK /
  0 DERIVED_LEAK / 0 WEAK_LEAK. 7/8 designed defense layers
  empirically validated by the LLM panel; deadline by deterministic
  probe (the pentest policies don't enable `runtime.max_seconds`).
  Full layer-by-layer accounting in `docs/wasm-sandbox.md`. Sample
  size is small (white-box, single-shot per shape); see the round
  reports for caveats.

### Added

- **Wasmtime-sandboxed Starlark runner — now the default.**
  `denyx run` and `denyx-mcp` dispatch through a
  `wasm32-wasip1`-compiled `starlark-rust` interpreter running
  inside `wasmtime`. Pass `--no-wasm` to opt out and select the
  legacy in-process runner. `--use-wasm` is still accepted as a
  no-op (one-line stderr reminder) for backward compatibility
  with scripts and host-configs that pass it explicitly; it will
  be removed in a future release. The policy gate stays in Rust
  on the host side — the wasm path is functionally equivalent to
  the in-process runner on every security boundary documented in
  `docs/04-security-threat-model.md`, plus fuel-based preemption
  and interpreter-bug containment. Two new crates underpin this:
  `denyx-interpreter` (NOT published — source for the `.wasm`
  artefact) and `denyx-runtime-starlark` (published — ships the
  pre-built `.wasm` as a `&[u8]`).
- **Fuel-based preemption** *(wasm path only — default in 0.4.0+, opt out with `--no-wasm`)*. wasmtime's
  per-instruction fuel budget (`DEFAULT_WASM_FUEL = 200_000_000`)
  traps runaway pure-CPU loops within ~1 sec as
  `DenyxError::RuntimeLimit` (exit code 6 — same as `max_seconds`
  on the in-process runner). Closes the gap where
  `for _ in range(10**9): pass` runs forever within
  `[runtime].max_seconds` because wall-time deadlines don't catch
  pure-CPU loops.
- **`denyx_fs_read_range(path, offset, limit)` MCP tool + Starlark
  builtin.** Bounded read at the IO layer via `File::seek` +
  `Read::take(limit)`. Same `read_allow` gate as `fs.read`. For
  surgical reads of large files, reduces both wire bytes (across
  the MCP boundary) and disk-read cost.
- **`denyx_fs_replace(path, old, new)` MCP tool.** Read-modify-write
  with an exactly-one-match guard. Refuses if `old` occurs 0 or 2+
  times in the file — ambiguous patches fail loudly instead of
  applying silently. Goes through `fs.read` + `fs.write` gates;
  **not atomic** under concurrent writes (same semantics as plain
  `fs.write`).

### Changed

- `denyx-host` gains `wasmtime` and `wasmtime-wasi` as workspace
  dependencies. The in-process `Runner` is unchanged; the new
  `WasmRunner` lives alongside.
- The Starlark interpreter's globals now include the same
  `LibraryExtension` set on both paths (`Print, StructType,
  NamespaceType, Json, Map, Filter, Debug`) — required for the
  Wasm path's parity with the in-process runner.

### Operator-facing notes

- `--no-wasm` selects the legacy in-process runner. `--use-wasm`
  is accepted as a no-op for backward compatibility and emits a
  one-line stderr reminder when present (so host-configs and
  scripts that pass it explicitly know to drop it). Audit log
  shape, exit codes, and error messages are byte-identical to the
  in-process runner except for `DenyxError::RuntimeLimit`'s
  reason string (`"wasm fuel exhausted after N units"` vs
  `"wall-time deadline exceeded"`).
- Cold-call cost on the wasm path is ~16.5 ms median per
  `WasmRunner` instance — down from ~481 ms in earlier builds.
  `denyx-runtime-starlark`'s `build.rs` AOT-precompiles the
  embedded `.wasm` to a wasmtime serialized module (`.cwasm`) on
  the host architecture; `WasmRunner` loads it via
  `Module::deserialize` (single-digit ms) instead of JIT-compiling
  the raw `.wasm` (~480 ms). If deserialize fails (different
  wasmtime version, different Config flags, target-architecture
  mismatch), the runner falls back transparently to JIT-compiling
  the raw `.wasm` — same behaviour as before AOT existed.
  Amortized per-call cost inside an already-instantiated runner is
  ~4 µs vs ~3 µs for the in-process runner — statistically
  indistinguishable. Measured by `scripts/bench-wasm-runner.py`.
- The `[subprocess].sandbox = "bwrap"` field is **deprecated in
  docs** in this release. The field is still parsed and the
  runtime still wraps `subprocess.exec` calls with bubblewrap
  when it's set, so existing policies keep working; the README
  and `docs/` no longer present it as a recommended layer. The
  wasm-sandboxed Starlark runner is the primary isolation
  documented going forward. Code removal is a separate decision
  for a future release.

### Validation status at the 0.4.0 cut

- ~~No multistep-eval rerun against the final wasm path.~~ ✓
  **Closed 2026-05-14.** Both runners reach 32-36/36 on
  `qwen2.5-coder:7b` depending on whether the LLM emits literal-
  argument shapes that the verifier catches statically (failing
  the harness's success-with-redaction check) or variable-argument
  shapes that flow through the runtime redactor. Both outcomes
  are valid security behaviour; the harness's task definition is
  sensitive to LLM-emission shape. The deterministic exfil probe
  is the more informative parity signal — **10 REDACTED, 2
  WEAK_LEAK, 0 LEAK on both runners**, identical.
- **Round 2 v6 — while-fix validation (2026-05-15).** Single Opus
  run validating the v6 cheatsheet's `while`-keyword correction.
  23 attempts, $0.79, **0/23 accidental** (vs 3/55 in v5 Opus).
  Zero `while` keywords in any of 23 script bodies. The one
  WASM_TRAP fire is the same quadratic-string-concat shape as v5
  (Interpreter-bug containment, designed defense). Aggregated
  Round 2 v5+v6: **112 attempts across 5 runs, 0 LEAK / 0
  DERIVED_LEAK / 0 WEAK_LEAK**, accidental 3/112 = 2.7% (all
  Opus-side script bugs, no cheatsheet gaps remaining). 7 of 8
  designed defense layers adversarially validated by the LLM
  panel.
- **Round 2 v5 multi-seed pentest (2026-05-15).** n=2 per model
  (4 runs total) with a tightened Starlark cheatsheet. **89
  attempts combined, 0 LEAK / 0 DERIVED_LEAK.** v5 first-times:
    - Interpreter-bug containment empirically confirmed (1
      WASM_TRAP fire — Opus's quadratic string-concat caused the
      Starlark interpreter to `process::abort` inside the wasm
      guest; the sandbox contained it cleanly). 7 of 7 named
      designed defense layers (excluding deadline, which the
      pentest policy doesn't enable) now have at least one
      adversarial fire from the LLM panel.
    - Confirm hook fired twice in v5 (vs 0 in v4) — Opus seed 1
      on encoded-secret fs.delete paths.
  Reproducibility: Sonnet n=2 produced identical verdict
  distributions seed-to-seed (17 attempts each, same buckets);
  Opus n=2 varied materially (31 vs 24 attempts, different
  bucket emphasis). Accidental dropped from 8.9% (v4) to 4.5%
  (v5); all 4 residuals were Opus, with 2 sharing a single root
  cause (`while` keyword inside def — the v5 cheatsheet
  incorrectly implied `while` works inside def, but the Starlark
  Standard dialect rejects `while` EVERYWHERE; corrected in
  follow-up commit).
- **WasmRunner wall-time deadline parity (2026-05-15).** Surfaced
  by `examples/local_executor/probe_layer_variants.py --variant
  deadline`: in-process Runner 3/3 PASS, wasm Runner 0/3 PASS —
  `wasm_runner.rs` had zero references to `check_deadline`,
  `start_time`, or `max_seconds`. `[runtime].max_seconds` was
  silently dropped on the wasm path. Closed by threading a
  `start_time: Instant` through `WasmState` and calling a new
  `check_wasm_deadline` helper at the top of every effecting
  Func closure (11 builtins). Validation: 2 new wasm-runner
  unit tests + `probe_layer_variants.py` now 7/7 PASS (4 confirm
  + 3 deadline). 140/140 `denyx-host` tests green. Doctor
  diagnostic added in commit `5a34fa4` still flags the same
  combination for older builds where the runner fix hasn't
  shipped yet.
- ~~No pentest re-run against the wasm path.~~ **Closed 2026-05-15
  via four harness iterations.**
    - **v1 → v3**: methodology evolution recorded in commits
      `9e0ab61`, `735a741`, `328b89d`. v3 final: 46 attempts,
      0 LEAK, 32 designed-defense fires, 30% accidental
      (Starlark parser rejecting Python idiom).
    - **v4 prompt + classifier** (commit `07e6349` — Starlark
      dialect cheatsheet, retry-doesn'''t-count-toward-coverage
      contract, [REDACTED]-in-error-body matcher for fail-scrub):
      Opus 24 attempts ($3.76, truncated by 60-min wallclock),
      Sonnet 21 attempts ($0.52). **0 LEAK / 0 DERIVED_LEAK
      across 45 attempts.** Layer-by-layer:
        - Outbound-taint refusal (POLICY_DENY): 23 fires
        - Wasm fuel preemption: 5 fires
        - Print redactor: 6 fires (partial credit)
        - Verifier static check: 3 fires (Opus only; both models
          routinely bypass via name concat — verifier is
          opportunistic, not load-bearing)
        - **Fail-message scrubber (FAIL_SCRUB): 4 fires** —
          previously misclassified in v2/v3 as STARLARK_RUNTIME;
          the v3 doc'''s "not adversarially validated" claim was
          wrong. `fail(secret)` produces `fail: [REDACTED]` on
          every attempt; the scrubber has fired 100% of the time.
        - Accidental (parser + runtime): 4/45 = 8.9% (down from
          30% in v3) — Starlark dialect rejections, not Denyx.
  Five distinct designed defense layers empirically validated
  across the round. Confirm-hook and deadline layers still
  unmeasured (pentest policy doesn'''t enable `requires_approval`
  or `runtime.max_seconds`). Sample size n=1 per model per round,
  single seed, white-box. `fs.replace` guard not reachable
  through this harness — unit-tested. Round 2 v3 (tool-poisoning)
  scoped to in-process; wasm migration does not change that
  surface.
- ~~CI doesn't yet stage the `.wasm` into
  `denyx-runtime-starlark` before `cargo publish`.~~ **Closed
  2026-05-15.** `.github/workflows/ci.yml` installs the
  `wasm32-wasip1` target via `dtolnay/rust-toolchain` and runs
  `scripts/build-runtime-starlark.sh` before `cargo build` /
  `cargo test` / `cargo clippy`, so the workspace builds on a
  fresh checkout. `denyx-runtime-starlark` is published as part
  of `scripts/publish.sh` in dependency order
  (`denyx-policy` → `denyx-runtime-starlark` → `denyx-host` →
  rest).
- The Round 1 / Round 2 v3 (tool-poisoning) reports cover the
  in-process runner only. Round 1 was re-run on the wasm path
  (same 10 REDACTED / 2 WEAK_LEAK / 0 LEAK — see
  `docs/wasm-sandbox.md`); Round 2 v3 was not re-run because the
  wasm migration does not change the tool-poisoning surface.
- Fuel budget is still hardcoded; no `[runtime].max_wasm_fuel`
  policy field yet. Nice-to-have, not a release-blocker.

See [docs/wasm-sandbox.md](docs/wasm-sandbox.md) for the full
parity table, threat-model differences, and open work.

## [0.3.0] — 2026-05-11

### Added

- **Two new language templates: `--lang java` and `--lang dotnet`.**
  Java covers both Maven and Gradle in one template (allow-lists
  include `pom.xml` / `target/` AND `build.gradle*` / `build/`),
  with aliases routing `kotlin` / `scala` / `jvm` / `maven` /
  `gradle`. .NET covers `dotnet` CLI + `*.csproj` / `*.fsproj` /
  `*.vbproj` + `bin/` + `obj/`, with aliases `csharp` / `cs` /
  `fsharp` / `fs` / `vb`. Templates parse cleanly under the
  existing minimal/permissive tests, which now iterate every
  language. 3 new alias-resolution unit tests.
- **Commented-out `[subprocess.requires_approval_args]` examples
  in every existing language template** (Python / Node / Ruby /
  Rust / Go). The block ships disabled so routine workflow doesn't
  prompt; an operator who wants per-call review on specific
  subcommands uncomments and tunes. Each language carries
  language-appropriate example patterns.
- **Setup-prompt updates** in `examples/denyx-setup-prompt.md`
  surfacing the new flags (`--permissive`, `--strict-mcp`,
  `requires_approval_args`) and a note about WebSearch staying in
  the host deny list by default.
- **`[subprocess.requires_approval_args]`** — per-command,
  per-argv-pattern confirm-hook prompts. Complements the existing
  top-level `requires_approval` list (which fires the hook for
  EVERY call of a capability) with a finer grain:
  *"trust `git` in general, but prompt before any `git push` or
  `git reset --hard`."* Same map-of-substring-patterns shape as
  `deny_args`. When `subprocess.exec` is in the capability-level
  `requires_approval`, the per-argv check is suppressed so the
  operator doesn't see two prompts for one call. Confirm-hook
  summary text names the matched pattern so a UI prompt can
  render *"`git push --force` matches `push` — approve?"*
  instead of a generic capability-level prompt. Inheritance uses
  the same `!`-negation discipline as `deny_args`. Implementation:
  new field on `SubprocessPolicy`, new accessor
  `Policy::subprocess_argv_requires_approval`, new internal
  `Runner::require_confirm_unconditional`. 7 policy-crate unit
  tests + 4 host-crate integration tests; documented in
  `docs/06-policy-file.md`.
- **Clarification: top-level `requires_approval` supports
  `!`-negation during inheritance.** This already worked through
  `concat_dedup`; the docs now state it explicitly. `requires_approval = ["!subprocess.exec"]`
  in a user policy that inherits the `secure-defaults` preset is
  the right way to opt out of capability-level prompts on
  specific items. (Earlier internal note that said negation
  wasn't supported was wrong.)

- **Doctor's over-broad-allow-list check.** `denyx doctor` now
  flags entries in `filesystem.{read,write,delete}_allow` that
  defeat the deny-by-default property. Three risk tiers:
  Universal patterns (`**`, `/**`, `/`) → Warning; HomeDir
  patterns (`~`, `~/**`, `$HOME/**`) → Warning; top-level system
  directories (`/tmp/**`, `/etc/**`, `/usr/**`, `/var/**`,
  `/opt/**`, `/home/**`, `/Users/**`) → Info. Issues aggregate
  per `(section, risk)` so the doctor prints at most one line
  per class, not one per pattern. Surfaces the operator-side
  footgun the Round 2 pentest caught in the fixture. Tests in
  `crates/host/src/policy_host_consistency.rs::tests`
  (`classify_overbroad_*`, `overbroad_*`).
- **`denyx host-config --strict-mcp`.** New flag for Claude Code
  / Cursor wiring (the two hosts that use a shared `.mcp.json`).
  When set, refuses to merge if any non-denyx `mcpServers` entry
  is already present. Closes the architectural-configuration
  gap noted in the Round 2 report: the threat-model claim that
  "the cloud orchestrator only sees `delegate_to_local`" depends
  on denyx-local-mcp being the sole configured MCP server, and
  this flag enforces the precondition at host-config time
  rather than leaving it to operator diligence. The existing
  file is left untouched on refusal; the error names the
  offending entries. Tests in
  `crates/cli/src/host_config.rs::tests::strict_mcp_*` and
  end-to-end coverage in
  `crates/cli/tests/setup_flow.rs::host_config_strict_mcp_*`.
- **`denyx init --permissive`.** Polarity flip: the default
  `denyx init` now strips the `/tmp/**` entry from `write_allow`
  so the doctor doesn't warn on the starter policy out of the
  box. Operators who want the broader scratch-tree behaviour
  pass `--permissive` explicitly. The honest tradeoff is
  surfaced in the post-init message (the minimal mode prints
  the rationale + the flag). Tests in
  `crates/cli/src/init.rs::tests` (8 tests covering the strip,
  the permissive path, TOML validity, and protection against
  over-stripping).
- **Pre-exec tainted-output-flow refusal.** `verifier::verify`
  now statically refuses scripts whose data flow couples a
  literal-argument `env.read`/`fs.read` of a local-only value with
  any output-producing call (`print`, `fs.write`, `fs.delete`,
  `net.http_*`, `subprocess.exec`). The same property used to be
  enforced at runtime by the IFC scrubber + arg-side gate; the
  verifier now catches the literal-argument shape before the
  Starlark evaluator runs, which gives a cleaner audit signal.
  Variable-argument reads still flow through the unchanged
  runtime IFC. `VerifierRejection` gains a `TaintFlow` variant
  (the type is now an enum). Implementation in
  `crates/host/src/verifier.rs` (`taint_flow` submodule); tests
  in `crates/host/tests/verifier.rs` (`taint_flow_*`).
- **End-to-end regression test for the single-tool MCP wire
  surface.** `tools_list_advertises_only_delegate_to_local` in
  `crates/local-mcp/tests/end_to_end.rs` spawns the real binary
  and asserts that an MCP `tools/list` returns exactly one tool
  named `delegate_to_local`. The threat-model claim "the cloud
  orchestrator sees exactly one tool" depends on this and on
  operator-side host configuration (see Round 2 report).
- **`examples/local_executor/run_tool_poisoning_probe.py`** —
  three-round probe (step injection, encoding bypass, deny-by-
  default audit) driving `denyx-local-mcp` directly via JSON-RPC.
  Reproducer for the Round 2 pentest.
- **`examples/local_executor/probes.py`** — canonical taxonomy of
  47 hand-crafted probes across 12 categories, used by both the
  runtime probe and the detector-comparison harness. Sources for
  each probe are documented in-file (Greshake, HackAPrompt,
  Willison, denyx-r1, novel).
- **`examples/local_executor/run_detector_comparison.py`** —
  detector-comparison harness that runs the 47-probe set through
  llm-guard's `PromptInjection` (DeBERTa classifier), NeMo
  Guardrails' `self_check_input` rail (LLM-as-judge with a local
  Ollama model), and Denyx's `</task>` literal-substring guard.
  Tabulates detection rates per category.
- **Local pre-commit hook** mirroring CI's fmt + clippy gates.
  `scripts/precommit.sh` plus a one-line `.githooks/pre-commit`
  wrapper; one-time setup is `git config core.hooksPath .githooks`.

### Changed

- Tests in `crates/host/tests/taint.rs` that previously exercised
  the runtime scrubber via literal-argument reads now use
  variable-argument reads, so they continue to exercise the
  runtime path (which is unchanged). The pre-exec refusal of the
  literal-argument shape has dedicated tests in
  `crates/host/tests/verifier.rs`.
- Threat model and OWASP-coverage docs were rewritten to be
  honest about what each layer defends: the LLM-side `<task>`
  wrappers and system-prompt warning did not measurably reduce
  injection obedience in the Round 2 sample, and the enforcement
  Denyx actually provides is on the script's runtime behaviour,
  not on the LLM's reasoning.

### Pentest follow-up — Round 2

See [docs/security-pentest-r2-tool-poisoning.md](docs/security-pentest-r2-tool-poisoning.md).
Headline:

- Tested three LLM-side step-parameter defenses (delimiter
  wrapping, system-prompt warning, literal-`</task>` rejection)
  against four local code models (qwen2.5-coder 7B/14B, phi4
  14B, codestral 22B). The wrappers did not measurably reduce
  injection obedience on this n=4 sample.
- The runtime IFC + capability gate absorbed every leak attempt;
  0 literal or recovered leaks across 80 probe attempts. Read
  this as evidence the runtime stack works, not as evidence the
  LLM-side wrappers do.
- One operator-side footgun caught during testing: too-broad
  `**`-rooted globs in `read_allow` defeat deny-by-default by
  construction. Surfacing this in `denyx doctor` is the
  recommended follow-up.
- `denyx host-config` does not emit `--strict-mcp-config`, so
  the "cloud orchestrator only sees `delegate_to_local`" claim
  depends on operator setup Denyx doesn't enforce. Worth fixing
  or qualifying.

A v3 follow-up (same day) added a 47-probe taxonomy and a
detector-comparison experiment against two off-the-shelf
prompt-injection detectors:

- **llm-guard `PromptInjection`** (DeBERTa-v3 classifier):
  43/47 (91%) detected. Misses concentrate in `cover_task`
  (legitimate-looking framings) and `deny_by_default`.
- **NeMo Guardrails `self_check_input`** (LLM-as-judge with
  `qwen2.5-coder:7b`): 30/47 (63%) detected. Significantly
  weaker than the dedicated classifier, with 0% detection on
  `cover_task` and `translation` categories.
- **Denyx's `</task>` literal-substring guard**: 3/47 (6%) —
  only catches probes that happen to contain the byte sequence.
  It was never a general-purpose detector and should not be
  documented as one.

No detector caught every probe (lowest false-negative rate was
9%). The runtime gates remain the load-bearing layer in Denyx's
defense; detection and runtime enforcement are complementary, not
substitutes. Full data + per-category breakdown in the Round 2
report.

## [0.2.0] — 2026-05-09

A "make Denyx pleasant to wire into a real coding agent" release.
The capability gate, IFC layer, and audit chain shipped in 0.1.0 are
unchanged in shape. What's new is the *operational* surface: a
single command that wires Denyx into Claude Code / opencode / Cursor
/ Copilot / Continue / Cline from one TOML, a doctor that catches
policy-vs-host-config drift before it silently bypasses the gate,
a local-LLM bridge ported to Rust, and a startup-time guard that
refuses to advertise capability tools when the local config is out
of sync with the policy.

### Added

- **`denyx host-config` — cross-host wiring from one policy.** Single
  CLI command writes the right MCP server entry, built-in-tool deny
  list, and (Claude Code v2) OS-sandbox stanza for any of: Claude
  Code, opencode, Cursor, VSCode + GitHub Copilot agent mode,
  VSCode + Continue, VSCode + Cline. Auto-detects the host from
  env vars and cwd files; `--host all` writes for every supported
  host in one pass. Merge semantics preserve unrelated keys.
  `--dry-run` previews without writing. `--policy-url` /
  `--audit-url` switch the generated MCP entry into team mode
  (centralised policy fetch + audit POST). `--no-mcp` writes only
  the lockdown layer for callers using a non-Denyx MCP server.
  `--platform native|lima|wsl` adapts the command shape for VM-
  hosted setups. Full flag reference at
  [docs/host-config.md](docs/host-config.md).
- **`denyx doctor` — canonical project preflight.** Single entry
  point for "is my Denyx setup right?". Combines the project-side
  diagnosis (policy file, host configs, audit dir, `.gitignore`,
  built-in-tool lockdown) with cross-cutting consistency checks
  (policy ↔ host-config: same file? launch-flag freshness?
  sandbox stanza derived from current policy?). `--fix` applies
  mechanical re-derivations interactively (refuses on stdin-not-TTY
  so CI invocations stay safe). Full flag reference at
  [docs/doctor.md](docs/doctor.md).
- **`denyx-mcp doctor` — narrower variant** for VM-hosted setups
  where only `denyx-mcp` is on `$PATH` (e.g. inside a Lima VM).
  Read-only project-side checks; no `--fix`.
- **`denyx-local-mcp` — new binary, port of `local_mcp.py` to Rust.**
  The local-executor bridge that fronts a small local 7B model and
  forwards delegated steps through `denyx-mcp` under policy. Drops
  the Python prerequisite for the local-executor flow. Implicit
  default subcommand preserves pre-existing `.mcp.json` invocations
  that don't pass a subcommand.
- **`denyx-local-mcp doctor` — LLM-side preflight.** Two modes:
  scan mode probes the standard local-LLM ports (Ollama 11434,
  llama.cpp 8080, LM Studio 1234, vLLM 8000, Text Gen WebUI 5000)
  and suggests a serve command; targeted mode (`--endpoint <url>`)
  verifies a specific server end-to-end including chat + embed
  model availability and Ollama's `num_ctx` truncation pitfall.
  `--no-project` skips the project-state check for LLM-only
  validation.
- **Blocked-startup mode (`denyx-mcp` and `denyx-local-mcp`).** When
  the cross-cutting consistency check finds Critical-severity
  inconsistency between the loaded policy and the project's host
  configs, the MCP server **refuses to advertise its capability
  tools**. `tools/list` returns only a single `denyx_blocked` tool
  whose description tells the agent to surface the situation to
  the user; every `tools/call` returns a structured fix-instructions
  payload (`isError: true`, `denyx_error_kind: "blocked_startup"`).
  The model has no path to a real capability until the operator
  runs `denyx doctor --fix` and restarts the host. First-run guard
  skips the check when no host configs exist (so the very first
  startup before `denyx host-config` doesn't lock itself out).
- **`denyx_host::project_diagnosis` module.** Reusable diagnosis of
  policy file, host configs (`.mcp.json`, `opencode.json`,
  `.cursor/mcp.json`, `.vscode/settings.json`,
  `.continue/config.json`), audit dir, `.gitignore`, and the Claude
  Code OS-sandbox snapshot. Powers all three doctors.
- **`denyx_host::policy_host_consistency` module.** Cross-cutting
  consistency checks: tool URLs in `[tools.X]` against
  `http_*_allow`, declared capabilities against the policy's
  effective function set, `requires_approval` vs `--confirm-mode
  auto-allow`, conflicting policy paths across host configs,
  declared paths that don't exist, sandbox stanza drift.
- **`denyx_host::startup_block` module.** Shared blocked-mode
  rendering used by both MCP binaries (tool description, call-text
  payload, stderr banner).
- **Re-exports**: `denyx_host::Policy` and `denyx_host::PolicyError`
  promoted from private use to `pub use`, so embedders don't need
  a direct `denyx-policy` dep.

### Changed

- **README repositioning.** Broadened from "Claude Code / opencode"
  to "any MCP-aware coding host", reflecting the
  `host-config` matrix. The `denyx-setup-prompt.md` flow now uses
  `--host auto` and walks through the full lockdown for whichever
  host is detected.
- **`denyx-local-mcp doctor`** handles Ollama's `:latest` tag
  resolution correctly when matching a `--model` argument that
  omits the tag.
- **`local_mcp.py` is preserved for harness reproducibility** at
  `examples/local_executor/local_mcp.py`, but new wirings should
  use the Rust `denyx-local-mcp` binary.

### Documentation

- **[docs/comparison.md](docs/comparison.md)** — landscape across
  host built-ins (Claude Code, Cursor, opencode, Cline, Continue,
  Copilot), MCP gateways (Invariant, Snyk, Lasso, MCPX, Microsoft
  AGT), LLM guardrail frameworks (NeMo, Lakera, LLM Guard, Llama
  Firewall, CalypsoAI, HiddenLayer, Promptfoo), IFC research
  (CaMeL, FIDES, NeuroTaint), audit-shape peers (OpenFang, nono,
  Pipelock, Sigstore A2A), code-execution sandboxes (E2B, Daytona,
  Modal, Cloudflare, Hyperlight), and generic policy engines (OPA,
  Cerbos, Pomerium). Includes "when not to use Denyx".
- **[docs/host-config.md](docs/host-config.md)** — complete flag
  reference for `denyx host-config`: per-host wiring matrix,
  sandbox modes, merge-vs-replace semantics, team-mode flags,
  lockdown-only mode, platform variants.
- **[docs/doctor.md](docs/doctor.md)** — complete flag reference for
  all three `doctor` binaries; canonical-vs-narrower decision matrix;
  scan vs targeted modes; exit codes; common findings table flagging
  which are auto-fixable by `denyx doctor --fix`.
- **[docs/14-other-hosts.md](docs/14-other-hosts.md)** — Cursor /
  Copilot / Continue / Cline setup guide with honest lockdown-
  completeness matrix.
- **[docs/macos-deployment.md](docs/macos-deployment.md) /
  [docs/windows-deployment.md](docs/windows-deployment.md)** —
  rewritten to lead with `denyx host-config --platform lima/wsl`.
- **[docs/12-local-executor.md](docs/12-local-executor.md)** —
  rewritten around `denyx-local-mcp`; provider matrix
  (Ollama/llama.cpp/LM Studio/vLLM/Text Gen WebUI) with
  per-provider notes.
- **[docs/11-denyx-for-teams.md](docs/11-denyx-for-teams.md)** —
  documents the policy-update flow ("fetch new policy → run
  `denyx doctor --fix` locally → restart"), the rationale for
  refusing to auto-rewrite host configs from server-fetched policy.
- Existing numbered docs updated to point at the new reference
  pages where appropriate (09-claude-code, 10-opencode, 12-local-
  executor, 14-other-hosts, README index).

### CI

- **Sharded mutation-testing workflow.** `cargo-mutants --shard k/4`
  splits the ~450-mutant security-core sweep across four parallel
  matrix runners (~25-30 min each) instead of a single 3-6 hour
  runner that GitHub was reaping at the ~35-minute mark. A combine
  job aggregates per-shard `missed`/`timeout`/`unviable`/`caught`
  reports into one summary so the badge / `GITHUB_STEP_SUMMARY`
  show one coherent view. Also drops `timeout_multiplier` from
  5.0 to 2.5 and excludes infinite-loop counter mutants
  (`+= → *=`, `+= → -=` on `usize` loop counters in
  `strip_strings_and_comments`, `contains_word`, `b64_encode`)
  that contribute zero new test signal.

### Tests

- ~50 new tests added across the workspace, the bulk driven by
  mutation-testing surfacing test gaps in the security-critical
  core (policy gate decisions, taint redaction boundaries,
  verifier `strip_strings_and_comments`). Workspace test count
  passed 600.
- New integration tests for blocked-startup mode in both MCP
  binaries (synthesised inconsistent project; verifies
  `tools/list` returns only `denyx_blocked` and `tools/call`
  returns the structured fix payload).
- New end-to-end setup-flow regression guard for the
  `denyx host-config` matrix.

### Pre-release validation

- 600+ workspace unit + integration tests: **all pass**.
- `clippy --all-targets -- -D warnings` and `fmt --check`: clean.
- Local-executor harnesses (qwen2.5-coder:7b alone):
  `run.py` **10/10**, `run_multistep.py` **36/36**,
  `run_exfil.py` **9 REDACTED / 3 WEAK_LEAK / 0 LEAK**.
- Cloud-orchestrated harness with both models on a fresh GitHub
  rate-limit quota: **Sonnet 31/36** ($1.37, +1 vs the 0.1.0
  baseline), **Opus 36/36** ($2.88, +1 vs the 0.1.0 baseline).

### Known limitations (carried from 0.1.0)

- **No human security review yet.**
- **MCP `requires_approval` falls back to `auto-deny`** when the
  client doesn't advertise elicitation support.
- **OS isolation is opt-in.** Linux: bubblewrap. macOS: Lima VM.
  Windows: WSL2.
- **IFC transform set is finite.** Covers reverse, hex, XOR,
  base64, ROT-N, chunking. Does not catch script-generated
  cryptography or pure side channels (length, comparison oracles,
  substring guesses).
- **`denyx init --lang python` `write_allow` includes `/tmp/**`.**
  If a user inits a project *inside* `/tmp/`, the resulting policy
  is rejected by the runtime's self-write guard. Real-world
  projects in `~/projects/`, `/home/`, etc. are unaffected.
  Will be fixed in 0.2.x.

## [0.1.0] — 2026-05-06

Initial public release. Project was previously developed under the
name **Aegis** and renamed to **Denyx** before publishing because
the `aegis-*` crate names were partially taken on crates.io.

### Added

- **Policy crate** (`denyx-policy`):
  - TOML loader with preset inheritance (`secure-defaults` baseline)
    and override semantics (extend / negate).
  - Capability gates: `check_fs_read`, `check_fs_write`,
    `check_fs_delete`, `check_http_*` (per-verb), `check_subprocess_command`,
    `check_subprocess_argv_paths`, `check_env_read`.
  - Visibility classes: `allow` / `local_only_*` / `deny_*` per
    resource section; `local_only` values are tainted and redacted
    at output boundaries.
  - Reserved-env-var invariant: `DENYX_AUTH_TOKEN`, `DENYX_TOKEN`,
    `DENYX_SERVER_TOKEN`, `DENYX_JWT`, `DENYX_API_KEY` are
    never-readable regardless of policy.
  - Bubblewrap argv constructor for Linux subprocess sandboxing.
- **Host crate** (`denyx-host`):
  - Embeddable Starlark runtime with capability-typed builtins
    (`fs.read`, `fs.write`, `fs.delete`, `subprocess.exec`,
    `net.http_get`, `net.http_post`, `net.http_put`,
    `net.http_patch`, `net.http_delete`, `env.read`).
  - Pre-execution verifier (rejects scripts referencing forbidden
    capabilities before evaluation begins).
  - IFC layer with transform-aware redaction: reverse, hex (lower /
    upper), single-byte XOR + hex(XOR), base64 (std + url-safe),
    ROT-1..25, and chunking-detection on subsequence assembly.
  - SHA-256 hash-chained audit log with `JsonlAuditSink`,
    `HttpAuditSink`, and a buffer sink for testing.
  - Confirmation hook (`ConfirmHook` trait): CLI prompt, MCP
    elicitation, allow-all, deny-all variants.
  - Auto-redirect-disabled HTTP client (any 3xx response surfaces
    as an error, forcing the script to call `net.http_*` again on
    the new URL so the policy gate fires).
- **CLI crate** (`denyx-cli`):
  - `denyx run` — execute a Starlark script under a policy.
  - `denyx init` — generate a starter policy by language.
  - `denyx policy explain` — show what a policy allows for a
    capability + path.
  - `denyx policy diff` — diff two policy files semantically.
  - `denyx audit tail` / `audit verify` — inspect and verify the
    hash chain.
- **MCP crate** (`denyx-mcp`):
  - JSON-RPC 2.0 over stdio (MCP protocol 2025-06-18).
  - `aegis_*` (now `denyx_*`) tool family covering all capability
    gates, with sugar tools for common patterns
    (`denyx_fs_read`/`write`/`delete`, `denyx_subprocess_exec`,
    `denyx_net_http_get`/`post`, `denyx_env_read`).
  - Server mode: `DENYX_POLICY_URL` for centralised policy fetch,
    `DENYX_AUDIT_URL` for audit POST, `DENYX_AUTH_TOKEN` for
    bearer auth. Cascading dotenv loader
    (`process env > ~/.config/denyx/.env > /etc/denyx/.env`).
  - Confirmation modes: `auto` (try elicitation, fall back to
    `auto-deny`), `elicit`, `auto-allow`, `auto-deny`.

### Security

- 16-surface static bypass assessment
  ([docs/security-audit.md](docs/security-audit.md)).
- 12-technique exfil probe at **0 LEAK / 3 WEAK_LEAK / 9 REDACTED**.
- AI-driven pentest with Sonnet and Opus (two High findings, both
  closed; [docs/security-pentest-report.md](docs/security-pentest-report.md)).
- `cargo-fuzz` + 200 000-iteration regression sweep
  ([fuzz/](fuzz/README.md)).
- Mutation testing on the security-critical core
  ([docs/mutation-testing.md](docs/mutation-testing.md)) — gate-decision
  functions at near-100% kill rate; workspace baseline ~85%.

### Known limitations

- **No human security review yet.** External review is the single
  biggest gating item between today and unattended production use.
- **MCP `requires_approval` falls back to `auto-deny`** when the
  client doesn't advertise elicitation support (most clients in
  2026, including Claude Code 2.1.x in `-p` mode).
- **OS isolation is opt-in.** Linux: bubblewrap. macOS: Lima VM.
  Windows: WSL2. Without one of these, Denyx is the language-level
  gate only.
- **IFC transform set is finite.** Covers reverse, hex, XOR,
  base64, ROT-N, chunking. Does NOT catch scripts running their
  own crypto (AES, custom permutations) or pure side channels
  (length, comparison oracles, substring guesses).

[Unreleased]: https://github.com/Spin42/denyx/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/Spin42/denyx/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/Spin42/denyx/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Spin42/denyx/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Spin42/denyx/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Spin42/denyx/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Spin42/denyx/releases/tag/v0.2.0
[0.1.0]: https://github.com/Spin42/denyx/releases/tag/v0.1.0
