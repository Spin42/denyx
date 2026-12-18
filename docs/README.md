# Denyx Documentation

Start with [opt-in profiles, native observation and shared CLI/MCP policy](onboarding.md).

See the [2026-12-16 hardening review](hardening-review.md) for subsequent Round 5 changes, regression limits and local harness measurements.

Denyx is a **safe-by-design local tooling layer for agentic AI** — a
Rust runtime that runs agent code under a TOML-declared policy that
the operator (not the model) controls. It embeds Starlark (Python's
safe subset), exposes a small namespaced standard library (`fs.read`,
`net.http_get`, `subprocess.exec`, `env.read`), and enforces the
policy at every effecting call. Default-deny everywhere: what's not
in the policy file doesn't happen. Forbidden operations fail at the
*system* layer, not in the agent's prompt.

It ships as three things: a CLI binary (`denyx`), an embeddable Rust
crate (`denyx-host`), and an MCP server (`denyx-mcp`) that any agentic
host (Claude Code, opencode, Cursor, custom orchestrators) can wire in.

## How this directory is organised

Two kinds of docs, distinguishable at a glance from the filename:

- **Numbered (`NN-...md`)** — the **reading path**. Read 01 → 13 in
  order to understand Denyx end-to-end. Each one builds on the
  previous and the sequence is curated.
- **Lowercase reference (`name.md`)** — **looked up, not read in
  sequence**. Specifications, security writeups, deployment
  guides, historical artifacts. Use the table of contents below
  or the link from whatever numbered doc points to them.

The index below lists everything in both groups in one place.

## Reading path (numbered)

| #  | Doc                                                                | Purpose |
|----|--------------------------------------------------------------------|---------|
| 01 | [why-denyx](01-why-denyx.md)                                       | The problem statement and threat-model framing. Start here. |
| 02 | [from-sigil](02-from-sigil.md)                                     | The Sigil → Aegis → Denyx lineage. What was tried, what was learned, why Denyx looks the way it does. |
| 03 | [architecture](03-architecture.md)                                 | Capability typing, the three lines of defense, the crate layout. |
| 04 | [security-threat-model](04-security-threat-model.md)               | What Denyx claims to defend against, what it explicitly does *not* defend against, the trust boundaries. **The contract Denyx commits to enforce.** |
| 05 | [owasp-agentic-coverage](05-owasp-agentic-coverage.md)             | Empirical scoring against the OWASP Agentic Top 10, with concrete tests. 2 strong / 4 partial / 4 out of scope, no claim table. |
| 06 | [policy-file](06-policy-file.md)                                   | **The most important read.** Every section, every option, with worked examples. The `denyx init` generator and the local-only-reads feature. |
| 07 | [install](07-install.md)                                           | Prerequisites: Rust toolchain, Ollama (for the local-executor flow), Claude Code / opencode (for the orchestrated flow). |
| 08 | [quickstart](08-quickstart.md)                                     | A 5-minute walkthrough — generate a policy, run a script, watch the audit log. |
| 09 | [claude-code](09-claude-code.md)                                   | Wire `denyx-mcp` into Claude Code. Two integration shapes. |
| 10 | [opencode](10-opencode.md)                                         | Same for opencode. |
| 11 | [denyx-for-teams](11-denyx-for-teams.md)                           | The team-deployment shape: one policy + one audit trail across many developers, via a central server. Self-hosted demo, policy publication, search and queued delivery. |
| 12 | [local-executor](12-local-executor.md)                             | The full agentic stack: cloud orchestrator → local 7B executor → Denyx runtime. The architecture the eval harness measures. |
| 13 | [running-examples](13-running-examples.md)                         | Reproduction guide for the three eval harnesses (single-step, 36-task multi-step, Sonnet/Opus orchestrated). Read this to confirm the headline numbers on your own machine. |
| 14 | [other-hosts](14-other-hosts.md)                                   | Setup guide for VSCode (GitHub Copilot agent mode, Continue, Cline) and Cursor. **Not thoroughly tested** — MCP wiring should work universally; the host-side lockdown varies and is incomplete for some hosts. |

## Reference (lowercase)

| Doc                                                          | Purpose |
|--------------------------------------------------------------|---------|
| [comparison](comparison.md)                                  | How Denyx differs from host built-ins, MCP gateways, LLM guardrail frameworks, IFC research, and audit-shape peers. Read this when evaluating Denyx vs alternatives. |
| [host-config](host-config.md)                                | Full flag reference for `denyx host-config`. Per-host wiring matrix, sandbox modes, merge-vs-replace semantics, team-mode flags, lockdown-only mode. |
| [doctor](doctor.md)                                          | Full flag reference for `denyx-mcp doctor` and `denyx-local-mcp doctor`. Scan vs targeted modes, exit codes, common findings table. |
| [agent-policy-spec](agent-policy-spec.md)                    | Portable spec for the policy format, **v1.0.0**. Tool-agnostic — consumable by any agentic system. Use this if you're implementing the policy format in a non-Denyx runtime. |
| [server-protocol](server-protocol.md)                        | The HTTP wire spec a policy/audit server must implement, **v2**. Two endpoints, bearer auth, event IDs and replay semantics. Read after `11-denyx-for-teams`. |
| [claude-code-permission-tests](claude-code-permission-tests.md) | Empirical test recipe verifying that Claude Code's built-in tools respect the project-local deny list, and that v2 additions (`Agent`, `Task*`, `Cron*`, …) inherit permissions rather than create independent bypass paths. Re-run after Claude Code version bumps. |
| [security-audit](security-audit.md)                          | The 16-surface bypass-assessment writeup that triggered the recent security work. Findings + fixes + verified-safe surfaces. |
| [security-pentest-report](security-pentest-report.md)        | Round 1 (2026-05-06): AI-driven (Sonnet + Opus) penetration test against the local-only IFC layer. Findings categorised Critical/High/Medium/Low, mitigations, closure verification. |
| [security-pentest-r2-tool-poisoning](security-pentest-r2-tool-poisoning.md) | Round 2 (2026-05-11): step-parameter injection on `delegate_to_local`, encoding-bypass attempt, deny-by-default audit, and a v3 follow-up that expanded the probe set to 47 across 12 categories and compared detection rates against llm-guard and NeMo Guardrails. |
| [security-pentest-r3-argv0-and-chunking](security-pentest-r3-argv0-and-chunking.md) | Round 3 (2026-07-02): Sonnet 5 + Fable 5 white-box pentest. One Critical finding (`subprocess.exec` argv[0] basename-only matching → arbitrary code execution) and three High findings (chunk-a-transform, chunking-density dilution, deny/allow basename asymmetry), all remediated. Also added a new `denyx doctor` check for local-executor MCP isolation. |
| [security-pentest-r4-wasm-path-regressions](security-pentest-r4-wasm-path-regressions.md) | Round 4 (2026-07-03): Sonnet 5 structural review + independent Fable 5 pentest of the wasm sandbox (the default execution path since v0.4.0). Two High findings (hostname-based `deny_ips` unenforced, `sandbox = "bwrap"` unenforced) and two Medium findings (no HTTP timeout / blocking-I/O hang, guest-length host allocation before bounds-check), all remediated. |
| [security-pentest-r5-wasm-rawpath-and-sandbox-parity](security-pentest-r5-wasm-rawpath-and-sandbox-parity.md) | Round 5 (2026-11-02): Opus 4.8 orchestrating four white-box structural reviewers + an independent blind Fable 5.1 pentest, against local `main` plus the uncommitted `Auto`-sandbox WIP. Three Critical (wasm `fs.*` operates on the raw un-resolved path → read/write/delete + IFC escape; Landlock child escape via session D-Bus/`systemd --user`; repo `denyx.toml` `sandbox = "none"` → unconfined code), plus `Auto` fail-open and further wasm/native and policy-layer gaps. All Critical, 9 High (1 more partly) and 8 Medium remediated the same day; R5-021–023 and the Lows open. |
| [mutation-testing](mutation-testing.md)                      | How `cargo-mutants` runs against the security-critical core (policy gate, IFC, verifier). Triage workflow, schedule, honest limits. |
| [landlock-evaluation](landlock-evaluation.md)                | `[subprocess].sandbox = "landlock"`: a second, unprivileged OS-level sandbox backend for environments where bwrap's user-namespace requirement isn't available. What it does and doesn't provide vs. bwrap, real friction found while implementing it, verification against a real kernel. |
| [macos-deployment](macos-deployment.md)                      | Run `denyx-mcp` on macOS, native or inside a Lima VM. The native path is the recommended default in v0.4.0+; the VM shape is for operators who want Claude Code v2's OS-sandbox stanza exercised against a real Linux kernel or VM-level isolation around the host process. |
| [windows-deployment](windows-deployment.md)                  | Run `denyx-mcp` on Windows, native or inside WSL2. The native path is the recommended default in v0.4.0+; the WSL2 shape is for operators who want Claude Code v2's OS-sandbox stanza exercised against a real Linux kernel or VM-level isolation around the host process. |
| [conclusions](conclusions.md)                                | The Sigil retrospective notes Denyx was built from. Background reading for `02-from-sigil`. |
| [project-plan](project-plan.md)                              | Initial design plan, kept as a historical artifact. |

## Project layout

```
crates/
  policy/   — policy types, matchers, presets, inheritance
  host/     — Starlark embedding, capability builtins, audit, verifier
  cli/      — `denyx` binary (run + init subcommands)
  mcp/      — `denyx-mcp` MCP server (stdio JSON-RPC)
docs/       — this directory (numbered reading path + lowercase reference)
examples/
  policies/        — reference policies (FastAPI, Rails, ...)
  local_executor/  — evaluation harness + adversarial exfil probe + cloud-driven pentest harness
  macos/           — Lima VM template for the macOS deployment
```

## Reference docs

Lookups, not part of the reading path. Linked from the numbered docs above when they're relevant.

| Doc | What's in it |
|-----|--------------|
| [wasm-sandbox](wasm-sandbox.md) | The wasm runner: default in v0.4.0+, opt out with `--no-wasm`. Parity table vs the in-process runner, fuel-based preemption, threat-model deltas, and what's still pending validation. |
