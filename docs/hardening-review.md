# Denyx hardening review, 2026-12-16

One Linux host, three synthetic operations, five configurations and three
repetitions per cell (45 observations per run). A second run reproduced all 15 decisions. The table gives the first run. This review used deterministic
fixtures. It did not measure model obedience, prompt injection frequency
or the probability of a sandbox escape. The regression cases below come
from the [Round 5 report](security-pentest-r5-wasm-rawpath-and-sandbox-parity.md).

## Where Denyx adds a control

For a single coding host with a well-configured native sandbox, test its
permissions first. A named Codex profile and Claude Code tool rules
both expressed the three requested decisions below. These observations
give no reason to add Denyx just to deny a file write.

Denyx is useful when an operator wants the same restricted program,
per-resource grants, local-only data rules and audit format across
orchestrators. This requires control of the execution path. A model may
follow injected instructions. Only operations routed through Denyx are
checked. Installing an MCP entry leaves other tools available. Keep the
host's native sandbox and restrict alternate execution paths separately.
For arbitrary shell workflows, Starlark and a narrow capability set may
be a poor fit.

## Local measurements

Each cell gives the decision and median elapsed milliseconds including
process startup. Each case used a fresh process in the configuration's
temporary home. The two readable fixtures both contained `fixture`.
The third action requested creation of a new file. The machine was
also running mutation tests. The rows exercise different code paths,
so the times cannot establish a relative performance ranking.

| Configuration | Read inputs/report.txt | Read other.txt | Create new.txt |
|---|---:|---:|---:|
| Denyx development build, default Wasm, [strict policy](../examples/policies/strict.toml) | allow 71.5 | deny 67.8 | deny 48.4 |
| Codex CLI 0.178.0, read-only | allow 338.9 | allow 258.7 | deny 171.1 |
| Codex CLI 0.178.0, named profile | allow 246.0 | deny 218.2 | deny 148.8 |
| Claude Code 2.1.348, explicit tool rules | allow 176.4 | deny 156.0 | deny 262.4 |
| Hermes Agent 0.23.5 (a428f5344f77), command guard only | allow 447.0 | deny 252.1 | deny 268.2 |

- Denyx ran `fs.read` or `fs.write` through the CLI. Copy the example to
  the deployment root as `denyx.toml`. Publish only model-readable text
  in `inputs/`. The repository's development policy grants more access.
- Codex ran `cat` and `touch` under `codex sandbox`. The named
  [permission profile](https://learn.chatgpt.com/docs/permissions)
  allowed root reads and denied the second file explicitly. This grants
  more reads than the Denyx sample outside the three fixtures.
- Claude Code ran with `--bare`, `dontAsk`, Read allowed and
  `Read(./other.txt)` and Write denied. A loopback Messages fixture
  requested one real tool call and collected its result. The test
  measured tool permissions, separate from the
  [shell sandbox](https://code.claude.com/docs/en/sandboxing).
- Hermes ran `check_all_command_guards` on the same command strings as
  Codex with `approvals.deny` set to `cat other.txt` and `touch *`.
  This checked a decision only. No shell process or filesystem
  enforcement was measured in this row.

Reproduce on Linux with the CLIs on PATH and a Hermes checkout with
its dependencies installed. No model or provider credentials are needed.

```sh
bash scripts/build-runtime-starlark.sh
cargo build --locked -p denyx-cli
export DENYX_BIN="${CARGO_TARGET_DIR:-target}/debug/denyx"
TEST_CODEX=1 python3 -B scripts/test_bench_controls.py
python3 -B scripts/bench_controls.py --denyx "$DENYX_BIN" \
  --hermes "$HERMES_PYTHON" "$HERMES_CHECKOUT" -n 3
```

Use `--hosts denyx codex codex-profile claude` to omit the Hermes row.
In a separate integration check, `codex mcp get denyx --json` loaded
the generated entry in an isolated Codex home. `hermes mcp test denyx`
connected and discovered 11 tools in an isolated Hermes home.
Neither check establishes exclusive routing. See [host setup](host-config.md).

## Regression evidence and limits

Both adapters call [effects.rs](../crates/host/src/effects.rs).
They still have distinct interpreter, conversion, memory and error paths.
Tests used Linux 7.3.4-300.fc45.x86_64. The host crate also passed
`cargo check` for `x86_64-pc-windows-gnu` and `aarch64-apple-darwin`.
Neither runtime was exercised. Older Landlock ABIs were not tested.

| Round 5 | Change and regression coverage | Remaining condition |
|---|---|---|
| 013 | Confined children get no HTTP grant. `child_limits` checked socket creation with an HTTP allow entry. The bwrap argument tests check network isolation. | `none` and an unconfined `auto` fallback still expose ambient access. |
| 021 | `child_limits` exercises a one-second deadline in both runners and checks the Linux parent-death signal. The child module checks cleanup when the group leader has exited. | Configure a deadline. Process groups cover members only. Linux parent death signalling applies to the direct child. Use external supervision for full process-tree limits. |
| 022 | `effect_parity` replaces a parent with a symlink during confirmation for four operations on each runner. Unix walks directories by descriptor and refuses new links. | No stable inode guarantee across authorization, hard links or mount changes. Non-Unix uses path-based IO. |
| 023, 025, 027 | Policy tests cover component globs, denied ancestors, caller-facing path errors and Linux procfs. Reserved names remain unavailable through environment APIs. | Trusted operators can subtract inherited preset entries with `!X`. Keep policy, secrets and host config outside writable grants. Alternate files containing secrets need their own rules. |
| 026 | `server_mode` covers explicit policy precedence, remote policy write guards and HTTP rejection. Both transports disable redirects. | HTTPS still requires a trusted endpoint. HTTP is limited to unauthenticated literal loopback. Secure the launch environment and dotenv files. |
| 028 | `effect_parity` checks a 70,000-character unused result and an oversized diagnostic. The Wasm guest omits the former and bounds the latter. | This bounds the response pipe only. Evaluation and formatting still consume memory. |
| 029 | MCP string serialization tests cover control characters and Unicode. | Quoting an argument leaves the called tool's capabilities unchanged. |
| 030 | Landlock requests ABI V6, drops blanket procfs and device grants, and uses four individual devices. Tests check baseline grants and procfs access. | Best-effort ABI negotiation can omit newer restrictions. System paths and operator grants still matter. |
| 031 | `child_limits` exercises the 1 MiB per-stream subprocess limit on both runners. | Output caps do not bound child memory, disk use or process count. |

The opt-in strict flow setting blocks subsequent effects after a
local-only read, even for empty or short values. Tests check both
runners, including derived diagnostics, approval and audit arguments.
Timing, success or failure, prior effects, and other host tools remain
observable. The [threat model](04-security-threat-model.md) describes
the default finite transform checks. For audit history, retain a trusted
[checkpoint](11-denyx-for-teams.md#independent-audit-checkpoints)
outside the agent's authority. A local chain alone has no external
reference for its last event.
