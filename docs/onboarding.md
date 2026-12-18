# Adopt Denyx one feature at a time

Start in a project you trust. A model can follow injected instructions in
every mode. Which operations Denyx sees depends on how you connect it.

## Observe a native session

From the repository root, install the CLI without the Starlark interpreter
or Wasmtime. This build supports native hooks through Protect.

```sh
cargo install --locked --path crates/cli --no-default-features
```

In the project you want to monitor, run these commands on a POSIX host.

```sh
denyx init
denyx connect claude
denyx status
```

Initialization writes only `denyx.config.toml`. Connection adds a
[Claude Code PreToolUse hook](https://code.claude.com/docs/en/hooks)
to `.claude/settings.local.json`, preserving other entries. It records
absolute paths. Disconnect before moving the project or the executable.
Restart Claude Code, check `/hooks`, ask for a harmless file read, then run
`denyx history`. A submitted read should appear as `fs.read not_evaluated`.
History groups by a shortened session or task hash, capability and decision.

`denyx status --json` checks the configuration and the exact generated
hook entry. It cannot tell whether a live session loaded the hook. In a
local fixture, Claude Code with `--bare` skipped the project hook.
An empty history proves nothing about activity outside this channel.

## Add policy evaluation before blocking

```sh
denyx feature enable policy
# Review policy.toml, then repeat representative tasks in Claude Code.
denyx history
denyx profile switch protect
# Return to advice if the policy needs work.
denyx profile switch advisor
```

Enabling policy uses an existing `policy.toml` or creates a starter that
permits reading `inputs/*.txt`. Only put model-readable files there.
To start with a reviewed file in a fresh project, use
`denyx init --profile advisor --policy reviewed.toml`. The file must exist.
Policy paths resolve from the operator file's directory. Relative grants
use the policy's root. Check that root before sharing a file across projects.

| Preset | Native hook | Policy decision | Script execution with `--config` |
|---|---|---|---|
| Observe | Neutral | No evaluation | Refused |
| Advisor | Neutral | Records pass, would_deny or would_ask | Refused |
| Protect | Veto or ask, otherwise neutral | Enforced | Available with runtime |
| Strict | Disabled | Enforced with extra runtime requirements | Requires runtime |

Native calls that pass return an empty JSON object. The host still applies
its own permissions. Protect refuses unmapped tools and requests that
require runtime-only local data handling. A request to ask depends on the
host's approval UI. Malformed input, invalid configuration and errors opening
the local hook log can block a call even in Observe or Advisor.

Use `denyx feature enable NAME` and `denyx feature disable NAME` for
individual changes. Invalid combinations leave the operator file unchanged.
The mode label summarizes the flags. Inspect the flags for customized modes.

- `observe` enables the native adapter. Use `denyx disconnect claude` to
  remove the generated hook. Restart Claude Code after changing its settings.
- `policy` loads rules. `enforce` requires policy. Enable it directly for
  protection without approval prompts. With `approval` off, calls requiring
  confirmation are refused. The Protect and Strict presets enable prompts.
- `audit` writes local events. `reporting` sends events to an HTTP collector.
  New presets start with local audit only. Switching profiles keeps both
  destination settings and the policy path. Disabling audit retains old logs.
- `sandbox` and `privacy` require enforcement and a runtime-only profile.
  They impose additional policy requirements. Clearing them leaves the
  runtime's existing policy checks intact.

## Add team policy independently

[Enroll the client](11-denyx-for-teams.md#enroll-a-client) or set
`DENYX_POLICY_URL` in the host process environment. Run
`denyx policy source remote` to validate and select the remote document.
This enables policy evaluation without changing the enforcement flag.
For a fresh project use `denyx init --profile advisor --remote-policy`.
Switch back with `denyx policy source local` after reviewing the local
file. Remote selection never falls back to local rules on a failed fetch.

Use `denyx status --json` to inspect the source and revision loaded by the
CLI. MCP keeps a separate in-memory snapshot and refreshes on tool requests
after 300 seconds by default. Restart MCP to change the operator configuration.
The [team guide](11-denyx-for-teams.md) explains enrollment and delivery.
See [agent workflows](agent-workflows.md) for audit-only deployments.

## Use the same policy for scripts

Build the full binaries from the repository root, then use them in the project.
The commands below assume a reviewed script and policy. For a self-contained
example, start in a fresh directory with [the two-read walkthrough](08-quickstart.md).

```sh
rustup target add wasm32-wasip1
bash scripts/build-runtime-starlark.sh
cargo install --locked --path crates/cli
cargo install --locked --path crates/mcp
```

```sh
denyx disconnect claude
denyx profile switch strict
# Use a reviewed script, such as report.star from the quickstart.
denyx run --config denyx.config.toml report.star
# Or configure the MCP client to launch this command over stdio.
denyx-mcp --config denyx.config.toml
```

Use an absolute config path if the client's working directory varies.
Restart MCP after changes. Strict requires
`[runtime].no_output_after_local_only_read = true` and either no subprocess
grant or an explicit available Landlock or bubblewrap backend. A configured
run uses Wasm. CLI and MCP reject conflicting policy, audit, confirmation
and in-process runtime overrides. Existing `init --lang`, `--policy` and
legacy MCP environment configuration remain separate. Commands that run
scripts never discover a project operator file automatically.

**Disconnecting removes native coverage.** For an MCP-only session, separately
restrict native tools and other servers using the [host guide](host-config.md).
A hook checks submitted arguments. It cannot confine a native subprocess,
enumerate every file returned by a search, or track data across host calls.

## Event destinations and trust

The local file is `.denyx/events.jsonl`. History verifies the hash chain.
An operator who can rewrite the file can replace the chain or truncate its
tail. Keep independent checkpoints for continuity. Hook records describe
attempts only. Runtime records use the runtime's event status. Modular
events retain timing, step, capability, mode, source and a SHA-256 digest
of the session or task identifier when supplied. Guessable identifiers
can be recovered by comparison. Arguments, paths, output and raw tool
names are omitted from modular events. Host logs and diagnostics are separate.

To forward events, use enrollment or set `DENYX_AUDIT_URL` in the environment of the CLI
and host process, then run `denyx feature enable reporting`. Use HTTPS.
Only unauthenticated literal loopback accepts HTTP. Supply optional
`DENYX_AUTH_TOKEN` through the process environment. Explicit profiles
ignore legacy MCP dotenv files. To send only to
the collector, run `denyx feature disable audit`. To stop forwarding,
run `denyx feature disable reporting` and restart long-lived processes.

Use `denyx status --offline --json` to check local delivery health.
Delivery is best effort by default. Writes and requests can fail, and forwarding can
add latency. Use [queued delivery](11-denyx-for-teams.md#queued-delivery)
to retry after outages with a separate worker. Protect the binary, settings, operator file, policy, environment
and logs from edits by the agent and untrusted checkouts. Denyx checks
selected paths against policy grants. Other host access remains outside
those checks. See the [threat model](04-security-threat-model.md).
