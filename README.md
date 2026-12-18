# Denyx

[![CI](https://github.com/Spin42/denyx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Spin42/denyx/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Spin42/denyx/branch/main/graph/badge.svg)](https://codecov.io/gh/Spin42/denyx)

**Audit tool calls across agents. Choose which agents need a policy.**

Which agents asked to run shell commands today? Which policy let a
reviewer read the test results? Could a second agent in the same CI job
read them too?

Denyx is a Rust CLI and MCP server for auditing agent tool calls and
controlling access to files, commands, network destinations and environment
variables.

You can collect tool requests without adding permission rules, evaluate a
shared policy without enforcing it, or run agent code through a runtime
that checks each operation. Local use needs no account, dashboard or
model provider.

## What one job can tell you

Suppose a reviewer and a documentation agent run in the same pipeline.
The reviewer needs a test report. The documentation agent only needs public
source files. Giving both the job's permissions would also give them the
same access to the report.

In a [local HTTPS test](docs/managed-workstation.md#local-workflow-assessment),
the reviewer read a fixture and the documentation agent was denied the same
read under a different policy. A shell step outside the agent session still
wrote its result. The test covered five sessions, two approvals and 15 audit
records in a simulated workflow. It did not exercise a live CI provider.

**The supervisor determines what this separation means.** It must choose the
agent identity, protect credentials and prevent alternate access to the
workspace. An agent with an unrestricted shell on the runner can bypass
the worker. [Try both roles locally](docs/agent-workflows.md#try-both-roles-locally)
or [plan an automated job](docs/agent-workflows.md#automated-jobs).

## Choose what to record or control

| Goal | Use | What the record can tell you |
|---|---|---|
| Keep current permissions and audit requests | [Observe](docs/onboarding.md) with the Claude Code project hook | Which capabilities the host submitted, grouped by session. Execution remains unknown. |
| Review a proposed rule across projects | [Advisor and central reporting](docs/agent-workflows.md#shared-policy) | Which submitted requests would prompt or be denied under the loaded revision. |
| Veto a native tool request | [Protect](docs/onboarding.md#add-policy-evaluation-before-blocking) | The hook's decision. The host still controls execution. |
| Run scripts or expose tools to several MCP clients | [CLI or MCP runtime](docs/08-quickstart.md) | Recorded operations inside Denyx. MCP also correlates a tool request with its result. |
| Assign different access to agents in one job | [Managed Linux worker](docs/managed-workstation.md) | Which approved session and policy applied to work routed through that worker. |

## Start with an audit trail

From this checkout, install the lightweight CLI with a current Rust toolchain.
It omits the script runtime. Use the [full build](docs/07-install.md) if you
also need to run Starlark or serve MCP tools.

```sh
cargo install --locked --path crates/cli --no-default-features
```

In a trusted project on a POSIX host, run the following.

```sh
denyx init
denyx connect claude
denyx status
```

Restart Claude Code, check `/hooks` and ask it to read a harmless file.
Then run `denyx history`. A submitted read produces a row like this one.

```text
Session         Capability  Decision       Count
"9b9a8d05a7ec"  "fs.read"   "not_evaluated"  1
```

**You can stop here.** Observe returns a neutral response for a valid
request. The agent keeps its existing host permissions. The default record
omits the filename, arguments and output. A missing hook leaves gaps, and
configuration or log errors can interrupt a request. To remove the hook,
run `denyx disconnect claude` and restart the host.

Local events go to `.denyx/events.jsonl`. Verify the chain with
`denyx audit verify .denyx/events.jsonl`. A writer can truncate or replace
a local log. Keep [independent checkpoints](docs/11-denyx-for-teams.md#independent-audit-checkpoints)
or forward events to a separately controlled collector.

## Centralize reporting, policy, or both

Set `DENYX_AUDIT_URL` in the launcher environment and enable
`denyx feature enable reporting` to forward observations while keeping
local history. You can leave policy evaluation off indefinitely.

For shared rules, configure a policy source separately. Each client can
report the revision it loaded. Compare decisions by producer, session and
revision before enforcing a change. See [one request under three modes](docs/agent-workflows.md#one-request-under-three-modes). A policy receipt alone cannot establish
that an agent used the policy for every action.

The public repository includes the [client protocol](docs/server-protocol.md),
[schemas](protocol/) and deployment examples. The reference management
service and dashboard are private. See [running several agents](docs/agent-workflows.md)
for collector requirements, attribution and failure handling.

## Where Denyx makes a decision

A model can follow an instruction hidden in a file. Suppose it runs a script
that reads a manifest and uses its contents as the next filename.

```python
path = fs.read("inputs/report.txt")
print(fs.read(path))
```

The operator can allow `inputs/*.txt`. The first read succeeds. The runtime
checks the second path when the script actually uses it, even though the
model submitted only one script. Changing the manifest from
`inputs/results.txt` to `private.txt` changes the decision. [Run both cases](docs/08-quickstart.md).

This is where Denyx complements broader projects. A policy engine can decide
whether a caller may invoke a tool. An MCP gateway can control which servers
the caller can reach. Denyx supplies a particular tool implementation that
also checks the file, HTTP, environment and subprocess operations inside a
script. That visibility ends at the runtime boundary. A native hook sees
only what the host submits. [Compare the enforcement points](docs/comparison.md).

## Security and project status

Pre-1.0, largely AI-written, with no independent human security review
documented. Use disposable environments and low-value credentials while
evaluating it. Five automated [security assessments](docs/README.md#security-evidence)
found defects, including critical ones. Read the [threat model](docs/04-security-threat-model.md)
and [subsequent hardening notes](docs/hardening-review.md) before deployment.

- A broad grant remains broad when the model obeys an injected instruction.
  Local-only redaction covers specific transformations. It cannot stop every
  encoding or side channel.
- Wasm contains the Starlark interpreter. Child processes have a separate
  [sandbox policy](docs/06-policy-file.md#subprocess-is-a-privilege-boundary).
  The default can run a child unconfined when Landlock is unavailable.
- Other MCP servers, native tools and unreported sessions can escape both
  audit and enforcement. Test the actual host and launcher.

[Documentation index](docs/README.md) · [Design rationale](docs/01-why-denyx.md) ·
[Policy reference](docs/06-policy-file.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
