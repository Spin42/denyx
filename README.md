# Denyx

[![CI](https://github.com/Spin42/denyx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Spin42/denyx/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Spin42/denyx/branch/main/graph/badge.svg)](https://codecov.io/gh/Spin42/denyx)

**Two agents, one CI job. Who gets to read the test report?**

The reviewer needs the results. The documentation agent only needs the
public API. Give both the runner’s credentials and either can reach the
same files. A green check at the end of the job tells you little about
which agent asked for what.

Denyx is a Rust CLI and MCP server that records agent tool requests and
checks operations against a policy you control. **Audit alone is a useful
place to stop.** Keep the agent’s existing permissions, see what a proposed
rule would block, or enforce different rules for each agent.

[Try it locally](#quickstart) · [Run multiple agents](docs/agent-workflows.md) · [Configure team policy](docs/11-denyx-for-teams.md) · [Read the security limits](#security-and-project-status)

## What changes when you use Denyx?

| What you need | What Denyx does | Where the evidence ends |
|---|---|---|
| Different access for agents in one job | A [managed worker](docs/managed-workstation.md#agent-sessions) checks the signed policy assigned to each runner and agent pair. | A trusted supervisor must choose the identity and prevent alternate access. |
| A record of what happened inside one tool call | The [MCP runtime](docs/08-quickstart.md) can link a request to individual file, network, command and environment operations and the final result. | Native tools and other MCP servers can bypass this route. |
| An audit trail without new permission rules | The [Claude Code hook](docs/onboarding.md) groups submitted requests by session, capability and decision. | A request to run a command tells you nothing about its exit status. |
| A policy rollout across projects | [Central reporting](docs/agent-workflows.md#shared-policy) lets you compare advisory decisions by producer and policy revision before enabling enforcement. | A policy receipt alone cannot establish that every action used that revision. |

## Quickstart

Send the same file request three times. Observe records it, Advisor shows
what the policy would do, and Protect refuses it. This local exercise needs
no model, account, running agent or central service.

From the root of this checkout on a POSIX host with current Rust and Cargo,
install the lightweight CLI. This installs a binary named `denyx`. If you
already use the [full runtime](docs/07-install.md#full-runtime) from this
checkout, skip the install.

```sh
cargo install --locked --path crates/cli --no-default-features
```

**1. Record a request.** Start in a fresh directory. This simulates a
Claude Code PreToolUse event. The hook processes the request without
opening `private.txt` or changing your host settings.

```sh
mkdir denyx-demo
cd denyx-demo
denyx init
printf '%s\n' '{"session_id":"demo","tool_name":"Read","tool_input":{"file_path":"private.txt"}}' > request.json
denyx hook --config denyx.config.toml < request.json
```

Expect `fs.read not_evaluated` and a neutral `{}` response. For a live
audit-only setup, run `denyx init` and `denyx connect claude` in a trusted
project, restart Claude Code, check `/hooks` and inspect `denyx history`.
[Onboarding](docs/onboarding.md) covers disconnecting and troubleshooting.

**2. Preview a rule.** In the demo directory, enable the starter policy.
It permits reads of `inputs/*.txt`. The requested file is outside that grant.

```sh
denyx feature enable policy
denyx hook --config denyx.config.toml < request.json
```

Expect `fs.read would_deny`. The hook still returns `{}`. The host keeps
its own permission checks.

**3. Enforce the rule.** Review `policy.toml`, then repeat the request.
The second command is expected to exit with code 2.

```sh
denyx profile switch protect
denyx hook --config denyx.config.toml < request.json
```

Inspect the three attempts and verify the local log.

```sh
denyx history
denyx audit verify .denyx/events.jsonl
```

```text
Session         Capability  Decision         Count
"2a97516c354b"  "fs.read"   "deny"           1
"2a97516c354b"  "fs.read"   "not_evaluated"  1
"2a97516c354b"  "fs.read"   "would_deny"     1
OK: 3 entries, chain valid (last seq = 3).
```

History groups decisions. It does not show chronological order. The
default hook record omits filenames, arguments and output. A missing hook
leaves gaps, and configuration or log errors can interrupt a request.
The demo created only local project files and installed no live hook.

## One tool call, two decisions

A model can follow an injected instruction. A gateway might see a single
request to run the following Starlark script. The second filename only
becomes known after the first read.

```starlark
path = fs.read("inputs/report.txt")
print(fs.read(path))
```

Denyx checks both reads as the script runs. With a grant for `inputs/*.txt`,
a manifest containing `inputs/results.txt` works. Change its contents to
`private.txt` and the second read fails. The audit trail can still show
the first read. [Run both cases](docs/08-quickstart.md).

A general policy engine can make decisions wherever an application calls
it. Denyx provides the runtime that performs these operations and checks
their arguments. [Compare approaches](docs/comparison.md).

## Shared policy and automated jobs

**Collect events from several agents.** Configure a compatible HTTPS
collector through `DENYX_AUDIT_URL` in the launcher environment and run
`denyx feature enable reporting`. You can leave policy evaluation off.
Use separate producer credentials for attribution. Delivery is best effort
by default. See [queues and retries](docs/11-denyx-for-teams.md#queued-delivery)
and [independent checkpoints](docs/11-denyx-for-teams.md#independent-audit-checkpoints)
for handling outages and detecting replacement of a local log.

**Give each agent its own scope.** In a [local HTTPS test](docs/managed-workstation.md#local-workflow-assessment),
a reviewer read a fixture and a documentation agent was denied the same
read in the same simulated job. A separate shell step wrote its result.
The test covered five sessions and two approvals. It did not run on a live
CI provider. [Try both roles locally](docs/agent-workflows.md#try-both-roles-locally).

Keep release credentials, policy and logs outside the agent’s control.
An agent with an unrestricted runner shell can skip the worker. The
[managed launcher](docs/managed-clients.md) documents specific Linux
setups for Codex, Hermes, OpenCode and OpenClaude.

This repository includes the [producer protocol](docs/server-protocol.md),
[schemas](protocol/) and deployment examples. The reference management
service and dashboard are private. Local use requires neither.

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
