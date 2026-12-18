# Denyx

**Denyx helps teams control what AI agents can do and audit the tools they use.** Whether developers use coding assistants or agents run in automated workflows, you can apply your existing access rules and investigate what happened when something goes wrong.

Denyx works with **Codex, Claude Code, OpenCode, Hermes, OpenClaude**
and other agents that can call its tools. You can also run scripts through
Denyx directly. [Coverage depends on how you connect each agent](docs/agent-workflows.md#reading-a-combined-trail).

Consider two agents working on the same release. The reviewer needs the
private test report. The writer only needs public material. With Denyx,
you can give each agent different access, even within the same automated job.

![The reviewer can read the test report. The documentation writer can read public files only, so the same report is denied.](assets/job-permissions.svg)

**You can also start with auditing alone.** The [Claude Code integration](docs/onboarding.md)
can record requests without changing permissions. Across agents, Denyx
checks and records the operations they run through its tools.

[Evaluate Denyx for your team](#what-to-test-in-a-pilot) · [Try it locally](#quickstart) · [Security limits](#security-and-project-status)

## When something goes wrong

Imagine a draft includes information from a private report. Did the assistant
ask to read that file? Was the request denied? Did a read actually succeed?

- **On a developer’s computer**, the Claude Code connection records
  requests and Denyx’s decisions. You can see that a session requested
  a file read, edit or command. The default record omits filenames and
  command text. It cannot confirm which file was opened or whether the
  command ran.
- **When Denyx runs the work**, it can link a tool call to the individual
  operations inside it and their results. For example, a file read can
  succeed even if a later attempt to send data fails. Looking only at the
  final error would hide that first step.

[See what each record contains](docs/agent-workflows.md#reading-a-combined-trail).
Denyx only sees work routed through it. A gap in the record cannot establish
that nothing happened.

## Apply your existing rules to automated work

If your process requires a person to approve publication, keep the publishing
credentials with the approved release step. A developer can translate the
file access rules into a Denyx policy for each agent. The team keeps its
existing approval process. Denyx does not interpret a company handbook or
certify compliance.

[Try both roles locally](docs/agent-workflows.md#try-both-roles-locally).
For ongoing enforcement, the software starting the job must select the
right identity and prevent agents from using other routes to the files.

## What to test in a pilot

1. **Start on one computer.** [Run the same task under two policies](docs/agent-workflows.md#try-both-roles-locally)
   and check that only the reviewer can read the report. No account or central service is required.
2. **Check the connection.** Ask your agent to read a harmless file through
   Denyx. Confirm the request appears in the log and check whether the
   agent can reach the same file through other tools.
3. **Decide whether you need shared oversight.** Teams can send records
   to one place and distribute common rules independently. Compare the
   rule version and decision for each agent before rolling out a change.

**What’s included.** This public project includes the local tools and
[specifications for connecting a service](docs/server-protocol.md).
Central reporting needs a compatible receiver. Centrally assigned agent
permissions need a managed service and a protected worker. The reference
service and dashboard are private and are not included in this repository.

## Quickstart

For **any agent**, [try the local runtime](docs/08-quickstart.md) to see how
Denyx checks each file read. For **audit only**, follow the example below.

### Record a request, preview a rule, then enforce it

This example uses the three modes of the Claude Code hook. It simulates a
request without starting Claude Code, opening a private file or changing
your assistant’s settings.

![The Claude Code hook can record the request, flag a rule violation without blocking it, or ask Claude Code to block it.](assets/request-modes.svg)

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

## What developers can check

Denyx ships a command-line tool and a server for the Model Context Protocol
(MCP), which lets AI assistants call tools. The Claude Code hook sees requests
before execution. The Denyx runtime can also execute a script and check
the operations inside it.

### One tool call, two decisions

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

## Connecting your team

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

## Security and project status

[![CI](https://github.com/Spin42/denyx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Spin42/denyx/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Spin42/denyx/branch/main/graph/badge.svg)](https://codecov.io/gh/Spin42/denyx)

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
