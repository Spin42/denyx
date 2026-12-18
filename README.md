# Denyx

You ask an AI agent to clean up old build files overnight. It finds two copies of `app.js`. One is a generated file you can recreate. The other is the source code your team spent the day writing. What happens if the agent tries to delete both?

**Denyx lets you set limits for each agent and audit its actions.** Allow the cleanup agent to delete files only inside the build folder. When Denyx runs the cleanup, it deletes the generated copy, blocks the attempt to delete the source code and records both decisions.

![Denyx deletes the generated file build/app.js and blocks deletion of the source file src/app.js.](assets/job-permissions.svg)

To enforce that rule, route deletions through Denyx and close other paths, such as an unrestricted shell. The audit trail helps you show whether the job followed your policy. It cannot prove regulatory compliance on its own.

[Try your agent](#quickstart) · [Test a policy](docs/08-quickstart.md) · [Evaluate a rollout](#what-to-test-in-a-pilot)

## What Denyx can do

**Audit agents without changing their permissions.** Record tool requests from Codex, Claude Code, OpenCode, OpenClaude and Hermes. See which session requested a file read, edit or command. A request alone cannot tell you whether the action succeeded. When Denyx runs the work, it can also record the [decision and outcome of each operation](docs/agent-workflows.md#reading-a-combined-trail), even inside a single tool call.

### Set limits for each agent or automated job

**Run multi-step tasks in a sandbox.** An agent can submit a short script in Starlark, a Python-like language. By default, Denyx runs the Starlark interpreter inside a [WebAssembly sandbox](docs/wasm-sandbox.md) using Wasmtime. The script must ask Denyx to access files, contact a service or launch a command.

Denyx checks [each operation](docs/06-policy-file.md#capabilities-are-derived-not-declared) against the agent’s policy as the script runs. In the cleanup example, one script can request both deletions. Permission to delete the first file gives it no permission to delete the second.

| What you control | Example rule |
|---|---|
| **Files** | Let a coding agent read the project, write tests and delete files only in the build folder. |
| **Websites and APIs** | Let a reviewer fetch issues but prevent it from posting comments. Choose allowed hosts separately for GET, POST, PUT, PATCH and DELETE. |
| **Commands** | Allow a test runner and restrict its arguments. External commands run outside the interpreter sandbox. On Linux, configure [Landlock or bubblewrap](docs/06-policy-file.md#subprocess-is-a-privilege-boundary) to restrict them separately. |
| **Environment variables** | Let a job read the build number while denying access to the deployment key variable. |
| **Sensitive data** | Mark data as local only. In [strict mode](docs/06-policy-file.md#runtime), block further tool calls and printed output after a script reads it. |
| **Runaway jobs** | Set deadlines for operations and cap calls per script or per action type. For example, stop a retry loop after ten GET requests. |

### Apply your team’s rules

- **Review before blocking.** With [Claude Code’s native hook](docs/onboarding.md#add-policy-evaluation-before-blocking), see what a proposed policy would deny before enforcing it. The other four native integrations support auditing only.
- **Require approval.** Pause selected operations, such as deleting a file or running a particular command, for [human review](docs/06-policy-file.md#requires_approval) where the client supports it.
- **Manage policies centrally.** Distribute [signed policies](docs/11-denyx-for-teams.md#sign-and-restrict-policy) and assign different permissions to agents in the same workflow.
- **Review activity across agents.** Verify local audit logs, collect events centrally and [queue reports during outages](docs/11-denyx-for-teams.md#queued-delivery). Central features require a compatible service. The reference server and dashboard are private.

## Quickstart

See a tool request from your own coding agent. Use a trusted Git project with a harmless `README.md`, no existing Denyx setup, and an agent you already use. You’ll need a POSIX shell and [current Rust and Cargo](docs/07-install.md). Install the monitoring CLI once from GitHub.

```sh
cargo install --locked --git https://github.com/Spin42/denyx.git denyx-cli --no-default-features
```

**Connect and launch one agent** from the project root. For example, with Codex, run

```sh
denyx connect codex
codex
```

For another agent, use the matching pair instead.

| Agent | Connect | Launch |
|---|---|---|
| Claude Code | `denyx connect claude` | `claude` |
| OpenCode | `denyx connect opencode` | `opencode` |
| OpenClaude | `denyx connect openclaude` | `openclaude` |
| Hermes | `denyx connect hermes` | [Use a separate Hermes home](docs/onboarding.md#hermes) |

Review the project and hook before trusting them. **In Codex, open `/hooks` and approve the Denyx command** if pending. Start a fresh session after changing trust. Then give your agent a task.

> Use a tool to read the first line of README.md and tell me what it says. Don’t change any files.

Run `denyx history` in another terminal in the same folder, or after exiting the agent. Here’s one example from Codex.

```text
Adapter  Session  Capability  Decision  Count
"codex"  "15ecd358d070"  "subprocess.exec"  "not_evaluated"  1
```

Codex asked to run a shell command. A dedicated file reader shows up as `fs.read`. **`not_evaluated` means Denyx recorded the request without applying a policy.** It does not tell you whether the command succeeded. Session IDs and counts vary.

No entry? [Check the connection](docs/onboarding.md#observe-a-native-session). To stop recording, run `denyx disconnect codex` (substitute your agent) and restart it. Keep the generated settings and local history private.

**Want to see Denyx block something?** [Run the two-read example](docs/08-quickstart.md) with the full runtime. The first read succeeds and the second is denied. No agent or API key is needed.

## Apply your existing rules to automated work

Suppose your release process requires a human to approve publication. Let the reviewer read the test report and the writer draft release notes from public files. Keep publishing credentials with the approved release step so neither agent can publish on its own.

[Try both roles locally](docs/agent-workflows.md#try-both-roles-locally). In a shared deployment, a trusted launcher selects the agent’s identity and a compatible service can distribute centrally approved policies. Keep policies and credentials beyond the agent’s reach.

## When something goes wrong

The morning after the cleanup, someone asks whether the agent deleted any source code. What can you tell them?

- **With native auditing alone**, you might see that the agent requested a shell command. The default record omits the command and its result. You cannot tell which files it affected.
- **With the cleanup running through Denyx**, the two deletion attempts have separate records. You can see that the first deletion succeeded and the second was blocked, even if the job as a whole reported an error.

[See what each record contains](docs/agent-workflows.md#reading-a-combined-trail).
Denyx only sees work routed through it. A gap in the record cannot establish
that nothing happened.

## What to test in a pilot

1. **Start on one computer.** [Run the same task under two policies](docs/agent-workflows.md#try-both-roles-locally)
   and check that only the reviewer can read the report. No account or central service is required.
2. **Check the connection.** Ask your agent to read a harmless file. Confirm the request appears in the log and check whether the
   agent can reach the same file through other tools.
3. **Decide whether you need shared oversight.** Teams can send records
   to one place and distribute common rules independently. Compare the
   rule version and decision for each agent before rolling out a change.

**What’s included.** This public project includes the local tools and
[specifications for connecting a service](docs/server-protocol.md).
Central reporting needs a compatible receiver. Centrally assigned agent
permissions need a managed service and a protected worker. The reference
service and dashboard are private and are not included in this repository.

## What developers can check

Denyx ships a command-line tool and a server for the Model Context Protocol
(MCP), which lets AI assistants call tools. All five native connections support observation. Only the Claude Code hook also supports [previewing and enforcing rules](docs/onboarding.md#add-policy-evaluation-before-blocking) on native requests. The Denyx runtime can also execute a script and check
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
