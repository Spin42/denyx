# Denyx

An AI agent cleaning up a project can delete a day’s work by mistake. If it happens in an overnight job, how do you find out what it tried to do? How do you stop it from happening again?

**Denyx lets you control what AI agents can do and audit the tools they ask to use.** For coding assistants and automated jobs, Denyx checks each action routed through its runtime and blocks it before execution if your policy doesn’t allow it.

[Quickstart](#quickstart) · [Team setup](#using-denyx-across-a-team) · [Documentation](docs/README.md)

## How it works in practice

Imagine the agent finds two files named `app.js`. One is a generated copy in the build folder. The other is your source code. The agent tries to delete both.

![With auditing alone, Denyx records a command request. With enforcement, Denyx checks each deletion, removes the build copy and protects the source file.](assets/how-it-works.svg)

**Audit only.** Your agent keeps its permissions. Before it uses a tool, it sends Denyx a request to record. If the agent uses a shell, the default log tells you it requested a command. It omits the command text and cannot tell you which files changed.

**Enforce a rule.** Allow deletion only inside the build folder. Route the cleanup through Denyx and disable other ways to delete files, including unrestricted shell access. Denyx deletes `build/app.js`, blocks the attempt to delete `src/app.js` and records both decisions. Blocking the second deletion doesn’t undo the first.

## Why Denyx uses Starlark

**The agent writes the steps. You control what those steps can do.** Starlark is a small, Python-like language that lets an agent combine several operations in one tool call. Denyx supplies the functions that let a script touch files, contact websites or start programs. That gives Denyx a place to check each operation before it runs.

### Which files can the script change?

Suppose the cleanup script reads a filename from `cleanup.txt`. You can’t tell which file it will try to delete by looking at the script alone.

![The Starlark script reads a path from cleanup.txt and calls fs.delete(path). Denyx checks the path outside the sandbox. It allows build/app.js and blocks src/app.js.](assets/starlark-control.svg)

In two local runs, we changed only the filename in `cleanup.txt`. Denyx deleted the build copy on the first run and blocked deletion of the source file on the second. The audit log recorded both reads and both deletion attempts.

### How can an agent use a token without seeing it?

Ask your agent, “Did the build pass?” The build service needs a token. The model only needs the answer.

![The model requests a build check. Denyx passes BUILD_TOKEN from the local environment to a trusted helper. The helper authenticates with the build service. Only “Build passed” returns to the model.](assets/starlark-local-only.svg)

Give Denyx the token separately from the agent. Mark `BUILD_TOKEN` as [local-only](docs/06-policy-file.md#using-a-token-in-a-local-helper) and designate a trusted build checker as a local-only command. Denyx passes the token to that helper through its environment. The script calls the helper by name, so the token stays out of the prompt, script and command arguments.

In a local test with a synthetic token, the helper authenticated to a mock service. The model-facing tool returned **“Build passed”**. An ordinary command received no token. The test used a network-enabled helper outside the Linux subprocess sandbox, which otherwise blocked the connection.

**Trust the helper with the token.** Limit its destination and keep it outside the agent’s control. A local-only variable is still readable by Starlark. Redaction catches known forms of a secret, but can miss fragments. [Strict output control](docs/06-policy-file.md#runtime) also blocks the status message after a local-only read.

### Where Denyx enforces the rules

Denyx [checks the script before execution](docs/03-architecture.md#script-execution). By default, Wasmtime then runs the Starlark interpreter inside a [WebAssembly sandbox](docs/wasm-sandbox.md). The policy stays outside, in the Denyx host. That’s where Denyx checks the actual filename when the script calls `fs.delete`. External programs run outside this sandbox and need [separate restrictions](docs/06-policy-file.md#subprocess-is-a-privilege-boundary).

Agents submit scripts through the `denyx_run` tool over the Model Context Protocol (MCP). Automated jobs can run a reviewed script directly with `denyx run`. Audit-only hooks don’t run Starlark.

### Let a local model write the script

A cloud agent preparing release notes needs the version number. Instead of giving it direct access to the project, you can give it one tool, `delegate_to_local`. The cloud agent describes the task, a model on your machine writes the Starlark script, and Denyx checks the file read against your policy.

![The cloud agent delegates a version check. A local model writes the script, Denyx allows the read, and the script, version 2.4.1 and diagnostics return to the cloud agent.](assets/local-delegation.svg)

**You choose where the code runs and what it can access.** The cloud agent still receives the generated script, result and diagnostics. Those can contain sensitive data. Limit what the script can read and disable other tools if every action must go through Denyx.

[Set up local delegation](docs/12-local-executor.md#using-it-in-your-own-project) with `denyx-local-mcp` and Ollama or another compatible local model server. The quickstart below works without a local model.

## What Denyx can do

You can audit native tool requests from **Codex, Claude Code, OpenCode, OpenClaude and Hermes**. Claude Code also supports [previewing and enforcing rules on native requests](docs/onboarding.md#add-policy-evaluation-before-blocking). For the controls below, have Denyx run the work.

- **Files and data.** Choose what each agent can read, write or delete and which environment variables it can see. After a script reads sensitive data marked local only, [strict mode](docs/06-policy-file.md#runtime) blocks further tool calls and printed output.
- **Websites and APIs.** Allow an agent to fetch issues without letting it post comments. Set permitted hosts separately for GET, POST, PUT, PATCH and DELETE.
- **Commands and approvals.** Restrict programs and arguments, [sandbox child processes](docs/06-policy-file.md#subprocess-is-a-privilege-boundary) and require [human approval](docs/06-policy-file.md#requires_approval) for selected actions where supported.
- **Runaway jobs.** Set deadlines and limit calls per script or action. For example, stop a retry loop after ten GET requests.
- **Team oversight.** Assign different permissions to agents in the same job, distribute signed policies and collect audit records centrally with a compatible service.

## Quickstart

Start with **audit only**. You’ll see a real tool request from your agent without changing its permissions. Use a trusted Git project with a harmless `README.md`, no existing Denyx setup and a coding agent you already use.

### 1. Install Denyx

Run this once in a POSIX shell with [Git and current Rust](docs/07-install.md).

```sh
cargo install --locked denyx-cli \
  --no-default-features \
  --git https://github.com/Spin42/denyx.git
```

### 2. Connect and launch your agent

Choose the agent you use. Run its two commands in order from the project root.

- **Codex** — `denyx connect codex` then `codex`
- **Claude Code** — `denyx connect claude` then `claude`
- **OpenCode** — `denyx connect opencode` then `opencode`
- **OpenClaude** — `denyx connect openclaude` then `openclaude`
- **Hermes** — `denyx connect hermes` then [launch with a separate home](docs/onboarding.md#hermes)

Review the project and the Denyx hook before trusting them. In Codex, open `/hooks` and approve the reviewed command if pending. Start a fresh session after changing trust.

### 3. Ask your agent to read a file

> Use a tool to read the first line of README.md and tell me what it says. Don’t change any files.

### 4. Check the audit trail

Exit your agent or open a second terminal in the same folder. Run this command to see the requests Denyx recorded.

```sh
denyx history
```

Look for your agent’s name and a count of at least one request. In our Codex test, the agent used a shell command, so the capability was `subprocess.exec`. A dedicated file reader appears as `fs.read`.

**`not_evaluated` means Denyx recorded the request without checking a policy.** If the log is empty, [check the connection](docs/onboarding.md#observe-a-native-session).

To stop recording, run `denyx disconnect codex` with your agent’s name and restart it. Keep the generated settings and history private.

## Try enforcement safely

The quickstart installed the monitoring CLI. To see Denyx block an operation, [install the full runtime](docs/07-install.md#full-runtime) and [try two file reads](docs/08-quickstart.md). No files need to be deleted.

```starlark
path = fs.read("inputs/report.txt")
print(fs.read(path))
```

The first file tells the script which file to read next. Denyx checks **each read as it happens**, even though the agent submitted one script. A policy allowing only `inputs/*.txt` lets the script read `inputs/results.txt` and blocks `private.txt`.

## Using Denyx across a team

1. **Test different roles locally.** [Run the same task under two policies](docs/agent-workflows.md#try-both-roles-locally). Let a reviewer read a private report while a writer works from public files.
2. **Control automated jobs.** Use a [trusted launcher](docs/managed-clients.md) to select each agent’s identity. Keep policies, logs and release credentials outside the agent’s control.
3. **Share rules and evidence.** [Distribute signed policies](docs/11-denyx-for-teams.md#sign-and-restrict-policy) or [collect events centrally](docs/agent-workflows.md#audit-only) independently. Delivery is best effort by default. [Queues](docs/11-denyx-for-teams.md#queued-delivery) help during outages.

Local use requires no service. Central features need a [compatible service](docs/server-protocol.md). The reference server and dashboard are private. A record of which policy applied and what it allowed can support a compliance review. It cannot prove regulatory compliance on its own.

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
