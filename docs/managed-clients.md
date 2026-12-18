# Managed headless clients on Linux

This optional launcher runs one agent step with a prompt on stdin. The surrounding
job keeps its own environment, checkout and network. Interactive sessions, editor
extensions and arbitrary client arguments are outside this deployment.

## Operator contract

1. Deploy the [managed worker](managed-workstation.md) with its own workspace,
   enrollment, signing pin and blocking audit spool. Approve the identity and
   assign a policy in Fleet. Give the launcher service account access to
   `/run/denyxd.sock`. Everyone with socket access shares that worker's grants
   and attribution. Use separate identities and sockets for distinct profiles.
2. On a merged-/usr Linux image with Bash, Bubblewrap, timeout, socat and
   namespace support, install `denyx` at `/usr/local/bin/denyx` and
   [managed-client](../deploy/managed-client) at `/usr/local/bin/managed-client`.
   For each selected client, copy the contents of `deploy/<client>/` to
   `/etc/denyx/clients/<client>/`. Supply a pinned, self-contained distribution
   at `/opt/denyx/clients/<client>/bin/<client>`, including any runtime outside
   /usr in that bundle. /usr/local is masked except for the bridge. Keep /usr
   free of secrets and writable software. Protect all files and parent directories
   from the caller. Missing required configuration files fail the bind mounts.
3. Supply a trusted HTTP model gateway listening on `/run/denyx-model.sock`.
   Restrict socket access to the service, enforce allowed endpoints and models,
   and inject upstream credentials there. The sandbox forwards loopback port
   18080 to this socket. Placeholder keys convey no authority. Map Codex
   `gpt-5.4` to Responses at `/v1/responses`, Hermes and OpenCode `managed`
   to Chat Completions at `/v1/chat/completions`, and OpenClaude to Anthropic
   Messages at `/v1/messages`. Hermes may also probe `/api/show`. Provide
   only the APIs needed for the selected client. Denyx does not supply this
   gateway or filter prompts and tool results sent to it.
4. Have a trusted supervisor choose the executable and client name, sanitize
   its environment, close inherited descriptors other than standard I/O, set
   resource limits and supply the prompt through a pipe. For example, run
   `printf '%s\n' 'Use denyx_run to execute print(1)' | /usr/local/bin/managed-client codex`.
   Use host application controls and credential isolation to prevent users
   launching unmanaged clients or reaching either socket directly. Do not
   grant interactive access to the supervisor account.

The launcher creates fresh home and work directories with no project mount,
clears the environment and isolates networking. Before starting the client or
model relay, it runs `denyx team check-worker` with a 20 second deadline.
This checks for an MCP worker advertising `denyx_run`. The socket owner supplies
trust. A successful check is a snapshot. The managed worker still checks the
assignment at dispatch. Revocation does not kill a running model session.

## Client differences

| Client and settings | Controls and limits |
| --- | --- |
| [Codex](../deploy/codex) | [Requirements](https://developers.openai.com/codex/config-reference/#requirementstoml) pin the MCP command and arguments, disable shell and plugin features and load a PreToolUse hook. Only the script route is preapproved for forwarding. Some client utilities including MCP resource discovery remain visible. |
| [Hermes](../deploy/hermes) | The CLI selects mcp-denyx, disables tool search and accepts the configured [pre_tool_call hook](https://hermes-agent.nousresearch.com/docs/user-guide/features/hooks/). The launcher supplies a private config and fixed arguments. |
| [OpenCode](../deploy/opencode) | [Permissions](https://opencode.ai/docs/permissions/) deny by default and allow denyx_denyx_run. Uses native permissions without a Denyx veto hook. |
| [OpenClaude](../deploy/openclaude) | Tested [@gitlawb/openclaude](https://www.npmjs.com/package/@gitlawb/openclaude). The launcher disables native tools and slash commands. Other MCP tools can appear in the model request. The PreToolUse hook rejected the extra tool in the fixture. Hook failure handling is unverified. Keep its private /etc/claude-code mounts separate from [Claude Code](managed-claude.md). |

The hook checks the reported event, tool name and input shape. It cannot
authenticate a client. Host-side denials may never reach central audit.
A model can follow injected instructions. Only operations submitted to the
worker are subject to its policy. Installing these settings alone leaves
alternate binaries, arguments and configuration sources outside this design.

## Verification

Run `scripts/check-managed-clients.sh` for offline fixture and argument checks.
Repeat the following on each pinned image before rollout and after upgrades.
Use a disposable worker, a recording test gateway and the strict example policy.

- While approval is pending, check for a nonzero launcher exit and no gateway
  request. Approve and assign the policy, then have the gateway request
  `denyx_run` with `print(1)`. Check the returned value and audit receipt.
- Request `fs.read("private-marker.txt")` through the same route. Inspect the
  tool result for policy denial, since the client may still exit successfully.
- With a fixture MCP server advertising an unrelated tool, request it and
  check that no such invocation arrives at the fixture.

Local trials used Codex 0.178.0, OpenCode 1.18.31, OpenClaude 0.32.0 and
a Hermes checkout tagged v0.23.5 (runtime reported vunknown, 2026.9.24).
Paths were staged in temporary directories, including additional read-only
Hermes runtime mounts. The gateway generated deterministic tool requests.
No live provider, production image or interactive session was tested.

With a disposable Elixir server, dashboard approval code, PostgreSQL and a
Rust managed worker behind a socat Unix listener, all four launches stopped
before any model request while pending. After approval, one allowed trial
per client returned 1 (eight events acknowledged together). One denied read
per client produced twelve acknowledged events together. We repeated the
Hermes denial alone because the first recording truncated its result and
confirmed the policy error (three more events). Counts refer to worker
events, not unique calls or authenticated client identities. In separate
single trials with an extra fixture tool, Codex, Hermes and OpenCode did not
offer it. OpenClaude offered it and the hook blocked dispatch.
