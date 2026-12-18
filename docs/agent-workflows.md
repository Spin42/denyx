# Auditing and controlling several agents

Start with the question you need to answer. “Did a session ask to run a
command?” requires less access than “Which policy let that command run?”
The same collector can receive both kinds of evidence. Preserve the
adapter and coverage fields when comparing them.

## Audit only

A developer may want a local activity history without delegating permission
decisions to Denyx. Use [Observe](onboarding.md#observe-a-native-session).
No policy file or runtime is required. To check the adapter independently
of a live host, run this in a fresh directory with the checkout CLI.

```sh
denyx init
printf '%s\n' '{"session_id":"review","tool_name":"Read","tool_input":{"file_path":"fixture.txt"}}' |
  denyx hook --config denyx.config.toml
denyx history
```

The hook returns `{}`. It records `fs.read`, `not_evaluated` and an unknown
outcome. This synthetic request does not read a file. Verify delivery from
a [live host](../README.md#quickstart) after connecting and restarting it.
A native Bash request is one attempt. It cannot enumerate the commands or
files a shell subsequently uses. Unrecognized tools appear as `unmapped`.

For centralized audit alone, supply a compatible HTTPS collector to the
launcher and hook processes. Keep credentials in protected configuration.

```sh
export DENYX_AUDIT_URL=https://audit.example.org/audit
denyx feature enable reporting
denyx status --offline --json
```

Replace the example URL before enabling reporting. Status reports local
state. Confirm a fresh event at the receiver. The default delivery policy
can lose events on failure. A [disk queue and relay](11-denyx-for-teams.md#queued-delivery)
can retry. Choosing blocking admission trades availability for a preflight
record. A later result can still be lost.

### Reading a combined trail

| Question | Count or join | Limit |
|---|---|---|
| How many native shell requests arrived? | Distinct `hook_attempt` events with capability `subprocess.exec` | Host execution stays unknown. |
| How many MCP calls did a worker receive? | Count `tool_request` after deduplicating retries by authenticated producer and `event_id`. | Host-side rejections may never arrive. |
| What happened inside one call? | For that producer and `request_id`, inspect `effect` records and `tool_result`. | Several effects can precede one failed result. Missing results are unresolved. |
| Which rules were loaded? | Compare `policy_revision` and, for layered policy, `effective_revision`. | Observe has no policy decision. A digest identifies content, not host integrity. |

Use distinct credentials for independently attributable producers. Session
hashes, client-supplied names and pipeline labels are correlation aids.
Anyone sharing a worker socket shares its authority and attribution.
A stolen producer token can be used to fabricate reports. See the
[event contract](server-protocol.md) for telemetry levels and sensitive fields.

## Shared policy

For native policy evaluation, use Claude Code and disconnect other native
observers from this configuration. A team can test one proposed policy on several workstations while continuing
to collect observations elsewhere. With an existing Observe configuration,
provide a compatible policy endpoint to the client and host processes.

```sh
export DENYX_POLICY_URL=https://team.example.org/policy
denyx policy source remote
denyx status --json
```

Starting from Observe, this enables evaluation and leaves enforcement off.
Review `would_deny` and `would_ask` by capability and policy revision.
A remote fetch can fail even in an advisory setup. Test the outage path.
If the same bearer token is configured for reporting and policy, both
endpoints receive it. Use only endpoints trusted with that credential.

After review, `denyx profile switch protect` enables hook enforcement.
Protect can veto native requests but cannot apply runtime output controls
inside a host tool. For a script runtime, configure the [full CLI or MCP
server](onboarding.md#use-the-same-policy-for-scripts) explicitly.
[Pin the signing key](11-denyx-for-teams.md#sign-and-restrict-policy) and
review local roots. Identical grants can refer to different files on
different machines. A user who controls the launcher can select another
source or disable reporting.

### One request under three modes

A local test submitted the same synthetic `Read` request for `private.txt`
once per mode. A loopback collector received all three attempts. The
test policy granted reads of `inputs/*.txt` only.

| Mode | Recorded decision | Hook response |
|---|---|---|
| Observe | `not_evaluated` | Neutral, exit 0 |
| Advisor | `would_deny` | Neutral, exit 0 |
| Protect | `deny` | Veto, exit 2 |

This checks the adapter and delivery to a local test endpoint. It does
not measure real host behavior, authenticated transport or the outcome
of a file read.

## Automated jobs

For example, limit a cleanup agent to deleting files under `build/`.
If it tries to delete a build file and then a source file, Denyx can block the second deletion without undoing
the first. Restrict other routes to the files, including shell access.

![Denyx checks both cleanup requests, deletes the generated copy and protects the source file.](../assets/job-permissions.svg)

Consider a pipeline that builds a package, asks two agents to review it,
then publishes the package. Divide authority by step.

| Step | Authority | Evidence to retain |
|---|---|---|
| Build | Ordinary CI tooling writes a test report. | CI logs and artifact digest |
| Review | A reviewer can read the report. A documentation agent can read public source only. | Separate sessions, policy revisions, tool requests and results |
| Publish | A protected release step holds the publishing credential. | CI approval and release records |

### Try both roles locally

Use a fresh, disposable directory with the [full CLI](07-install.md#full-runtime).
This example runs one script twice. The caller supplies the task labels and
selects a different policy for each invocation.

```sh
mkdir -p inputs docs
printf '42 tests passed\n' > inputs/results.txt
printf 'print(fs.read("inputs/results.txt"))\n' > read.star
cat > reviewer.toml <<'POLICY'
inherits = "secure-defaults"
[filesystem]
read_allow = ["inputs/results.txt"]
POLICY
cat > writer.toml <<'POLICY'
inherits = "secure-defaults"
[filesystem]
read_allow = ["docs/*.md"]
POLICY
denyx run --policy reviewer.toml --task-id reviewer --audit-log review.jsonl read.star
denyx run --policy writer.toml --task-id writer --audit-log review.jsonl read.star
```

The reviewer prints `42 tests passed`. The writer receives a policy
denial and exits with code 2. Run `denyx audit verify review.jsonl` in
a separate command. Expect two records. The shared log is useful for
this sequential fixture. Its task labels are not authenticated identities.
Standalone audit records can contain path details. Keep real logs private.

In CI, keep policies, launchers and logs outside agent-writable paths.
Resolve grants against the intended policy root. Run the agent step in
isolation without release credentials and handle nonzero exits explicitly.
A local policy file alone cannot stop a job from invoking another program.

### Assign roles centrally

For repeated managed runs, a trusted supervisor starts one session per
agent under a provisioned runner. An administrator approves the runner and
agent pair and assigns a signed release. Keep the runner credential away
from job code. Wait for approval, start the managed worker, and allow the
agent to reach only its authorized route. Drain the queue before closing
the session. A denied tool call can coexist with a successful agent exit.
Decide explicitly which outcomes should stop the pipeline.

The [Linux session procedure](managed-workstation.md#agent-sessions) needs
a compatible management service. The public checkout does not include that
service. The [headless client tests](managed-clients.md#verification) cover
specific launch configurations for Codex, Hermes, OpenCode and OpenClaude.
They do not establish native audit coverage for those clients. Running
the same binaries interactively can expose different tools.
