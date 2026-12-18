# Managed execution on Linux

For a standalone example with two policies, [try both roles locally](agent-workflows.md#try-both-roles-locally).
The managed path below requires a compatible service. The reference
management API and dashboard are private.

This optional deployment is for an administrator-controlled workstation.
The operator owns the worker, enrollment, signing pin, queue and workspace.
A member of the local socket group can submit MCP calls. Treat every member
as entitled to **all grants of that worker**. Use one deployment per trust
domain. Do not share a socket across users who need different privileges.

For administrator-distributed stock Claude Code, see the optional
[managed client configuration](managed-claude.md).
For headless Codex, Hermes, OpenCode and OpenClaude, see the
[managed launcher](managed-clients.md).

## Execution path

1. A harness runs `denyx team connect`, which relays stdio to
   `/run/denyxd.sock`. The bridge does not load enrollment or accept
   service configuration from MCP messages.
2. The [systemd socket](../deploy/systemd/denyxd.socket) starts one
   [worker](../deploy/systemd/denyxd@.service) per connection. The fixed
   command is `denyx-mcp --managed`. The worker runs as `denyxd`, never
   as root. The service uses the existing Wasm runner. No second policy
   engine is involved.
3. At startup and before each tool listing or call, the worker requires
   an online signed policy. It refuses local policy overrides, offline
   mode and child process grants. Approval requests are denied. A failed
   refresh stops that call. A running operation is not interrupted by
   revocation. Each load requires a policy GET and successful receipt POST.
   If receipt storage fails, startup or the corresponding dispatch fails.
4. Before dispatch, a request record must reach the private disk queue.
   A separate relay posts records. The heartbeat timer reports health
   and the latest reserved stream position. A queue admission failure
   refuses new tool calls. Recording an effect or outcome can still fail
   after execution. Local acceptance does not guarantee central delivery.

## Trust assumptions

The model can follow injected instructions. Only operations submitted
to this worker pass through its runtime checks. User-owned harness
configuration can stop using the socket. Native host tools, other MCP
servers and resources accessible directly to the developer remain
outside enforcement. Restrict resource access separately when mediation
is required. A local administrator, compromised worker account, signing
authority or stolen service credential defeats the corresponding trust
assumption. The server classifies the credential, with no remote attestation.

The service account may have different access than the initiating user.
Use a dedicated, operator-reviewed workspace. Do not grant access to
service state, credentials, other users' data, privileged APIs or broad
filesystem globs. Review absolute paths and network grants. The supplied
units make the workspace read-only, hide home directories and allow writes
to private service state and temporary storage. OS restrictions can reject
an operation even if the TOML permits it. The socket group is the admission
check. There is no per-user attribution or native tool interception.

## Provision a test installation

These are operator instructions. Review the [units](../deploy/systemd/)
before installing. Start with a Linux test machine using systemd, a
separate unprivileged `denyxd` account with a private primary group of
the same name, and a distinct `denyx-clients` group. Never put developers
in the worker's private group. Install matching root-owned binaries at
`/usr/local/bin/denyx` and `/usr/local/bin/denyx-mcp`. Create
`/srv/denyx/workspace` with read access for the worker. Use an empty
workspace and a signed `inherits = "secure-defaults"` policy for the
first handshake.

Ask the administrator to publish a signed policy and issue a new managed identity. An administrator must approve the registration and assign an unexpired policy before the worker can fetch it. Repeat approval after rotation or expiry.

Transfer the token privately to the workstation administrator. A managed
identity cannot be promoted from an existing personal registration.
Prepare an admin-only staging directory and enroll using the **producer**
origin. For a public CA omit the CA option. The following example runs
as the workstation administrator on a fresh installation.

```sh
umask 077
stage=$(mktemp -d)
DENYX_TEAM_FILE="$stage/client.json" /usr/local/bin/denyx team enroll \
    https://team.example.org:8433 --ca /operator/team-ca.pem < /operator/token
install -d -o root -g denyxd -m 0750 /etc/denyx
install -o denyxd -g denyxd -m 0600 "$stage/client.json" /etc/denyx/client.json
rm "$stage/client.json"
rmdir "$stage"
```

Remove the temporary token copy through your secrets workflow. Create
`/etc/denyx/service.env` owned by root, mode 0600, with
`DENYX_POLICY_KEY=` followed by the independently verified 64 hex digits
on the same line. Optional settings include `DENYX_AUDIT_MAX_BYTES` and
`DENYX_AUDIT_BATCH`. Keep service paths and blocking mode as supplied.
Do not set `DENYX_OFFLINE_SECONDS`, even to zero. The service manager
reads the environment file before dropping privileges.

From the checkout, after reviewing group membership, install and start
the units. The socket unit and worker template form the on-demand daemon.
The relay and timer run independently.

```sh
bash scripts/check-managed.sh
install -m 0644 deploy/systemd/denyxd* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now denyxd.socket denyxd-relay.service denyxd-heartbeat.timer
systemctl status denyxd.socket denyxd-relay.service denyxd-heartbeat.timer
```

Configure the harness's stdio MCP entry with the following command and
arguments. No tokens or endpoint variables belong in this entry.

```json
{"command":"/usr/local/bin/denyx","args":["team","connect"]}
```

Verify a real request and result appear in the operator inventory
with the expected policy version and evidence. Review service logs and
the last heartbeat. Test a denied request using a disposable workspace.
The heartbeat alone does not check the socket or verify coverage.

## Rotation and recovery

Reissue with `issue worker-7 --managed` on the service host. Use
`denyx team rotate` on a private staging copy of the previous enrollment
with the replacement token on stdin. Replace the service file atomically
with the same owner and mode. Restart the relay and existing worker
connections. A revoked credential cannot fetch new policy or drain
the queue. Rotation retains identity and stream continuity.

Keep the queue and its position file together. Inspect rejected records
and storage limits before resuming after disk pressure. A fresh directory
starts another stream. Never reuse a queue across registrations. Review
both the old and new streams in the dashboard.

## Verification scope

The dashboard contract runs the Rust worker over standard input with
disposable credentials. It does not exercise the Unix socket bridge.
`scripts/check-managed.sh` checks
unit wiring and runs `systemd-analyze verify` with executable paths
substituted for development hosts. Neither exercises a live systemd
installation, distinct OS users or group isolation. Verify those
properties on the target workstation before relying on them.

## CI and autonomous workers

A protected runner supervisor can run the managed MCP worker for an agent
with no direct shell, filesystem, network or other unmediated tools. Keep
the worker binary, launcher, trust pin, credential, policy and spool outside
the checkout and inaccessible to job code. Give each independent trust
boundary a separate registration. Have the administrator issue a managed credential for the intended machine, harness and workflow. Deliver it privately to the supervisor.

Use the enrollment procedure above from the supervisor. Retain the spool
across restarts, replay before teardown and send a final heartbeat. A
short-lived job can disappear before delivery or lose its recent heartbeat.
A stable registration measures the supervisor's health. It cannot certify
each job. Avoid sharing one credential between concurrent untrusted jobs.

Runtime and workflow are operator assertions. An interactive development
container and a CI container can have the same environment with different
workflows. Neither label verifies isolation or selects a policy. Use
separate management domains for independent trust boundaries.
An agent that can run arbitrary pipeline commands or access the runner
socket can act outside Denyx. Container isolation, CI permissions, secret
handling and egress controls remain the operator's responsibility.

### Agent sessions

Limit Denyx to the agent step. Build, test and deploy commands stay under
the workflow's existing controls. The workflow owner decides whether to
continue, retry or fail when an agent operation is denied.

Provision a runner scoped to the intended project, harness and lease duration. Deliver its token only to the supervisor.

A trusted supervisor selects the agent name from protected configuration.
Keep that choice, the runner bearer, both HTTPS origins, CA and signing pin
out of job scripts, repository variables and model inputs. The runner can
select **any approved identity in its own pool**. Separate runners if
untrusted callers could choose a more privileged role. Grant the supervisor
access only to the session start and finish endpoints. Give the worker
access to the producer listener and the agent access only to its MCP relay.

For each invocation create a fresh private STATE directory, outside the
checkout. In the supervisor's launch hook, with DENYX_POLICY_KEY pinned,
run the following commands. Stop on any failure. The pipeline and job
options can both be omitted for scheduled or autonomous calls.

```sh
export DENYX_TEAM_FILE="$STATE/enrollment" DENYX_AUDIT_SPOOL="$STATE/spool"
export DENYX_AUDIT_FAILURE=block
denyx team start-session "$MANAGEMENT" "$PRODUCER" --ca "$CA" \
  --agent code-review --pipeline "$PIPELINE" --job "$JOB" < "$RUNNER_TOKEN_FILE"
denyx team wait-approval --timeout 300
```

The first invocation announces `code-review` under the provisioned runner. In Agents
an administrator reviews the runner, project, harness and release, then
approves that pair. Waiting sessions on that pair and future invocations
can use the pinned version until expiry, reassignment or revocation.
The lease clock includes review time. Timeout leaves a pending session.
Cancel abandoned attempts. A lost start response can leave a lease until
expiry. Retrying creates a separate session even with identical CI IDs.

Launch `denyx-mcp --managed` with that worker state and a clean environment
without the supervisor secret. Stop the worker in the supervisor's cleanup
hook. For a session that ran, drain its spool before closing it. On failure
retain private state and retry before expiry. RESULT is success, failed or
cancelled for the agent session. A denied tool operation and a successful
session can coexist. Closing an unapproved session permits only failed or
cancelled and needs no heartbeat.

```sh
denyx audit replay && denyx team heartbeat
# After confirming delivery, close the session in this private team file.
denyx team finish-session "$MANAGEMENT" --ca "$CA" --result "$RESULT" < "$RUNNER_TOKEN_FILE"
```

Expiry, revocation and closure stop future managed dispatch and audit
upload. Reassigning an existing agent closes its open sessions. Drain
before reassigning. Stop in-flight work at the supervisor. There is no
OS process termination or proof that CI identifiers came from GitLab.
The older start-job and finish-job commands keep individual job approvals
for compatibility. They cannot close agent sessions.

### Local workflow assessment

The dashboard contract ran five managed sessions with two approvals.
Three shared one simulated job, one used a second job and one omitted CI
context. A reviewer read inputs/fixture.txt under v1. A documentation
agent's same read was denied under v2. A native shell step then verified
the fixture and wrote a result outside the agent call. The test matched
15 audit records to the five sessions. The previous job model could not
express concurrent agent policies under one runner and job tuple.

This measures approval reuse and operation scope in a local HTTPS fixture.
It does not measure live GitLab overhead, human review time, network
performance or container isolation. Production integration still requires
protected launch and cleanup hooks. Keep ordinary workflow credentials
out of the agent's environment and mounts.
