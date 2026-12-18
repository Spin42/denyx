# Denyx for teams

For [central audit without policy enforcement](agent-workflows.md#audit-only),
configure reporting alone. Enrollment below is an alternative for clients
using a compatible identity service. All five [native observers](onboarding.md)
can report requests. Native policy evaluation is limited to Claude Code.

This guide assumes access to a service implementing the [producer protocol](server-protocol.md). The reference server and dashboard are private. Standalone use requires neither service.

Publish a reviewed policy before loading it on a client. Use the same
protected key for subsequent releases. An agent token allows both reads
and submissions. Its holder can fabricate reports. Revocation blocks
future authenticated requests and cannot stop already running work.
See [managed workstations](managed-workstation.md) for a separate worker.

## Enroll a client

An enrolled client gets both endpoints from one HTTPS origin. Use a
dedicated private directory outside the checkout, controlled by the
operator. The local file contains a bearer secret in plaintext. Keep
the host, other tools and backups in the trust model. Unix clients
reject group or world permissions on this file. Keep its parent private.

Obtain a producer credential from the administrator through a secret manager. Registration labels are assigned by the service and do not verify the hostname or harness.

On the client, supply the token on stdin. For a private CA, add
`--ca /operator/team-ca.pem` to enroll. The CA is copied into the record.

```sh
unset DENYX_AUTH_TOKEN DENYX_POLICY_URL DENYX_AUDIT_URL
export DENYX_TEAM_FILE="$HOME/.config/denyx/client.json"
denyx team enroll https://team.example.org:8433 < /operator/token
denyx team whoami
denyx init --profile advisor --remote-policy
denyx feature enable reporting
```

Pass the same environment to the actual launcher. Enrollment alone
does not enable modules in a profile. Legacy MCP uses both enrolled
endpoints unless an explicit local policy takes precedence. Issue the
same producer again for rotation. The previous token stops working
immediately. Run `denyx team rotate < /operator/replacement`, then
restart MCP, daemons and relay workers. Rotation checks the same
identity before replacing the local file. `denyx team forget` removes
only the local copy. Revoke separately. Losing the service database
loses its client IDs. Re-enroll after a deliberate identity change.

## Sign and restrict policy

Obtain the 32-byte Ed25519 public key independently from the administrator. Set `DENYX_POLICY_KEY` to its 64 hexadecimal digits in the client launch environment. Pinning requires a valid signature and an unexpired release. Keep signing keys off clients.

Unpinned clients rely on TLS. Monitoring must allow
time for renewal. An enrolled online client reports its accepted version
and digest when loading for a hook, script or unblocked MCP session.
For an ordinary enrollment, the receipt POST is synchronous and best
effort. A [managed worker](managed-workstation.md) requires a successful
receipt before dispatch. A receipt proves neither execution
nor the absence of a stale client.

To opt in to transport outage recovery, set both an absolute
`DENYX_POLICY_CACHE` filename in an existing operator-only directory
and `DENYX_OFFLINE_SECONDS` (1–31536000). A signing key pin is required.
Use a dedicated file per policy stream and identity. An offline load
checks the signature, endpoint, enrollment ID when present, age since
fetch and signed expiry again. The earlier deadline wins. HTTP errors,
including revoked credentials, invalid documents and signature failures
do not select the cache. An unreachable service cannot communicate
revocation. Trust the local clock and cache storage. A server can replay
an older signed release during its validity window.

`denyx policy source managed` aliases `remote`. To tighten the remote
policy, write a separate restriction document at the configured policy
path (default `policy.toml`), then run `denyx policy source layered`.
The following example uses all five supported keys. Omit unused lists.

```toml
deny_paths = ["inputs/private/**"]
deny_hosts = ["internal.example.org"]
deny_ips = ["192.0.2.0/24"]
deny_vars = ["PRIVATE_TOKEN"]
deny_commands = ["curl"]
```

Only these arrays are accepted. Denyx appends them after resolving
remote inheritance. Events retain the central digest and add an effective
snapshot digest. Protect the operator configuration against edits.
The local operator can still select another source.

## Select a policy source

| Client | Policy | Destinations |
|---|---|---|
| Modular hook, CLI run or MCP with `--config` | Local by default. Select `denyx policy source remote` or initialize with `denyx init --profile advisor --remote-policy`. | `audit` for JSONL, `reporting` for remote. Both can be enabled. |
| Legacy `denyx-mcp` | Explicit `--policy`, otherwise `DENYX_POLICY_URL`, otherwise built-in secure defaults. | `--audit-log` and `DENYX_AUDIT_URL` independently. Stderr if neither is set. |
| Legacy CLI and hook daemon | Local file or built-in defaults. | Local file or stderr. |
| `denyx-local-mcp` bridge | Separate local-executor configuration. | Its own trace mechanism. No automatic team reporting. |

A remote profile requires enrollment or the URL when policy evaluation is enabled.
`denyx policy source local` requires an existing valid local file. Failed
source changes leave the operator file unchanged. Only Protect and Strict
can execute scripts. See [onboarding](onboarding.md) for mode restrictions.

Explicit profiles use the process environment. Legacy MCP also loads
control URLs and credentials from `~/.config/denyx/.env` and
`/etc/denyx/.env`, in that order after the process environment.
Keep those files operator-controlled. Restart long-lived processes
after changing credentials, endpoints, features or source selection.

Remote grants resolve relative to the operator file directory for
profiles and the working directory for legacy MCP. CLI invocations and
hooks fetch on each load. MCP loads at startup and checks age before
tool listing and calls. Default maximum age is 300 seconds. Set
`denyx-mcp --policy-refresh-seconds 0` to fetch for each request.
Refresh failure refuses new tool work until a successful fetch.
An explicit signed cache is the exception for transport failures. See [protocol 2.1](server-protocol.md).

### Host settings and repair

Generated MCP entries use environment variables for team endpoints.
`host-config` still requires a reviewed local copy to derive host rules.

```sh
denyx host-config --host claude --platform native --policy ./denyx.toml \
    --policy-url "$DENYX_POLICY_URL" --audit-url "$DENYX_AUDIT_URL"
```

The generator omits the corresponding local arguments when URLs are
supplied. To retain both destinations, use a modular profile or explicitly
launch legacy MCP with `--audit-log` and an inherited audit URL.
Regeneration refuses to remove existing team URLs unless the operator
passes `--reset-team`. `denyx doctor --fix` merges lockdown settings with
`--no-mcp`. It does not retrieve the remote document or verify fleet
membership. Review stale or overbroad host permissions separately.
Updating a server policy cannot rewrite a native client's permissions.

## Inspect audit events

Use `tool_request` and `tool_result` to count MCP requests and outcomes.
A single request can generate multiple `effect` records. A `hook_attempt`
can only describe a pre-execution decision. Profile records omit paths,
arguments and output, so they cannot answer which specific file was read.

## Queued delivery

Direct reporting waits for HTTP on the calling thread, retries a transient
failure once and logs a gap if delivery fails. To move network I/O out of
that path, set an absolute private directory in the sending process and
run a separate relay with the same URL, credentials and directory.

```sh
export DENYX_AUDIT_SPOOL=/var/lib/denyx-client/workstation-17
denyx audit replay --watch
```

Use a dedicated directory per destination and producer, outside agent
access. On Unix its mode must exclude group and other access. The client
syncs one file per event before publication. The directory marker binds
the destination and, for enrolled clients, the client ID. Use a separate
queue when changing enrollment. Legacy queues bind the URL only. The
relay supplies its own credentials. One worker holds the directory lock.
Run `denyx audit replay` without `--watch` to drain once. The worker backs
off up to 60 seconds on retryable errors. No worker is installed automatically.

| Setting | Default and behavior |
|---|---|
| `DENYX_AUDIT_MAX_BYTES` | 67108864. Total pending and rejected payload bytes. Each enqueue scans the directory. Filesystem overhead, local JSONL and unfinished temporary writes are outside this limit. |
| `DENYX_AUDIT_BATCH` | 1. Set 2–100 only for a service supporting the batch endpoint. Oversize batches split into individual requests. |
| `DENYX_AUDIT_FAILURE` | `warn` logs a gap on write or delivery failure. `block` requires successful recording before a modular hook, modular script or MCP request can proceed. Configuration and path checks can still refuse startup in either mode. |
| `DENYX_STATE_DIR` | Optional absolute private directory for last-success timestamps. Defaults to the spool or a sibling state directory for enrolled clients. Otherwise timestamps are unavailable. |

`denyx status --offline --json` inspects local health without a policy
fetch. Check pending count, oldest pending file modification time, bytes,
rejections, last successful delivery and last online policy load for
execution. Regular `status` also resolves the configured policy and
can update the policy cache. Health is local and can lag concurrent
writes. Keep state outside agent access.

The relay quarantines invalid files and individual 400, 409, 413 or 422
responses as `.rejected`. Investigate and archive them securely. They
continue to count against the budget. A rejected batch is retried
individually to identify bad records. An authentication failure retains
the queue. A successful enqueue only establishes local storage. A
failure recording a later effect or result cannot undo execution.

Queue files and legacy events can contain sensitive arguments. Protect
them like the database. A disk failure, worker misconfiguration, process
crash or missing hook can leave gaps. Runtime sink failures do not undo
effects. A hook can refuse on local setup or queue errors. The service
provides no guarantee that every host operation was reported.

## Operational limits

This reference uses a single PostgreSQL database, with one publication history
and independent signed version assignments. Use separate deployments for independent teams.
Operators must supply backups, retention, access controls, resource limits
and monitoring. The dashboard is a separate private project. A signed policy authenticates
the release. It cannot attest to execution on an unmanaged host.
The [threat model](04-security-threat-model.md) covers local assumptions.

## Independent audit checkpoints

For a local chained JSONL log, have an independent monitor read a
consistent snapshot and retain successive checkpoints in storage the
agent cannot modify. The monitor must choose the trusted previous
checkpoint independently of the monitored workspace.

```sh
denyx audit checkpoint events.jsonl --output /monitor/first.json
denyx audit verify events.jsonl --checkpoint /monitor/first.json
denyx audit checkpoint events.jsonl --previous /monitor/first.json --output /monitor/second.json
```

Creation requires a nonempty verified chain and a new output file.
The reference binds the sequence and digest of the final event in
that prefix. Verification accepts valid extensions and rejects a
shorter chain or a changed prefix. `--min-seq` alone checks length.
The CLI does not ship or sign checkpoints. Anyone who controls both
files can replace them. Changes before the first capture and removal
of later unanchored events can go undetected. Retain the logs as well
if recovery matters.
