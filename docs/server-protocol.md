# Denyx server protocol 2.1

The [team guide](11-denyx-for-teams.md) covers deployment. The
Elixir denyx-server service serves one policy
stream and one event store per database. Alternative servers can use a
different URL for each project or map authenticated principals to projects.

## Compatibility

The [OpenAPI document](../protocol/openapi.json) describes the HTTPS
producer interface for a separate management service. Denyx has no
dependency on a dashboard. Publishing, signing, search and operator
authentication remain service concerns. The reference database and
administrative CLI are examples, outside the producer contract.
The private management API has its own version and
authentication. Keep operator credentials off workstations.

| Producer | Service | Behavior |
|---|---|---|
| v1 | 2.1 | Events missing IDs or kinds are refused. Upgrade collectors first. |
| 2.0 without a version header | 2.1 | The Elixir service requires the 2.1 header and returns 406. |
| 2.1 using endpoint variables | 2.0 or no response version | GET and single POST can work if the service accepts additional fields. Keep batching disabled. |
| 2.1 enrolled | 2.1 | Requires the response version on every successful operation. |
| Unknown explicit version | Reference service | HTTP 406. Clients reject an incompatible success response. |

Clients send `Denyx-Protocol: 2.1`. The reference service returns
that header on responses. Enrollment requires an exact match and
`GET /client` returning the [identity](../protocol/identity.schema.json).
A minor revision may add optional fields. Ignore unknown fields and
preserve unfamiliar labels for display. A change to required semantics
requires a new major protocol. Negotiate support before switching.

**Never deduplicate by task and step.** Old MCP counters reset on restart.
Hook sessions reuse step 1. Tool request and result records share step 0.
A collector implementing the former v1 recommendation can lose records.

## Transport and identity

Clients send a GET or POST to the exact configured URL, with no redirects.
Use HTTPS with a certificate trusted by the client. Embedded URL credentials
are rejected. HTTP is accepted only for an unauthenticated literal loopback
address. Keep secrets out of URLs and diagnostics.

When configured, the same `Authorization: Bearer <DENYX_AUTH_TOKEN>`
goes to both services. Trust both endpoints with that token. Associate
each event with the authenticated producer at ingest. A bearer token
identifies its holder. It cannot attest to the client binary, policy
execution or completeness of the records. The reference service returns
401 for an unknown or revoked token.

## Policy fetch

`GET /policy` returns HTTP 200 and a nonempty UTF-8 [policy](06-policy-file.md)
of at most 1 MiB. The reference service returns the active TOML bytes,
`Cache-Control: no-store` and signed release metadata. Any other status,
invalid TOML, invalid inheritance, timeout or failed policy preflight
refuses the load. Clients use a five-second request timeout.

Clients compute the lowercase SHA-256 digest of the received bytes
themselves. The server's sequential publication number is separate.
A rollback reuses the digest of the restored document. The same bytes
can resolve differently across machines due to roots, paths, platform
features and client versions.

CLI and native hook profiles load on invocation. MCP loads at startup and
refreshes on the first tools/list or tools/call after the configured age
(default 300 seconds, range 0–86400). Zero fetches on every such request.
MCP rebuilds the policy, reruns the host consistency check and replaces
the runner on successful refresh. A failed refresh refuses the pending
request and retries on the next tool request. There is no background polling, conditional GET or cancellation of work
already running. A startup fetch failure prevents MCP from starting.

## Signed releases and receipts

`Denyx-Version` is a positive decimal publication number. Signed releases
also send `Denyx-Expires` (Unix seconds, UTC) and `Denyx-Signature`
(64 signature bytes in hex). Ed25519 signs the following UTF-8 bytes.
Use decimal integers without padding, lowercase SHA-256 hex of the exact
body and a final LF. Each `\n` below represents one LF.

```text
denyx-policy-v1\n<version>\n<expires>\n<digest>\n
```

With a pinned key, missing or invalid signatures refuse the load.
Expiry limits the next MCP dispatch even before the regular refresh.
A signed cache can cover transport errors only within the configured
offline window and the signed lifetime. See [policy operation](11-denyx-for-teams.md#sign-and-restrict-policy)
for clock, storage and replay limits. The signature does not bind a
specific machine, tenant or origin. Isolate signing keys by policy stream.

After accepting a version online, an enrolled client posts an
[acknowledgement](../protocol/ack.schema.json) to `/ack`. Return 204 on
storage, 403 on identity mismatch or 409 on unknown version and digest.
The reference server keeps the latest receipt by arrival time until credential rotation.
For managed credentials both producers require a verified remote receipt
matching the assigned signed version, digest and unexpired timestamp in the
write transaction. A mismatch returns 409 and preserves the previous
receipt. If an assignment changes between fetch and acknowledgement, fetch
the assigned release again. Reassignment after acknowledgement can still
race with execution. Managed workers require 204 before use. Ordinary
enrolled clients log an acknowledgement failure and retain their prior behaviour. Treat
every field as a producer claim. There is no proof of execution.

## Health and sequence checkpoints

An enrolled client can POST a [heartbeat](../protocol/heartbeat.schema.json)
to `/heartbeat` (maximum 16 KiB). It returns 204 after storage. Server
receipt time drives liveness. The optional `managed` flag on `/client`
identifies an operator-provisioned service. Older servers without this
flag support ordinary enrollment only.

Managed service events require the enrolled identity, MCP adapter,
a 32-hex `stream_id` and a positive `producer_seq`. The client persists
a reservation under an exclusive writer lock before publishing the queue
file. The corresponding heartbeat can start at zero. The service tracks
the maximum position across events and heartbeats per producer and stream.
Reusing a position for another event returns 409. Identical event retries
remain idempotent. A later arrival can close a gap. These positions are
independent of local JSONL chain numbers and server ingestion sequence.
Sequence continuity cannot establish whether a producer reported every action.

## Audit ingest

`POST /audit` carries a single JSON object with `Content-Type: application/json`.
The Elixir service accepts up to 2 MiB.


`POST /audit/batch` accepts a JSON array of 1–100 events within the
same limit. Commit all events in one transaction or roll back the batch.
Apply the same deduplication rules as for single requests.

## Event identity and visibility

The [JSON schema](../protocol/event.schema.json) describes 2.1 producers.
See the [example](../protocol/event.example.json). The reference server
checks core fields and claimed identity. It also accepts legacy bodies
and does not perform full JSON Schema validation on every insert.

| Field | Semantics |
|---|---|
| `schema_version`, `client_version` | Wire revision and separate producer package version. |
| `event_id` | 128 random bits encoded as lowercase hex. Created before fan-out. |
| `instance_id`, `session_id` | Process ID generated by Denyx and hashed hook session when available. MCP uses the server instance for the session. |
| `request_id` | Groups one MCP call with its effects and result. Unique per submitted hook attempt. CLI uses the run's process instance. |
| `task_id`, `step` | Legacy correlation fields. Steps can repeat or have gaps. |
| `ts`, `duration_ms` | UTC client time and optional elapsed time for hook evaluation or MCP dispatch, including synchronous reporting on that path. |
| `kind`, `capability` | Tool request, effect, result or hook attempt. Unrecognized tool names map to `unmapped` on managed paths. |
| `decision`, `enforced`, `enforcement_mode` | Evaluation and Denyx enforcement context. A native pass never grants host permission. |
| `rule_id` | Stable category such as `filesystem.capability` or `filesystem.resource`. It cannot identify an individual TOML line. |
| `status`, `outcome` | Request outcome starts null. Hook execution stays unknown. Effects report their status and tool results carry success or an error class. |
| `policy_revision`, `effective_revision` | Remote body hash or loaded local snapshot hash, with a second digest for layered mode. Failed refresh uses source `unavailable` and an empty revision. |
| `adapter`, `coverage` | Native `claude_hook`, `codex_hook`, `openclaude_hook`, `opencode_hook` and `hermes_hook` identify submitted attempts only. Scope of observed calls and availability of results and effects. The registered harness label does not expand coverage. |

| Adapter | Submitted work visible to Denyx | Outside coverage |
|---|---|---|
| Claude PreToolUse | Hook attempts, advice, veto or ask | Subsequent host execution and tools skipping the hook |
| Codex, Hermes, Claude and other MCP clients | Calls to Denyx MCP tools, their results and recorded effects | Native tools, other MCP servers and host processes |
| CLI runtime | Recorded script effects and optional admission record | A general host command log or a terminal record for every script |

Managed clients default to `DENYX_TELEMETRY=standard`. Minimal keeps
identifiers, policy context, capability, decision, layer and reason code.
Standard adds available timing, resource class, a target reference keyed
for this process, and the filesystem field and SHA-256 pattern digest
where the decision supplies them. A field without a digest can indicate a
missing grant. An allowed policy check does not guarantee successful I/O.
Other capabilities may have only a category. A pattern digest can reveal
guessable patterns. Target references cannot correlate different workers.

For temporary diagnostics set `DENYX_TELEMETRY=diagnostic` and
`DENYX_DIAGNOSTIC_UNTIL` to an absolute Unix second within the next hour.
The legacy detailed spelling requires the same deadline. Missing, invalid
or expired deadlines fall back to the default. Diagnostics add redacted
argument names and error categories. The Rust client excludes argument
values, filenames, outputs and free-text errors from these fields.
Treat historical and third-party payloads as sensitive. Legacy local-only
logs can retain raw details unless a tier is explicitly selected.


One decoded MCP tools/call can produce a request, zero or more effects
and a result. A successful tool result can contain several allowed
effects. A failed result does not undo prior effects. Do not count
effects as tool invocations. Malformed transport messages, failed
startup and missing hooks can produce no events. A crash or delivery
failure can leave an unmatched request.

The local JSONL chain fields `denyx_seq` and `denyx_prev_hash` are
outside the HTTP envelope.

## Acknowledgement and replay

Commit before acknowledging. The reference server returns 204 on
durable insert or an identical retry. Its unique key is **authenticated
producer plus event_id**. Reusing the key with a different JSON value
returns 409. Invalid input returns 400 or 413. Storage errors return 503.
Clients accept any 2xx. Direct delivery waits up to two seconds per
attempt, retries a transport failure or 5xx once, and logs a gap on
failure. A 4xx ends the immediate attempt. No redirect is followed.

With a disk queue, the replay worker keeps retryable files pending and
quarantines permanent per-record rejections. An interrupted worker can send a record
again after a successful insert. Preserve producer identity across token
rotation. Arrival order is not guaranteed. The PostgreSQL sequence records
ingestion order only. See [queue operation](11-denyx-for-teams.md#queued-delivery).

## Verification

Use an isolated HTTPS test producer and a published policy. The standalone
test **writes two synthetic events and a synthetic policy receipt**.
It uses only Python's standard library and the adjacent example. Omit
`--ca` for system trust.

```sh
python3 -B protocol/conformance.py https://test.example.org --ca test-ca.pem < /operator/test-token
```

The test checks version handling, authorization, policy retrieval,
identity, receipt submission, idempotency, conflicts and atomic batch
failure. It cannot verify server retention or a real deployment's access
controls. Run `python3 -B protocol/validate.py` with `jsonschema` and
`openapi-spec-validator` installed to check schemas and examples.
Optional JSONL filenames validate real event logs. After building both
binaries, run `python3 -B scripts/test_team.py` for client checks.

## Approval before dispatch

In the Elixir service, issuing a credential permits identity lookup at
GET /client. It does not authorize policy download. The server requires
administrator assignment of a signed and unexpired version
before serving /policy, /ack, /heartbeat, /audit or /audit/batch.
A pending or stale assignment returns 403 even for queued uploads. A
revoked credential or closed lease returns 401. Keep undelivered records
protected and retry after reapproval while the credential is valid.

`denyx team wait-approval --timeout 300` polls /policy while access is
forbidden. It returns success on an eligible 2.1 response. This is a
readiness check. The managed MCP worker independently verifies the
signature and requires an online receipt before dispatch. It refreshes
on every tool request. A new release after the receipt can still race
with work in progress. Stop in-flight work at the supervisor.

Managed enrollments reject local CLI run, hook and hook-daemon execution.
The server cannot control standalone installations, unmediated tools,
personal clients using local or offline policies, or users who can change
the launcher. Only a protected managed worker supplies this execution gate.
