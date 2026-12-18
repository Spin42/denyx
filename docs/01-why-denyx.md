# Why Denyx

## A tool call has more than one story

A support engineer asks an agent to summarize a failed build. The host
sends a request to read a file. The file names another artifact, so the
agent asks to read that too. The second read fails. Which parts of this
sequence would you expect to find in an audit trail?

A native hook can establish that the agent requested two reads. The
requests might have failed because of permissions, a missing file or a
cancelled session. The hook cannot distinguish those outcomes. That
record is still useful if you want to understand which capabilities
people rely on before deciding what to restrict.

Now put the two reads inside one Starlark program sent over MCP.
Counting MCP invocations gives you **one** call. Denyx runs the program,
so it can check each read as its path becomes known and record separate
effects. A failed second read leaves the first read in the history. The
[quickstart](08-quickstart.md) reproduces this case locally.

## The operator chooses the scope

- **An individual** can record native requests without changing tool
  permissions. Observe requires no policy. Session hashes and capability
  counts support review without storing a transcript.
- **A team** can forward events from several producers, then evaluate a
  candidate policy in Advisor on Claude Code. Group decisions by policy revision and
  adapter. Compare the same type of request before and after a rule change.
  A drop in events can also mean a disconnected hook.
- **A workflow owner** can give two agents in one job different signed
  assignments. Keep ordinary build and release steps outside the agent
  session. The supervisor must prevent access to their credentials and
  alternate execution paths.

The [workflow guide](agent-workflows.md) describes the evidence each
deployment supplies. Central reporting and policy selection are independent.
A team can keep reporting indefinitely without enabling enforcement.

## Why check inside the runtime?

An untrusted issue, README or tool response can contain instructions
addressed to the model. The model may obey them. This is the
[indirect prompt injection](https://arxiv.org/abs/2302.12173) problem.
For example, the model may decide to upload a report to a new destination.
A policy that permits reading the report and grants no HTTP operations can
reject that upload through the Denyx runtime. A policy that already grants
the destination may allow it. The runtime cannot infer the operator's intent.

The operator controls a TOML policy. A verifier checks the script before
evaluation. Rust functions check concrete paths, hosts, commands and
environment names during execution. Local-only rules restrict output from
selected reads. Redaction recognizes a finite set of transformations.
Strict flow controls can refuse subsequent operations after a local-only
read, with a corresponding loss of functionality. See the [policy
reference](06-policy-file.md) and [threat model](04-security-threat-model.md).

## When another layer is necessary

A user-controlled launcher can skip Denyx. A native shell can do work the
hook never observes. A worker shared by several people cannot identify
the individual behind each request from the socket alone. Use host
permissions, isolated credentials and a protected supervisor where those
limits matter. For model-content screening, arbitrary third-party servers
or host-wide process monitoring, choose controls at those layers.

[Compare approaches](comparison.md) · [Architecture](03-architecture.md) · [Documentation](README.md)
