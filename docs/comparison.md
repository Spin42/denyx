# Where Denyx fits among agent controls

Consider a CI reviewer that reads a build report and follows a filename
inside it. One tool invocation can produce two file reads. The useful
comparison is which decisions a system can make along that path and
which events it can report.

## Where the check runs

| Approach | Decision in the example | Relationship to Denyx |
|---|---|---|
| [NVIDIA NeMo Guardrails](https://docs.nvidia.com/nemo/guardrails/latest/about-nemo-guardrails-library/how-it-works) | An application can check messages, retrieved text, tool inputs and outputs, and responses. | Use these controls to evaluate content or tool interactions. Denyx evaluates the paths used by its own runtime, even if an instruction survives content checks. |
| [Docker MCP Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/toolkit/) | A client gets access to the MCP servers in a profile through a gateway. | A Denyx server can supply a policy-checked execution route. Its policy does not automatically govern other servers in the profile. |
| [Open Policy Agent](https://www.openpolicyagent.org/docs) | An application supplies structured facts and receives a policy decision. The integrating application chooses where to enforce it. | An integrator could check each file with OPA. Denyx already implements the checks and operations for its specific runtime using TOML. OPA is a better fit for decisions across unrelated services. |
| Host permissions and OS isolation | The host can restrict tool availability. An OS boundary can deny file access by a process, including code outside an MCP session. | Denyx adds operation and policy context for submitted work. It relies on deployment controls to close alternate routes. |
| Denyx native hook | A submitted native read becomes a recorded attempt. Observe leaves the host decision intact. | Two native requests can yield two attempts. One shell request need not reveal any reads inside it. |
| Denyx script runtime | The second read gets a separate policy check after the first read supplies its path. | One MCP request can have multiple recorded effects, a policy revision and a final result. An allowed read can still fail at the OS. |

This comparison uses project documentation and the Denyx implementation.
It is not a comparative security test. An application can combine these
approaches or implement equivalent checks at the same points.

## Audit without enforcement

The same event vocabulary supports an individual reviewing attempted tool
use, a team comparing advisory decisions, and an operator investigating a
managed job. Preserve the differences between those records. In particular,
a hook attempt with an unknown outcome is weak evidence for any claim about
a completed action. See [reading a combined trail](agent-workflows.md#reading-a-combined-trail).

Denyx does not provide a general event store in this repository. A collector
must authenticate producers, handle retries, protect retained data and
apply access controls. Operators who need prompt transcripts or evidence
about arbitrary host processes will need additional instrumentation.

## Prior work and limits

[Greshake et al.](https://arxiv.org/abs/2302.12173) describe how third-party
content can influence a model. [CaMeL](https://arxiv.org/abs/2503.18813)
and [FIDES](https://arxiv.org/abs/2505.23643) explore control and information
flow in agent systems. Denyx shares the motivation to constrain what code
can do with data. Its verifier, runtime checks and finite redaction rules
do not establish general information-flow security. The [Round 2
report](security-pentest-r2-tool-poisoning.md) distinguishes model obedience
from the behavior of downstream checks.

The [earlier landscape survey](https://github.com/Spin42/denyx/blob/457ff08/docs/comparison.md)
also discusses Llama Firewall, Invariant Labs, Lakera and audit systems.
Treat its product descriptions as historical. See the [current threat
model](04-security-threat-model.md) for deployment assumptions.
