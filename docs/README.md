# Denyx documentation

[Why Denyx](01-why-denyx.md) starts with a tool request and asks what
evidence survives it. [Where Denyx fits](comparison.md) compares the
runtime with broader policy, gateway and guardrail projects.

[Try a real agent](../README.md#quickstart) with Codex, Claude Code, OpenCode, OpenClaude or Hermes.

## Choose a workflow

| I want to… | Start here |
|---|---|
| Keep my current permissions and record tool requests | [Install the lightweight CLI](07-install.md#audit-and-native-hooks) and [connect a native hook](onboarding.md) |
| Audit multiple agents or evaluate a proposed rule | [Agent workflows](agent-workflows.md) and [team client configuration](11-denyx-for-teams.md) |
| See a policy allow one read and deny another | [Install the runtime](07-install.md#full-runtime) and [run the local example](08-quickstart.md) |
| Restrict an agent step in CI | [Automated jobs](agent-workflows.md#automated-jobs) and [managed sessions](managed-workstation.md#agent-sessions) |
| Build a collector or policy endpoint | [Producer protocol 2.1](server-protocol.md), [OpenAPI](../protocol/openapi.json) and [event schema](../protocol/event.schema.json) |
| Review what can go wrong | [Threat model](04-security-threat-model.md) and [hardening review](hardening-review.md) |

Local use is independent of the private management service and dashboard.
An MCP client can use the runtime without an enrolled worker. Native
hook observations, MCP calls and individual effects have different
[coverage](agent-workflows.md#reading-a-combined-trail).

## Configure clients and workers

- [Claude Code](09-claude-code.md), [OpenCode](10-opencode.md) and
  [other editor integrations](14-other-hosts.md) cover MCP wiring.
  Verify native tools and other servers separately.
- [Host configuration](host-config.md) generates settings.
  [Doctor](doctor.md) checks the installation. [Claude Code permission
  tests](claude-code-permission-tests.md) describe a specific host fixture.
- [Managed Linux execution](managed-workstation.md), [managed Claude
  Code](managed-claude.md) and [headless clients](managed-clients.md)
  require protected launch settings and supporting services.
- [macOS](macos-deployment.md) and [Windows](windows-deployment.md)
  describe deployment options with limited platform testing.

## Understand the runtime

- [Architecture](03-architecture.md), [policy file](06-policy-file.md)
  and [portable policy specification](agent-policy-spec.md) describe
  different layers. The operator profile is separate from the policy.
- [Wasm runtime](wasm-sandbox.md) covers interpreter containment.
  [Landlock evaluation](landlock-evaluation.md) records an earlier Linux
  child-process assessment. See [current behavior](06-policy-file.md#subprocess-is-a-privilege-boundary).
- [Local model delegation](12-local-executor.md) and [evaluation
  harnesses](13-running-examples.md) cover the optional local executor.

## Security evidence

Read each report against the code, model panel and configuration it tested.
Later changes can supersede individual findings. None of these reports
establishes coverage of all host operations.

| Review | Scope |
|---|---|
| [Initial audit](security-audit.md) and [OWASP mapping](05-owasp-agentic-coverage.md) | Historical surface review and coverage assessment |
| [Round 1](security-pentest-report.md) | Local-only output handling |
| [Round 2](security-pentest-r2-tool-poisoning.md) | Tool poisoning, model obedience and downstream controls |
| [Round 3](security-pentest-r3-argv0-and-chunking.md) | Executable selection and chunked output |
| [Round 4](security-pentest-r4-wasm-path-regressions.md) | Differences between Wasm and native execution |
| [Round 5](security-pentest-r5-wasm-rawpath-and-sandbox-parity.md) | Path resolution, subprocess confinement and MCP |
| [December 16 review](hardening-review.md) | Follow-up fixes and regression limits |
| [December 17 review](security-review-2026-12-17.md) | Dependency checks and cross-project tests |

For test methodology see [mutation testing](mutation-testing.md) and
[fuzzing](../fuzz/README.md).

## History

[From Sigil](02-from-sigil.md), the [retrospective](conclusions.md)
and the [original project plan](project-plan.md) explain earlier design
decisions. Use the [changelog](../CHANGELOG.md) for release history.
