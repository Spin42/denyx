# denyx-host

The embeddable Starlark host for [Denyx](https://github.com/Spin42/denyx),
a default-deny capability layer for AI-agent runtimes.

This crate is what you reach for when you want to **execute**
policy-gated Starlark in your own process. It registers
capability-typed builtins (`fs.read`, `net.http_get`,
`subprocess.exec`, `env.read`, ...), enforces the
[`Policy`](https://docs.rs/denyx-policy) at every effecting call,
runs a pre-execution verifier that rejects scripts referencing
forbidden capabilities, and sends events to the configured sink.
The default embedding sink discards events.

## When to depend on this crate

- You're building a custom MCP server, CI runner, or background
  agent that needs to evaluate untrusted Starlark with bounded
  effects.
- You want the verifier + capability gates + IFC-tainted output
  redaction in one library, without the CLI or stdio MCP
  scaffolding.

If you want a ready-made CLI, install
[`denyx-cli`](https://crates.io/crates/denyx-cli). For an
out-of-the-box MCP server (Claude Code, opencode, etc.), install
[`denyx-mcp`](https://crates.io/crates/denyx-mcp).

## Quick example

Use an existing, reviewed policy that permits reading `src/main.rs`.
This function uses the default runtime feature and sends events to stderr.
Choose a file sink for a local hash chain.

```rust
use denyx_host::{JsonlAuditSink, Policy, WasmRunner};
use std::{path::Path, sync::Arc};

fn review() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::load(Path::new("policy.toml"))?;
    let runner = WasmRunner::new(policy)
        .with_audit(Arc::new(JsonlAuditSink::stderr()));
    runner.run("review", r#"print(fs.read("src/main.rs"))"#, "review.star")?;
    Ok(())
}
```

## Status

Pre-1.0. Read the [main README](https://github.com/Spin42/denyx)
disclosure block before using in production — the runtime is
empirically tested (fuzz, exfil probe, AI-driven pentest, mutation
testing) but has not yet been reviewed by an external human
security engineer.

## License

MIT. See [LICENSE](LICENSE).
