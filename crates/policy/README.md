# denyx-policy

The policy types and TOML loader for [Denyx](https://github.com/Spin42/denyx),
a default-deny capability layer for AI-agent runtimes.

This crate is the **specification side** of Denyx: it parses
`denyx.toml` files, applies preset inheritance and overrides,
validates the merged configuration, and exposes typed
`Policy::check_*` methods that the host calls at every effecting
operation. It has no runtime side effects of its own — it doesn't
read files, fetch URLs, or spawn processes.

## When to depend on this crate

- You're embedding Denyx via [`denyx-host`](https://crates.io/crates/denyx-host)
  and need to load or construct policies in your own code.
- You're building a tool that **inspects** or **rewrites** Denyx
  policies (linter, policy diff, IDE plugin) without running
  scripts.
- You want the same capability-decision logic the runtime uses,
  for offline analysis.

If you want to **execute** policy-gated Starlark, depend on
`denyx-host` instead — it pulls this crate in transitively.

## Quick example

```rust
use denyx_policy::{Policy, PolicyFile};
use std::path::Path;

fn check() -> Result<(), Box<dyn std::error::Error>> {
    let file = PolicyFile::from_toml_str(r#"
        inherits = "secure-defaults"
        [filesystem]
        read_allow = ["src/**"]
    "#)?.resolve_inheritance()?;
    let policy = Policy::from_file(file, std::env::current_dir()?)?;
    policy.check_fs_read(Path::new("src/main.rs"))?;
    assert!(policy.check_fs_read(Path::new("private.txt")).is_err());
    Ok(())
}

```

## Status

Pre-1.0. The schema is documented in
[docs/agent-policy-spec.md](https://github.com/Spin42/denyx/blob/main/docs/agent-policy-spec.md)
(spec at v1.0.0; implementation at 0.x). See the [main README](https://github.com/Spin42/denyx)
for the threat-model and security disclosures before using in
production.

## License

MIT. See [LICENSE](LICENSE).
