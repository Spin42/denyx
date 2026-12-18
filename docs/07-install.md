# Install Denyx

The examples in this documentation use the current Git checkout.
A crates.io release may predate profiles or team commands even if the
checkout still reports the same package version. Check `denyx init --help`
for `--profile` and `denyx --help` for `history` and `team`.

## Prerequisites

Use Git and a current stable Rust toolchain with Cargo. For 0.6.0, use
Rust 1.95 or later for the full runtime, or 1.88 or later for monitoring. The full source
build below uses Bash, rustup, GNU stat and sha256sum on Linux.
Run these commands from a trusted source tree.

```sh
git clone https://github.com/Spin42/denyx.git
cd denyx
```

## Audit and native hooks

```sh
cargo install --locked --path crates/cli --no-default-features
denyx init --help
```

This smaller build supports Observe on all five native adapters.
Advisor and Protect apply to the Claude Code hook only. It omits Starlark and Wasmtime. Continue in a trusted project
with [onboarding](onboarding.md). You do not need MCP, a model server
or a central service for local history.

## Full runtime

For script execution and MCP, stage the interpreter before building the
host. A fresh clone lacks the generated Wasm file.

```sh
rustup target add wasm32-wasip1
bash scripts/build-runtime-starlark.sh
cargo install --locked --path crates/cli
cargo install --locked --path crates/mcp
denyx run --help
denyx-mcp --help
```

Both CLI builds install a binary named `denyx`. Check `command -v denyx`
if a shell finds an older installation. Reconnect project hooks if the
executable path changes. Try [the two-read example](08-quickstart.md).

For development, after staging Wasm, run `cargo build --workspace --locked`
and `cargo test --workspace --locked`. The [runtime crate](../crates/runtime-starlark/README.md)
describes the embedded artifact.

## Other environments

- For published binaries, `cargo install --locked denyx-cli denyx-mcp`
  builds the registry versions. Use documentation matching those versions.
- See [macOS](macos-deployment.md) and [Windows](windows-deployment.md)
  for platform-specific options. The hook walkthrough assumes a POSIX host.
  Wasm contains the interpreter. Linux child-process restrictions depend on
  the policy and kernel. See [subprocess restrictions](06-policy-file.md#subprocess-is-a-privilege-boundary).
- [Local model delegation](12-local-executor.md) uses additional software
  and models. The [evaluation guide](13-running-examples.md) lists its prerequisites.
- [Managed execution](managed-workstation.md) requires a protected Linux
  worker and compatible services. The private dashboard and reference
  management service are outside this checkout.
