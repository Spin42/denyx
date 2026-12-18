#!/usr/bin/env bash
# The monitoring build must work without the interpreter artifact.
set -euo pipefail
graph=$(cargo tree --locked -p denyx-cli --no-default-features -e normal --prefix none)
if grep -E "^(chrono|serde_yaml|unsafe-libyaml) " <<<"$graph"; then
  echo "Monitoring build reintroduced a retired timestamp or YAML dependency" >&2
  exit 1
fi
if grep -E '^(starlark|wasmtime|denyx-runtime-starlark) ' <<<"$graph"; then
  echo "Monitoring build still pulls in execution dependencies" >&2
  exit 1
fi
cargo test --locked -p denyx-cli --no-default-features
