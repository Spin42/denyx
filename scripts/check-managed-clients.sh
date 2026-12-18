#!/usr/bin/env bash
# Configuration and launcher checks. Never install policy or start a model.
set -euo pipefail
cd "$(dirname "$0")/.."
launcher=deploy/managed-client
test -x "$launcher"
for client in codex hermes opencode openclaude; do
  status=0
  "$launcher" "$client" --extra-option </dev/null 2>/dev/null || status=$?
  test "$status" = 64
done
status=0
"$launcher" unknown </dev/null 2>/dev/null || status=$?
test "$status" = 64
bash -n "$launcher"
for file in config.toml requirements.toml config.yaml opencode.json managed-settings.json managed-mcp.json; do
  grep -Fq -- "--ro-bind \"\$policy/$file\"" "$launcher"
done
cargo test --locked -p denyx-cli --test managed_clients
