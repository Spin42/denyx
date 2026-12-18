#!/usr/bin/env bash
# Local policy loading smoke test. No host configuration, network or login.
set -euo pipefail
cd "$(dirname "$0")/.."
claude=$(realpath "$(command -v claude)")
denyx=$(realpath "${1:-${CARGO_TARGET_DIR:-target}/debug/denyx}")
test -x "$denyx"
run() {
  timeout 15 bwrap --unshare-all --die-with-parent --clearenv \
    --setenv HOME /tmp/home --setenv PATH /usr/local/bin:/usr/bin:/bin \
    --setenv CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC 1 --setenv TERM dumb \
    --ro-bind /usr /usr --tmpfs /usr/local --symlink usr/bin /bin \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
    --tmpfs /tmp --dir /tmp/home --dir /tmp/test --dir /tmp/empty --chdir /tmp/test \
    --ro-bind "$PWD/deploy/claude" /etc/claude-code \
    --ro-bind "$claude" /usr/local/bin/claude --ro-bind "$denyx" /usr/local/bin/denyx \
    -- /usr/local/bin/claude "$@"
}
blocked() {
  local expected=$1 output
  shift
  if output=$(run "$@" 2>&1) || [[ $output != *"$expected"* ]]; then
    printf 'Missing expected rejection (%s)\n%s\n' "$expected" "$output" >&2
    exit 1
  fi
}
run --version
blocked disableSideloadFlags --plugin-dir /tmp/empty -p fixture
blocked disableSideloadFlags --agents '{"test":{"description":"test","prompt":"test"}}' -p fixture
blocked disableSideloadFlags --mcp-config '{"mcpServers":{"fixture":{"command":"/bin/true"}}}' -p fixture
blocked 'blocked by enterprise policy' plugin marketplace add example/fixture
run mcp list | grep -F 'denyx: /usr/local/bin/denyx team connect'
echo 'Managed settings loaded and four installation or sideload requests rejected.'
