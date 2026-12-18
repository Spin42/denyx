# denyx-mcp

The MCP server for [Denyx](https://github.com/Spin42/denyx), a
default-deny capability layer for AI-agent runtimes.

`denyx-mcp` exposes the policy-gated Starlark host over stdio
JSON-RPC, so an MCP-aware client (Claude Code, opencode, custom
clients) can ask the agent to perform filesystem, network,
subprocess, and environment operations — and have those operations
re-checked against a TOML policy before they happen.

One MCP request can produce several effect records and one result.
Correlate them by producer and request ID. Native host tools and other
MCP servers are outside this server's audit scope.

## Install

```sh
cargo install denyx-mcp
```

For current checkout features, follow the [source build](https://github.com/Spin42/denyx/blob/main/docs/07-install.md).

## Wire it into Claude Code

```json
{
  "mcpServers": {
    "denyx": {
      "command": "denyx-mcp",
      "args": ["--policy", "./denyx.toml", "--confirm-mode", "auto"]
    }
  }
}
```

For opencode, server-mode (centralised policy + audit), and
platform-specific notes (macOS Lima, Windows WSL2), see the
[main README](https://github.com/Spin42/denyx) and the
[Claude Code](https://github.com/Spin42/denyx/blob/main/docs/09-claude-code.md)
/ [opencode](https://github.com/Spin42/denyx/blob/main/docs/10-opencode.md)
guides.

## Server mode (centralised policy + audit)

Without `--config`, an explicit `--policy` wins over `DENYX_POLICY_URL`.
Set `DENYX_AUDIT_URL` for HTTP reporting and optionally keep `--audit-log`
for local storage. With `--config`, choose the remote source and reporting
independently in the profile. Remote rules refresh on tool requests after
300 seconds by default. The [team guide](https://github.com/Spin42/denyx/blob/main/docs/11-denyx-for-teams.md)
covers credentials, queued delivery and the limits of event coverage.

## Status

Pre-1.0. Read the [main README](https://github.com/Spin42/denyx)
disclosure block — in particular, the `requires_approval` mode
falls back to `auto-deny` when the MCP client doesn't advertise
elicitation support, which most clients don't yet (including Claude
Code 2.1.x in `-p` mode).

## License

MIT. See [LICENSE](LICENSE).
