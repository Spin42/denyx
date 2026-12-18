# Stock Claude Code on managed Linux machines

This optional client configuration assumes the administrator controls the
software image, executable paths, shell environment and access to the
service socket. Keep other software out of the approved execution context
with endpoint application controls. Installing this configuration alone
cannot prevent users running other clients, scripts or interpreters.

## Deployment

1. Provision the [managed worker](managed-workstation.md). Keep enrollment,
   the policy key and the spool out of Claude's account. Use separate
   workers and sockets for different grants. Everyone who can open one
   socket shares the worker's authority.
2. Package this build of `denyx` at /usr/local/bin/denyx and the approved
   stock Claude Code binary under administrator ownership. Test the exact
   version before distribution. The local sample used Claude Code 2.1.348.
3. Review [managed-settings.json](../deploy/claude/managed-settings.json)
   and [managed-mcp.json](../deploy/claude/managed-mcp.json). Deploy through
   the machine policy mechanism under /etc/claude-code on Linux. Keep both
   files and their parent directories administrator-owned. Reconcile
   existing policy sources first. Do not overwrite organization settings
   or rely on project configuration. Start with a clean client image and
   review existing extensions and provider credentials separately.
4. Verify effective settings, MCP registration, hook failures and a real
   approved call on a staging machine. Test an unapproved registration
   and revocation as well. If the required controls are missing, withhold
   the client from deployment.

The managed allowlist specifies the exact bridge command. The synchronous
PreToolUse command reads at most 1 MiB plus one overflow byte and accepts
only the exact mcp__denyx__denyx_run route with an input object. Other
requests exit 2. Hook failure is configured to block. The filter neither
authenticates the MCP process nor approves the script. The operator must
protect server configuration and the socket. The real worker checks its
assignment online and enforces the script's runtime permissions.

Unassigned users can still launch the client and send prompts. The gate
does not inspect model traffic, startup behavior, actions outside tool
dispatch or other executables. Rejections at the hook never reach the
worker's audit queue. A mandatory launch restriction needs a separate
trusted launcher plus endpoint enforcement.

## Evidence and limits

Run `cargo test --locked -p denyx-cli --test managed_claude` for JSON
wiring and process exit checks. On a Linux test host with Bubblewrap
and the stock client, run `scripts/check-managed-claude.sh /path/to/denyx`.
It mounts the proposed configuration in a disposable namespace without
network or user credentials. One run on 2.1.348 rejected a plugin
directory, custom agent, additional stdio MCP configuration and marketplace
addition. MCP listing showed the bridge but did not check its health.

A separate local experiment used a synthetic model endpoint and mock MCP
socket. One permitted script request reached the socket. One native
CronList request received a hook denial. Replacing the command with a
missing executable and then with an eight-second sleep under a five-second
timeout each blocked one request. These four single trials exercised the
stock client and bridge. They did not exercise a live model, production
worker or other client versions. The mock fixture is not part of the
automated smoke check.

Vendor references include [managed settings](https://code.claude.com/docs/en/managed-settings),
[settings reference](https://code.claude.com/docs/en/settings-reference)
and [hook failure handling](https://code.claude.com/docs/en/hooks).
