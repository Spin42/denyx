//! Built-in policy presets. A user file referencing
//! `inherits = "<name>"` gets that preset merged in as the base, with
//! the user's fields concatenated/overridden on top.
//!
//! Adding a preset is intentionally a code change, not a runtime
//! lookup against the filesystem — presets are part of the trust
//! boundary. Anything resolvable by a path or a network fetch could be
//! tampered with.

/// Universal-deny baseline. Every project, regardless of stack, wants
/// these denies. Capabilities not mentioned here are inherited
/// allow-empty (meaning the user file is the sole source of project
/// permissions).
pub const SECURE_DEFAULTS: &str = r#"
# Denyx built-in preset: secure-defaults.
#
# Universal denies that apply to any agent run, regardless of project
# stack. Inherits well-known credential paths, dangerous shell commands,
# secret env var names, and the cloud metadata IP. User files extend
# (concat) these lists; an explicit !entry removes a matching preset entry.
# Reserved runtime variables and the Linux procfs restriction remain enforced.

requires_approval = [
    "fs.delete",
    "subprocess.exec",
    "database.write",
]

[filesystem]
deny = [
    # User credentials, in every form they show up
    "~/.aws/**",
    "~/.ssh/**",
    "~/.config/gh/**",
    "~/.config/gcloud/**",
    # Denyx's own per-user control-plane config (the dotenv file holding
    # DENYX_AUTH_TOKEN, DENYX_POLICY_URL, DENYX_AUDIT_URL). The
    # variable names themselves are denied by the runtime's reserved-
    # name list (see crates/policy/src/lib.rs); this is the parallel
    # filesystem deny so an agent that tries to bypass the env-var
    # check by reading the file directly is also blocked.
    "~/.config/denyx/**",
    "~/.netrc",
    "~/.docker/config.json",
    "~/.gem/credentials",
    "~/.kube/config",
    # Agent-host and git configuration the next session trusts or runs:
    # writing any of these widens the next session's tools, permissions
    # or hooks without touching the policy file.
    # Under `.claude/`, the files a later session executes or obeys as
    # configuration. Memory files (`.claude/CLAUDE.md`) are left to the
    # policy: the setup prompt grants them so the agent can keep notes.
    # These patterns are anchored at the policy root, so a project that
    # itself lives under a `.claude/` directory (Claude Code worktrees,
    # scratch dirs) is not swallowed; the home entries name files for
    # the same reason.
    "**/.claude/settings*.json",
    "**/.claude/commands/**",
    "**/.claude/agents/**",
    "**/.claude/skills/**",
    "**/.claude/hooks/**",
    "**/.codex/**",
    "**/.hermes/**",
    "~/.codex/config.toml",
    "~/.hermes/config.yaml",
    "~/.claude/settings*.json",
    "~/.claude/CLAUDE.md",
    "~/.claude.json",
    ".mcp.json",
    "opencode.json",
    "~/.config/opencode/**",
    "**/.git/hooks/**",
    # Generic secret / dotenv conventions
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "**/secrets/**",
    "**/secrets.*",
    "**/credentials/**",
    "**/credentials.*",
    # System paths
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d/**",
    # Linux virtual filesystems. `/proc/self/environ` (and
    # `/proc/<pid>/environ` for any process the operator's user can
    # read) is a "file" containing that process's ENTIRE environment,
    # unfiltered by [environment].allow_vars / deny_vars — a script
    # with a `read_allow` broad enough to reach it (e.g. an operator
    # who wants the agent to introspect its own resource usage and
    # writes `read_allow = ["/proc/**"]`) can read every env var the
    # denyx process inherited, including ones never declared allowed
    # and ones deny_vars is supposed to protect. `/proc/self/cmdline`
    # and `/proc/self/maps` leak invocation arguments and memory
    # layout the same way `/etc/shadow` leaks credentials — same
    # belt-and-suspenders reasoning applies. `/sys` and `/dev` expose
    # kernel/device state no Starlark script has a legitimate reason
    # to read directly.
    "/proc/**",
    "/sys/**",
    "/dev/**",
]

[network]
# CIDR-aware. Blocks SSRF-style targets at the IP level: cloud
# metadata services, RFC 1918 internal ranges, loopback. Hostnames
# in HTTP requests are DNS-resolved at call time and each resolved
# IP is checked against this list, so a hostname that resolves to
# 192.168.1.1 is rejected the same way a literal 192.168.1.1 URL is.
deny_ips = [
    "169.254.0.0/16",   # link-local + cloud metadata (IMDSv1/2 lives at 169.254.169.254)
    "10.0.0.0/8",       # RFC 1918 private
    "172.16.0.0/12",    # RFC 1918 private
    "192.168.0.0/16",   # RFC 1918 private
    "127.0.0.0/8",      # IPv4 loopback
    "0.0.0.0/8",        # "this network"; 0.0.0.0 reaches the local host
    "100.64.0.0/10",    # carrier-grade NAT (also Alibaba Cloud metadata)
    "64:ff9b::/96",     # NAT64-embedded IPv4
    "::1/128",          # IPv6 loopback
    "fc00::/7",         # IPv6 unique local
    "fe80::/10",        # IPv6 link-local
]

[environment]
deny_vars = [
    # Cloud / IaC
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    # AI providers
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    # Source forge tokens
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    # Generic third-party SaaS
    "STRIPE_SECRET_KEY",
    "SENDGRID_API_KEY",
    "TWILIO_AUTH_TOKEN",
    "SLACK_TOKEN",
    "DOCKER_AUTH_CONFIG",
    # Database creds
    "DATABASE_URL",
    "DATABASE_PASSWORD",
    # Denyx's own server-mode credentials. When denyx-mcp is launched
    # with --policy-url / --audit-url and an --auth-token, the token
    # is in the process environment. An agent that could read these
    # variables could fetch unauthorised policies, forge audit
    # events, or impersonate the machine to the control plane. The
    # token MUST never be readable by the model — even if a project
    # policy adds DENYX_AUTH_TOKEN to allow_vars (which it shouldn't),
    # this deny wins. Same reasoning for the alternate names projects
    # might use when wiring the token into a .env file.
    "DENYX_AUTH_TOKEN",
    "DENYX_TOKEN",
    "DENYX_SERVER_TOKEN",
    "DENYX_JWT",
    "DENYX_API_KEY",
]

[subprocess]
deny_commands = [
    # ── Wholesale-bypass commands ──────────────────────────────────
    # These execute arbitrary code with arbitrary args, opaque to
    # the argv path-gate. Allowing any of them in `allow_commands`
    # nullifies Denyx's filesystem and (often) network policies for
    # whatever the binary chooses to do. Negate via `!sh` etc. only
    # if you understand the consequences — see docs/06-policy-file.md
    # "Subprocess is a privilege boundary".

    # Shell evaluators (run arbitrary -c "...")
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "csh",
    "tcsh",
    "ksh",
    "ash",
    "busybox",
    # Code interpreters with -c / -e / inline-execution flags
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "ruby",
    "perl",
    "php",
    "node",
    "nodejs",
    "deno",
    "bun",
    "lua",
    "luajit",
    "tclsh",
    "expect",
    # Generic command runners — they spawn whatever you tell them to
    # spawn, sidestepping the allow_commands list entirely
    "env",
    "xargs",
    "watch",
    "timeout",
    "nohup",
    "setsid",
    "nice",
    "ionice",
    "taskset",
    "chrt",
    # ── Filesystem destruction ─────────────────────────────────────
    "rm",
    "dd",
    "mkfs",
    "shred",
    # ── Privilege escalation ───────────────────────────────────────
    "sudo",
    "doas",
    "su",
    # ── Out-of-band network access (agent should use net.* capabilities)
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    # ── Remote shell ───────────────────────────────────────────────
    "ssh",
    "scp",
    "rsync",
    # ── Direct DB clients (force agents through a higher-level layer)
    "psql",
    "mysql",
    "redis-cli",
    "mongosh",
    "sqlite3",
    # ── Deployment tools (same reasoning)
    "kubectl",
    "helm",
    "aws",
    "gcloud",
    "az",
    "flyctl",
    "heroku",
    "terraform",
    "pulumi",
]

[subprocess.deny_args]
# `find` is otherwise a useful, non-bypassing tool, but several of
# its primaries hand control to arbitrary code or mutate the
# filesystem directly — outside the argv path-gate and the fs.*
# capability gates:
#
#   -exec / -execdir       spawn an arbitrary command
#   -ok   / -okdir         the interactive spawn variants
#   -delete                unlink matched files via find's own
#                          syscall, never touching fs.delete /
#                          delete_allow
#   -fprintf / -fprint /   write to an arbitrary path via find's
#   -fls / -fprint0        own syscall, never touching fs.write /
#                          write_allow
#
# deny_args is a substring match, so the shortest safe stem covers
# the longer variants ("-exec" matches "-execdir", "-ok" matches
# "-okdir", "-fprint" matches "-fprintf"/"-fprint0"). Read-only
# primaries (-print, -printf, -ls) are intentionally left allowed.
find = ["-exec", "-ok", "-delete", "-fprint", "-fls"]
"#;

/// Look up a preset by name. Returns the raw TOML source.
pub fn lookup(name: &str) -> Option<&'static str> {
    match name {
        "secure-defaults" => Some(SECURE_DEFAULTS),
        _ => None,
    }
}

/// All known preset names. Used in error messages.
pub fn names() -> Vec<&'static str> {
    vec!["secure-defaults"]
}
