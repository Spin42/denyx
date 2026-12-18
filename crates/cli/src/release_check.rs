//! Release-only checks. Inspect effective grants after inheritance, without
//! probing client hosts or attempting to solve arbitrary glob inclusion.
use denyx_policy::Policy;

fn glob(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

fn covered(grant: &str, deny: &str) -> bool {
    let d = deny.trim_end_matches('/');
    let g = grant.trim_end_matches('/');
    if d == g {
        return true;
    }
    let prefix = d.strip_suffix("/**").unwrap_or(d);
    !glob(prefix)
        && !prefix.is_empty()
        && g.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn host_pattern(value: &str) -> bool {
    let host = value.strip_suffix('.').unwrap_or(value);
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'*' | b'?'))
        })
}

pub fn check(p: &Policy) -> Result<(), String> {
    let f = p.file_snapshot();
    let rt = &f.runtime;
    if rt.max_seconds == Some(0) {
        return Err("runtime.max_seconds must be positive".into());
    }
    if rt.max_total_calls == Some(0) {
        return Err("runtime.max_total_calls must be positive".into());
    }
    if rt.max_callstack_size == Some(0) {
        return Err("runtime.max_callstack_size must be positive".into());
    }
    for (cap, n) in &rt.max_calls_per_capability {
        if rt.max_total_calls.is_some_and(|total| *n > total) || p.check_function(cap).is_err() {
            return Err(
                "runtime.max_calls_per_capability exceeds the total or names a disabled capability"
                    .into(),
            );
        }
    }
    let fs = &f.filesystem;
    for (field, grants) in [
        ("read_allow", &fs.read_allow),
        ("write_allow", &fs.write_allow),
        ("delete_allow", &fs.delete_allow),
        ("local_only_read", &fs.local_only_read),
    ] {
        for (i, g) in grants.iter().enumerate() {
            if g.trim().is_empty()
                || g.chars().any(char::is_control)
                || g.trim() != g
                || g.split('/').any(|s| s == "..")
            {
                return Err(format!(
                    "filesystem.{field} entry {} needs a valid path without parent traversal",
                    i + 1
                ));
            }
            if fs.deny.iter().any(|d| covered(g, d))
                || (!glob(g)
                    && g.contains('/')
                    && matches!(
                        p.check_fs_with_rule(g.as_ref(), denyx_policy::FsAction::Read)
                            .1
                             .0,
                        "filesystem.deny" | "filesystem.platform_deny"
                    ))
            {
                return Err(format!(
                    "filesystem.{field} entry {} is blocked by a filesystem deny rule",
                    i + 1
                ));
            }
        }
    }
    let net = &f.network;
    for (field, grants) in [
        ("http_get_allow", &net.http_get_allow),
        ("http_post_allow", &net.http_post_allow),
        ("http_put_allow", &net.http_put_allow),
        ("http_patch_allow", &net.http_patch_allow),
        ("http_delete_allow", &net.http_delete_allow),
        ("local_only_hosts", &net.local_only_hosts),
    ] {
        for (i, g) in grants.iter().enumerate() {
            let host = g.trim_end_matches('.').to_ascii_lowercase();
            if !host_pattern(g) || !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
                return Err(format!("network.{field} entry {} needs a host or scoped host pattern without a URL, port or credentials",i+1));
            }
            if net.deny_hosts.iter().any(|d| {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                d == host
                    || d == "*"
                    || d.strip_prefix("*.")
                        .is_some_and(|suffix| host.ends_with(&format!(".{suffix}")))
            }) || (host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| p.check_resolved_ip("http_get", &host, ip).is_err()))
            {
                return Err(format!(
                    "network.{field} entry {} is blocked by a network deny rule",
                    i + 1
                ));
            }
        }
    }
    let env = &f.environment;
    for g in env.allow_vars.iter().chain(&env.local_only_vars) {
        if g.trim().is_empty() || p.check_env_read(g).is_err() {
            return Err("environment.allow_vars or local_only_vars includes an empty, denied or reserved variable".into());
        }
    }
    let commands = &f.subprocess;
    for g in commands
        .allow_commands
        .iter()
        .chain(&commands.local_only_commands)
    {
        if g.trim().is_empty() || p.check_subprocess_command(g).is_err() {
            return Err("subprocess.allow_commands or local_only_commands includes an empty or denied command".into());
        }
    }
    Ok(())
}
