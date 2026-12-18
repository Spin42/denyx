//! Project Codex TOML and isolated Hermes home YAML. Installing an MCP
//! server does not restrict the host's built-in tools.
use crate::host_config::{build_command_and_args, Existing, Host, Opts, Platform};
use anyhow::{ensure, Context, Result};
use std::path::Path;
use toml_edit::{value, Array, DocumentMut, Table};

pub fn generate(host: Host, dir: &Path, opts: &Opts, mode: Existing, dry: bool) -> Result<()> {
    let relative = match host {
        Host::Codex => ".codex/config.toml",
        Host::Hermes => ".hermes/config.yaml",
        _ => unreachable!(),
    };
    let path = dir.join(relative);
    // Dry runs print only the generated entry. Existing files can contain credentials.
    let input = if !dry && mode == Existing::Merge && path.try_exists()? {
        std::fs::read_to_string(&path)?
    } else {
        String::new()
    };
    let mut opts = opts.clone();
    if opts.platform == Platform::Native {
        opts.policy_path = opts.policy_path.canonicalize()?;
        opts.audit_log_path = std::path::absolute(dir.join(&opts.audit_log_path))?;
        if Path::new(&opts.denyx_mcp_binary).components().count() > 1 {
            opts.denyx_mcp_binary = std::path::absolute(&opts.denyx_mcp_binary)?
                .display()
                .to_string();
        }
    }
    let (cmd, args) = build_command_and_args(&opts);
    let env = crate::host_config::control_env(&opts);
    let conflict = "--strict-mcp refuses other MCP servers";
    let body = if host == Host::Codex {
        let mut doc = input.parse::<DocumentMut>().context("parse Codex TOML")?;
        let servers = doc
            .entry("mcp_servers")
            .or_insert(toml_edit::table())
            .as_table_like_mut()
            .context("expected mcp_servers table")?;
        ensure!(
            !opts.strict_mcp || servers.iter().all(|(k, _)| k == "denyx"),
            conflict
        );
        let mut entry = Table::new();
        entry["command"] = value(cmd);
        entry["args"] = value(args.into_iter().collect::<Array>());
        entry["required"] = value(true);
        if !env.is_empty() {
            let mut vars = Table::new();
            for (key, val) in env {
                vars[key] = value(val);
            }
            entry["env"] = toml_edit::Item::Table(vars);
        }
        servers.insert("denyx", toml_edit::Item::Table(entry));
        doc.to_string()
    } else {
        use yaml_serde::{Mapping, Value};
        let mut doc: Mapping = yaml_serde::from_str(if input.trim().is_empty() {
            "{}"
        } else {
            &input
        })
        .context("parse Hermes YAML")?;
        let servers = doc
            .entry(Value::from("mcp_servers"))
            .or_insert(Value::Mapping(Mapping::new()))
            .as_mapping_mut()
            .context("expected mcp_servers mapping")?;
        ensure!(
            !opts.strict_mcp || servers.keys().all(|k| k.as_str() == Some("denyx")),
            conflict
        );
        let mut entry = Mapping::new();
        entry.insert("command".into(), cmd.into());
        entry.insert("args".into(), yaml_serde::to_value(args)?);
        if !env.is_empty() {
            entry.insert("env".into(), yaml_serde::to_value(env)?);
        }
        servers.insert("denyx".into(), Value::Mapping(entry));
        yaml_serde::to_string(&doc)?
    };
    if dry {
        println!("# {relative}\n{body}");
    } else {
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, body)?;
        eprintln!(
            "Wrote {}. MCP only. Host tools retain their own permissions.",
            path.display()
        );
        if host == Host::Hermes {
            eprintln!(
                "Launch with HERMES_HOME set to {}",
                path.parent().unwrap().canonicalize()?.display()
            );
        }
    }
    Ok(())
}

/// Check every selected host before the first write. Never adopt endpoints
/// from project files as trusted input to a newly generated configuration.
pub fn check_team_routes(host: Host, dir: &Path, opts: &Opts) -> Result<()> {
    let relative = match host {
        Host::Claude => ".mcp.json",
        Host::Opencode => "opencode.json",
        Host::Codex => ".codex/config.toml",
        Host::Hermes => ".hermes/config.yaml",
        Host::Continue => ".continue/config.json",
        Host::Cursor => ".cursor/mcp.json",
        Host::Copilot => ".vscode/settings.json",
        Host::Cline => return Ok(()),
    };
    let path = dir.join(relative);
    if !path.try_exists()? {
        return Ok(());
    }
    let body = std::fs::read_to_string(&path)?;
    if body.trim().is_empty() {
        return Ok(());
    }
    let value: serde_json::Value = match host {
        Host::Codex => toml::from_str(&body)?,
        Host::Hermes => yaml_serde::from_str(&body)?,
        _ => serde_json::from_str(&body)?,
    };
    let env = match host {
        Host::Codex | Host::Hermes => value.pointer("/mcp_servers/denyx/env"),
        Host::Opencode => value.pointer("/mcp/denyx/environment"),
        Host::Copilot => value.pointer("/chat.mcp.servers/denyx/env"),
        Host::Continue => value["mcpServers"]
            .as_array()
            .and_then(|a| a.iter().find(|e| e["name"] == "denyx"))
            .and_then(|entry| entry.get("env")),
        _ => value.pointer("/mcpServers/denyx/env"),
    };
    if let Some(vars) = env {
        for (key, supplied) in [
            ("DENYX_POLICY_URL", &opts.policy_url),
            ("DENYX_AUDIT_URL", &opts.audit_url),
        ] {
            ensure!(vars.get(key).is_none() || supplied.is_some(),
                "refusing to remove {key} from {relative}. Supply the endpoint again or use --reset-team to remove omitted endpoints");
        }
    }
    Ok(())
}
