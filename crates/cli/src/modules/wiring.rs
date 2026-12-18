//! Project-local native observation. Never grant permissions or replace other hooks.
use super::{save, Feature, Setup};
use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NativeHost {
    Claude,
    Codex,
    Hermes,
    Opencode,
    Openclaude,
}

impl NativeHost {
    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Hermes => "hermes",
            Self::Opencode => "opencode",
            Self::Openclaude => "openclaude",
        }
    }
    fn relative(self) -> &'static str {
        match self {
            Self::Claude => denyx_host::profile::SETTINGS,
            Self::Codex => ".codex/hooks.json",
            Self::Openclaude => ".openclaude/settings.local.json",
            Self::Hermes => ".hermes/config.yaml",
            Self::Opencode => ".opencode/plugins/denyx-observe.js",
        }
    }
    fn settings(self, root: &Path) -> Result<PathBuf> {
        let mut path = root.to_path_buf();
        for part in Path::new(self.relative()) {
            path.push(part);
            ensure!(
                !path.is_symlink(),
                "refusing symbolic link in host settings: {}",
                path.display()
            );
        }
        Ok(path)
    }
}

fn command(host: NativeHost, path: &Path) -> Result<String> {
    let quote = |p: &Path| -> Result<String> {
        let s = p.to_str().context("hook paths must be UTF-8")?;
        Ok(format!("'{}'", s.replace('\'', "'\"'\"'")))
    };
    let mut cmd = format!(
        "{} hook --config {}",
        quote(&std::env::current_exe()?)?,
        quote(&std::path::absolute(path)?)?
    );
    if host != NativeHost::Claude {
        cmd.push_str(&format!(" --host {}", host.name()));
    }
    Ok(cmd)
}

fn group(host: NativeHost, path: &Path) -> Result<Value> {
    let matcher = match host {
        NativeHost::Claude => "",
        NativeHost::Codex => ".*",
        _ => "*",
    };
    Ok(json!({"matcher":matcher,"hooks":[{"type":"command","command":command(host,path)?}]}))
}

fn document(path: &Path) -> Result<Value> {
    if !path.try_exists()? {
        return Ok(json!({}));
    }
    let doc: Value = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        doc.is_object()
            && doc.get("hooks").is_none_or(Value::is_object)
            && doc.pointer("/hooks/PreToolUse").is_none_or(Value::is_array),
        "unexpected hook configuration in {}",
        path.display()
    );
    Ok(doc)
}

fn plugin(path: &Path) -> Result<String> {
    let exe = serde_json::to_string(&std::env::current_exe()?)?;
    let config = serde_json::to_string(&std::path::absolute(path)?)?;
    Ok(include_str!("opencode.js").replace(
        "DENYX_ARGS",
        &format!(r#"{exe}, ["hook", "--config", {config}, "--host", "opencode"]"#),
    ))
}

fn hermes_block(path: &Path) -> Result<String> {
    let cmd = serde_json::to_string(&command(NativeHost::Hermes, path)?)?;
    Ok(format!("\n# Denyx native observation\nhooks:\n  pre_tool_call:\n    - command: {cmd}\n      timeout: 10\n"))
}

pub(super) fn installed(host: NativeHost, root: &Path, path: &Path) -> Result<bool> {
    let settings = host.settings(root)?;
    if !settings.try_exists()? {
        return Ok(false);
    }
    match host {
        NativeHost::Opencode => Ok(fs::read_to_string(settings)? == plugin(path)?),
        NativeHost::Hermes => Ok(fs::read_to_string(settings)?.contains(&hermes_block(path)?)),
        _ => {
            let expected = group(host, path)?;
            Ok(document(&settings)?["hooks"]["PreToolUse"]
                .as_array()
                .is_some_and(|a| a.contains(&expected)))
        }
    }
}

pub(super) fn connections(
    root: &Path,
    path: &Path,
) -> Result<std::collections::BTreeMap<&'static str, bool>> {
    NativeHost::value_variants()
        .iter()
        .map(|&host| Ok((host.name(), installed(host, root, path)?)))
        .collect()
}

pub(super) fn change(host: NativeHost, path: &Path, install: bool) -> Result<()> {
    ensure!(cfg!(unix), "automatic hook setup requires a POSIX host");
    let path = std::path::absolute(path)?;
    let root = path.parent().context("missing config directory")?;
    if install {
        let setup = Setup::load(&path)?;
        ensure!(
            setup.enabled(Feature::Observe),
            "runtime-only configuration cannot attach a native hook"
        );
        ensure!(
            host == NativeHost::Claude || !setup.enabled(Feature::Policy),
            "{} native hook requires Observe mode",
            host.name()
        );
    }
    let settings = host.settings(root)?;
    if installed(host, root, &path)? == install {
        return Ok(());
    }
    let exists = settings.try_exists()?;
    let bytes = match host {
        NativeHost::Opencode if !install => {
            fs::remove_file(&settings)?;
            println!("Removed {}. Restart OpenCode.", settings.display());
            return Ok(());
        }
        NativeHost::Opencode => {
            ensure!(!exists, "refusing to overwrite an existing plugin");
            plugin(&path)?.into_bytes()
        }
        NativeHost::Hermes => {
            let mut text = if exists {
                fs::read_to_string(&settings)?
            } else {
                String::new()
            };
            let block = hermes_block(&path)?;
            if install {
                let doc: yaml_serde::Value = yaml_serde::from_str(&text)?;
                ensure!(
                    doc.is_null() || doc.as_mapping().is_some_and(|m| !m.contains_key("hooks")),
                    "existing Hermes hooks or unsupported YAML; configure pre_tool_call manually"
                );
                text.push_str(&block);
                let merged: yaml_serde::Value = yaml_serde::from_str(&text)?;
                ensure!(
                    merged["hooks"]["pre_tool_call"][0]["command"].as_str()
                        == Some(command(host, &path)?.as_str()),
                    "cannot safely add Hermes hook"
                );
            } else {
                let doc: yaml_serde::Value = yaml_serde::from_str(&text)?;
                let generated: yaml_serde::Value = yaml_serde::from_str(&block)?;
                ensure!(
                    doc["hooks"] == generated["hooks"],
                    "Hermes hooks changed; remove the Denyx entry manually"
                );
                text = text.replacen(&block, "", 1);
                let _: yaml_serde::Value = yaml_serde::from_str(&text)?;
            }
            text.into_bytes()
        }
        _ => {
            let mut doc = document(&settings)?;
            let entry = group(host, &path)?;
            if doc["hooks"]["PreToolUse"].is_null() {
                doc["hooks"]["PreToolUse"] = json!([]);
            }
            let entries = doc["hooks"]["PreToolUse"]
                .as_array_mut()
                .context("expected hook list")?;
            if install {
                entries.push(entry);
            } else {
                entries.retain(|v| v != &entry);
            }
            if entries.is_empty() {
                let hooks = doc["hooks"].as_object_mut().unwrap();
                hooks.remove("PreToolUse");
                if hooks.is_empty() {
                    doc.as_object_mut().unwrap().remove("hooks");
                }
            }
            serde_json::to_vec_pretty(&doc)?
        }
    };
    fs::create_dir_all(settings.parent().unwrap())?;
    save(&settings, &bytes, exists)?;
    println!(
        "Updated {}. Restart the client and verify a request with denyx history.",
        settings.display()
    );
    if host == NativeHost::Hermes && install {
        println!(
            "Launch with HERMES_HOME={} and review the hook consent prompt.",
            settings.parent().unwrap().display()
        );
    }
    Ok(())
}
