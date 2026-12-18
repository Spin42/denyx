//! Only manage the exact generated hook group. Leave other host permissions alone.
use super::{save, Feature, Setup};
use anyhow::{ensure, Context, Result};
use denyx_host::profile::SETTINGS;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn group(path: &Path) -> Result<Value> {
    let quote = |p: &Path| -> Result<String> {
        let s = p.to_str().context("hook paths must be UTF-8")?;
        Ok(format!("'{}'", s.replace('\'', "'\"'\"'")))
    };
    let cmd = format!(
        "{} hook --config {}",
        quote(&std::env::current_exe()?)?,
        quote(&std::path::absolute(path)?)?
    );
    Ok(json!({"matcher":"","hooks":[{"type":"command","command":cmd}]}))
}
fn document(root: &Path) -> Result<Value> {
    let path = root.join(SETTINGS);
    ensure!(
        !root.join(".claude").is_symlink() && !path.is_symlink(),
        "refusing symbolic link in host settings"
    );
    if !path.try_exists()? {
        return Ok(json!({}));
    }
    let doc: Value = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        doc.is_object()
            && doc.get("hooks").is_none_or(Value::is_object)
            && doc.pointer("/hooks/PreToolUse").is_none_or(Value::is_array),
        "unexpected Claude hook configuration"
    );
    Ok(doc)
}
pub(super) fn installed(root: &Path, path: &Path) -> Result<bool> {
    let expected = group(path)?;
    Ok(document(root)?["hooks"]["PreToolUse"]
        .as_array()
        .is_some_and(|a| a.contains(&expected)))
}
pub(super) fn change(path: &Path, install: bool) -> Result<()> {
    ensure!(
        cfg!(unix),
        "automatic Claude hook setup requires a POSIX shell"
    );
    let path = std::path::absolute(path)?;
    let root = path.parent().context("missing config directory")?;
    if install {
        let setup = Setup::load(&path)?;
        ensure!(
            setup.enabled(Feature::Observe),
            "runtime-only configuration cannot attach a native hook"
        );
    }
    let settings = root.join(SETTINGS);
    let mut doc = document(root)?;
    let entry = group(&path)?;
    if !install && !installed(root, &path)? {
        return Ok(());
    }
    if doc["hooks"]["PreToolUse"].is_null() {
        doc["hooks"]["PreToolUse"] = json!([]);
    }
    let entries = doc["hooks"]["PreToolUse"]
        .as_array_mut()
        .context("expected hook list")?;
    entries.retain(|v| v != &entry);
    if install {
        entries.push(entry);
    }
    if entries.is_empty() {
        let hooks = doc["hooks"].as_object_mut().unwrap();
        hooks.remove("PreToolUse");
        if hooks.is_empty() {
            doc.as_object_mut().unwrap().remove("hooks");
        }
    }
    fs::create_dir_all(root.join(".claude"))?;
    save(
        &settings,
        &serde_json::to_vec_pretty(&doc)?,
        settings.try_exists()?,
    )?;
    println!("Updated {}. Restart Claude Code and check /hooks. Only delivered PreToolUse requests are visible.",settings.display());
    Ok(())
}
