//! Shared operator configuration for explicit CLI, hook and MCP invocations.
use crate::provider::Revision;
use crate::{delivery::Delivery, AuditEvent, AuditSink, JsonlAuditSink, Policy};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

pub const SETTINGS: &str = ".claude/settings.local.json";
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Feature {
    Observe,
    Audit,
    Policy,
    Enforce,
    Approval,
    Reporting,
    Sandbox,
    Privacy,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub remote_policy: bool,
    #[serde(default)]
    pub layered: bool,
    pub version: u8,
    pub policy: PathBuf,
    pub features: BTreeMap<Feature, bool>,
}

impl Feature {
    pub const ALL: [Self; 8] = [
        Self::Observe,
        Self::Audit,
        Self::Policy,
        Self::Enforce,
        Self::Approval,
        Self::Reporting,
        Self::Sandbox,
        Self::Privacy,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Audit => "audit",
            Self::Policy => "policy",
            Self::Enforce => "enforce",
            Self::Approval => "approval",
            Self::Reporting => "reporting",
            Self::Sandbox => "sandbox",
            Self::Privacy => "privacy",
        }
    }
}
impl std::str::FromStr for Feature {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|f| f.name() == s)
            .ok_or_else(|| format!("expected one of {}", Self::ALL.map(Self::name).join(", ")))
    }
}
impl Config {
    pub fn enabled(&self, key: Feature) -> bool {
        self.features[&key]
    }
    pub fn mode(&self) -> &'static str {
        use Feature::*;
        if self.enabled(Enforce) {
            if self.enabled(Sandbox) && self.enabled(Privacy) {
                "strict"
            } else {
                "protect"
            }
        } else if self.enabled(Policy) {
            "advisor"
        } else {
            "observe"
        }
    }
    pub fn validate(&self) -> Result<()> {
        use Feature::*;
        ensure!(
            !self.layered || self.remote_policy,
            "layered policy requires a managed base"
        );
        ensure!(self.version == 1, "unsupported configuration version");
        ensure!(
            self.features.len() == Feature::ALL.len(),
            "missing feature flag"
        );
        ensure!(
            !self.enabled(Enforce) || self.enabled(Policy),
            "enforce requires policy"
        );
        ensure!(
            !(self.enabled(Approval) || self.enabled(Sandbox) || self.enabled(Privacy))
                || self.enabled(Enforce),
            "approval, sandbox and privacy require enforcement"
        );
        ensure!(
            self.enabled(Observe) || self.enabled(Enforce),
            "enable observation or enforcement"
        );
        ensure!(
            !self.enabled(Observe) || !(self.enabled(Sandbox) || self.enabled(Privacy)),
            "native hooks cannot provide runtime sandbox or privacy. Use the strict profile for scripts"
        );
        ensure!(
            cfg!(feature = "runtime") || self.enabled(Observe),
            "this build has no script runtime"
        );
        if self.enabled(Reporting) {
            let url = crate::team::endpoint("audit")?;
            crate::audit::validate_control_endpoint(&url, crate::team::token().is_some())?;
        }
        Ok(())
    }
}

pub struct Setup {
    pub config: Config,
    pub root: PathBuf,
    pub policy: Option<Policy>,
    pub revision: Revision,
}

pub fn read(path: &Path) -> Result<Config> {
    ensure!(
        !path.is_symlink(),
        "operator configuration cannot be a symbolic link"
    );
    let config: Config = toml::from_str(&fs::read_to_string(path).with_context(|| {
        format!(
            "read {}. Start with denyx init --profile observe",
            path.display()
        )
    })?)?;
    ensure!(
        config.features.len() == Feature::ALL.len() && config.version == 1,
        "unknown version or missing feature flag"
    );
    Ok(config)
}

impl Setup {
    pub fn load(path: &Path) -> Result<Self> {
        Self::resolve(path, read(path)?)
    }
    pub fn resolve(path: &Path, config: Config) -> Result<Self> {
        config.validate()?;
        let path = std::path::absolute(path)?;
        let root = path
            .parent()
            .context("missing config directory")?
            .canonicalize()?;
        let policy_path = root.join(&config.policy);
        let mut revision = Revision::default();
        let policy = if config.enabled(Feature::Policy) {
            let policy = if config.remote_policy {
                let url = crate::team::endpoint("policy")?;
                let (policy, stamp) =
                    crate::provider::fetch(&url, crate::team::token().as_deref(), &root)?;
                revision = stamp;
                policy.guard_self_writable(&policy_path)?;
                if config.layered {
                    restrict(policy, &policy_path, &mut revision)?
                } else {
                    policy
                }
            } else {
                ensure!(
                    !policy_path.is_symlink(),
                    "policy cannot be a symbolic link"
                );
                let policy = Policy::load(&policy_path).context("load profile policy")?;
                revision = Revision::local(&policy, "local")?;
                policy
            };
            crate::team::guard(&policy)?;
            policy.guard_self_writable(&path)?;
            policy.guard_self_writable(&root.join(SETTINGS))?;
            if config.enabled(Feature::Audit) {
                policy.guard_audit_log(&root.join(LOG))?;
                policy.guard_audit_log(&root.join(LOG).with_extension("lock"))?;
            }
            if config.enabled(Feature::Privacy) {
                ensure!(
                    policy.no_output_after_local_only_read(),
                    "privacy requires [runtime].no_output_after_local_only_read = true"
                );
            }
            if config.enabled(Feature::Sandbox) && policy.check_function("subprocess.exec").is_ok()
            {
                ensure!(
                    matches!(
                        policy.sandbox_mode(),
                        denyx_policy::SandboxMode::Landlock | denyx_policy::SandboxMode::Bwrap
                    ),
                    "sandbox requires an explicit confined subprocess backend or no child grant"
                );
                policy.guard_sandbox_available()?;
            }
            Some(policy)
        } else {
            None
        };
        Ok(Self {
            config,
            revision,
            root,
            policy,
        })
    }

    pub fn execution_policy(&self) -> Result<&Policy> {
        ensure!(
            self.enabled(Feature::Enforce),
            "script execution requires enforcement. Use hook for observation or advice"
        );
        self.policy.as_ref().context("missing policy")
    }
    pub fn enabled(&self, key: Feature) -> bool {
        self.config.enabled(key)
    }
    #[cfg(feature = "runtime")]
    pub fn sink(&self) -> Result<std::sync::Arc<dyn crate::AuditSink>> {
        Ok(std::sync::Arc::new(destinations(self)?))
    }
}

pub const LOG: &str = ".denyx/events.jsonl";

pub fn fingerprint(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

pub struct Sinks {
    revision: Revision,
    local: Option<PathBuf>,
    remote: Option<Delivery>,
    mode: &'static str,
}

impl Sinks {
    pub fn send(&self, mut event: AuditEvent) -> Result<()> {
        self.revision.stamp(&mut event);
        event.annotate(self.mode, true);
        let local = (|| -> Result<()> {
            if let Some(path) = &self.local {
                // Every hook runs in its own process. Serialize tail lookup and append.
                let lock = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path.with_extension("lock"))?;
                fs2::FileExt::lock_exclusive(&lock)?;
                JsonlAuditSink::file(path)?.try_emit(event.clone())?;
            }
            Ok(())
        })();
        if self.local.is_none() && self.remote.is_none() && crate::delivery::blocking()? {
            anyhow::bail!("no audit destination configured");
        }
        if let Some(remote) = &self.remote {
            remote.send(event)?;
        }
        local
    }
}

impl AuditSink for Sinks {
    fn try_emit(&self, event: AuditEvent) -> Result<()> {
        self.send(event)
    }
    fn emit(&self, e: AuditEvent) {
        if let Err(err) = self.send(e) {
            eprintln!("denyx audit gap: {err}");
        }
    }
}

pub fn destinations(setup: &Setup) -> Result<Sinks> {
    let local = if setup.enabled(Feature::Audit) {
        let path = setup.root.join(LOG);
        ensure!(
            !setup.root.join(".denyx").is_symlink()
                && !path.is_symlink()
                && !path.with_extension("lock").is_symlink(),
            "refusing symbolic link in audit paths"
        );
        fs::create_dir_all(setup.root.join(".denyx"))?;
        let ignore = setup.root.join(".denyx/.gitignore");
        if !ignore.try_exists()? {
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(ignore)
            {
                Ok(mut file) => std::io::Write::write_all(&mut file, b"*\n")?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        Some(path)
    } else {
        None
    };
    let remote = setup
        .enabled(Feature::Reporting)
        .then(|| {
            Delivery::new(
                &crate::team::endpoint("audit")?,
                crate::team::token().as_deref(),
                setup.policy.as_ref(),
            )
        })
        .transpose()?;
    Ok(Sinks {
        revision: setup.revision.clone(),
        local,
        remote,
        mode: setup.config.mode(),
    })
}

/// Only additive deny lists. Never deserialize a second full policy here.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Restrictions {
    deny_paths: Vec<String>,
    deny_hosts: Vec<String>,
    deny_ips: Vec<String>,
    deny_vars: Vec<String>,
    deny_commands: Vec<String>,
}
fn restrict(base: Policy, path: &Path, revision: &mut Revision) -> Result<Policy> {
    ensure!(
        !path.is_symlink(),
        "restriction file cannot be a symbolic link"
    );
    let r: Restrictions = toml::from_str(&fs::read_to_string(path)?)?;
    let mut f = base.file_snapshot().clone();
    for (list, extra) in [
        (&mut f.filesystem.deny, r.deny_paths),
        (&mut f.network.deny_hosts, r.deny_hosts),
        (&mut f.network.deny_ips, r.deny_ips),
        (&mut f.environment.deny_vars, r.deny_vars),
        (&mut f.subprocess.deny_commands, r.deny_commands),
    ] {
        ensure!(
            extra
                .iter()
                .all(|v| !v.trim().is_empty() && !v.starts_with('!')),
            "invalid deny entry"
        );
        list.extend(extra);
    }
    let policy = Policy::from_file(f, base.root().to_owned())?;
    revision.policy_source = "layered".into();
    revision.effective_revision = Some(Revision::local(&policy, "layered")?.policy_revision);
    Ok(policy)
}
