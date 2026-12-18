//! One remote policy loader for native hooks, CLI scripts and MCP.
use crate::{AuditEvent, AuditSink, Policy};
use anyhow::{ensure, Context, Result};
use denyx_policy::PolicyFile;
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Revision {
    pub policy_version: Option<u64>,
    pub expires_at: Option<i64>,
    pub offline: bool,
    pub verified: bool,
    pub policy_source: String,
    pub policy_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_revision: Option<String>,
}
impl Revision {
    pub fn stamp(&self, event: &mut AuditEvent) {
        if event.meta.revision.policy_source != "unavailable" {
            event.meta.revision = self.clone();
        }
    }
    pub fn from_path(policy: &Policy, path: Option<&Path>) -> Result<Self> {
        Self::local(policy, if path.is_some() { "local" } else { "builtin" })
    }
    pub fn local(policy: &Policy, source: &str) -> Result<Self> {
        // Serialize the loaded snapshot rather than reading a possibly changed file.
        let snapshot = serde_json::to_value(policy.file_snapshot())?;
        Ok(Self {
            policy_source: source.into(),
            policy_revision: crate::profile::fingerprint(&snapshot.to_string()),
            ..Default::default()
        })
    }
    pub fn wrap(self, inner: Arc<dyn AuditSink>) -> Arc<dyn AuditSink> {
        Arc::new(Stamped {
            inner,
            revision: self,
        })
    }
}
struct Stamped {
    inner: Arc<dyn AuditSink>,
    revision: Revision,
}
impl AuditSink for Stamped {
    fn emit(&self, event: AuditEvent) {
        if let Err(e) = self.try_emit(event) {
            eprintln!("AUDIT GAP: {e}");
        }
    }
    fn try_emit(&self, mut event: AuditEvent) -> Result<()> {
        self.revision.stamp(&mut event);
        event.annotate(
            "enforce",
            crate::team::endpoint("audit").is_ok() || std::env::var_os("DENYX_TELEMETRY").is_some(),
        );
        self.inner.try_emit(event)
    }
}
fn policy_request(url: &str, auth_token: Option<&str>) -> anyhow::Result<ureq::Request> {
    crate::audit::validate_control_endpoint(url, auth_token.is_some())?;
    let agent = crate::team::agent(5);
    let mut req = agent.get(url).set("Denyx-Protocol", crate::team::VERSION);
    if let Some(t) = auth_token {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    Ok(req)
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    source: String,
    fetched: i64,
    version: Option<u64>,
    expires: Option<i64>,
    signature: Option<String>,
    body: String,
}
fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
fn unhex(s: &str, n: usize) -> Result<Vec<u8>> {
    ensure!(
        s.len() == 2 * n && s.is_ascii(),
        "invalid key or signature length"
    );
    (0..n)
        .map(|i| Ok(u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?))
        .collect()
}
const LIMIT: u64 = 1024 * 1024;
impl Snapshot {
    fn read(resp: ureq::Response, source: String) -> Result<Self> {
        ensure!(resp.status() == 200, "expected HTTP 200 policy");
        crate::team::check_protocol(&resp)?;
        let version = resp.header("Denyx-Version").map(str::parse).transpose()?;
        let expires = resp.header("Denyx-Expires").map(str::parse).transpose()?;
        let signature = resp.header("Denyx-Signature").map(String::from);
        let mut body = String::new();
        resp.into_reader()
            .take(LIMIT + 1)
            .read_to_string(&mut body)?;
        Ok(Self {
            source,
            fetched: now(),
            version,
            expires,
            signature,
            body,
        })
    }
    fn verify(&self, key: Option<&str>) -> Result<String> {
        ensure!(
            !self.body.trim().is_empty() && self.body.len() <= LIMIT as usize,
            "empty or oversized policy"
        );
        ensure!(self.expires.map_or(true, |t| t > now()), "expired policy");
        let digest = crate::profile::fingerprint(&self.body);
        if let Some(key) = key {
            let msg = format!(
                "denyx-policy-v1\n{}\n{}\n{digest}\n",
                self.version.context("missing version")?,
                self.expires.context("missing expiry")?
            );
            let sig = unhex(self.signature.as_deref().context("missing signature")?, 64)?;
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, unhex(key, 32)?)
                .verify(msg.as_bytes(), &sig)
                .map_err(|_| anyhow::anyhow!("invalid policy signature"))?;
        }
        Ok(digest)
    }
}
impl Revision {
    pub fn expired(&self) -> bool {
        self.expires_at.is_some_and(|t| t <= now())
    }
    pub fn acknowledge(&self) -> Result<()> {
        ensure!(!self.expired(), "policy expired before use");
        if !self.offline && matches!(self.policy_source.as_str(), "remote" | "layered") {
            crate::delivery::mark("policy");
        }
        if !self.offline && self.policy_version.is_some() && crate::team::identity().is_some() {
            if let Err(e) = crate::team::ack(self) {
                if crate::team::identity().is_some_and(|id| id.managed) {
                    return Err(e).context("managed policy acknowledgement required");
                }
                eprintln!("denyx: policy acknowledgement failed: {e}");
            }
        }
        ensure!(!self.expired(), "policy expired during acknowledgement");
        Ok(())
    }
}

pub fn fetch(url: &str, token: Option<&str>, root: &Path) -> Result<(Policy, Revision)> {
    let key = std::env::var_os("DENYX_POLICY_KEY")
        .map(|v| {
            v.into_string()
                .map_err(|_| anyhow::anyhow!("invalid policy key"))
        })
        .transpose()?;
    let seconds = std::env::var("DENYX_OFFLINE_SECONDS").unwrap_or_default();
    let ttl: i64 = if seconds.is_empty() {
        0
    } else {
        seconds.parse()?
    };
    ensure!((0..=31536000).contains(&ttl), "invalid offline window");
    let cache = if ttl > 0 {
        ensure!(key.is_some(), "offline mode requires DENYX_POLICY_KEY");
        let path = PathBuf::from(
            std::env::var_os("DENYX_POLICY_CACHE").context("missing DENYX_POLICY_CACHE")?,
        );
        ensure!(
            path.is_absolute() && !path.is_symlink(),
            "unsafe policy cache"
        );
        Some(path)
    } else {
        None
    };
    let source = crate::profile::fingerprint(&format!(
        "{}\n{}",
        url,
        crate::team::identity().map_or("", |i| &i.client_id)
    ));
    let (snap, offline) = match policy_request(url, token)?.call() {
        Ok(resp) => (Snapshot::read(resp, source)?, false),
        Err(ureq::Error::Status(code, _)) => anyhow::bail!("policy fetch returned HTTP {code}"),
        Err(ureq::Error::Transport(_)) => {
            let path = cache.as_ref().context("policy fetch failed")?;
            let s: Snapshot = serde_json::from_reader(std::fs::File::open(path)?.take(8 * LIMIT))?;
            ensure!(
                s.source == source && s.fetched <= now() && s.fetched > now() - ttl,
                "stale or unrelated policy cache"
            );
            (s, true)
        }
    };
    let digest = snap.verify(key.as_deref())?;
    let body = &snap.body;
    let file = PolicyFile::from_toml_str(body)
        .context("invalid remote policy")?
        .resolve_inheritance()?;
    let policy = Policy::from_file(file, root.canonicalize()?)?;
    // A later file-based session may trust the local project policy.
    policy.guard_self_writable(&policy.root().join("denyx.toml"))?;
    policy.guard_self_writable(std::path::Path::new("/etc/denyx/.env"))?;
    if let Some(home) = std::env::var_os("HOME") {
        policy.guard_self_writable(&PathBuf::from(home).join(".config/denyx/.env"))?;
    }

    policy.guard_sandbox_available()?;
    crate::team::guard(&policy)?;
    if let Some(path) = cache {
        policy.guard_audit_log(&path)?;
        if !offline {
            let mut tmp =
                tempfile::NamedTempFile::new_in(path.parent().context("missing cache parent")?)?;
            serde_json::to_writer(&mut tmp, &snap)?;
            tmp.as_file().sync_all()?;
            tmp.persist(path)?;
        }
    }
    Ok((
        policy,
        Revision {
            policy_source: "remote".into(),
            policy_revision: digest,
            policy_version: snap.version,
            offline,
            verified: key.is_some(),
            expires_at: if offline {
                Some(snap.expires.unwrap().min(snap.fetched + ttl))
            } else {
                snap.expires
            },
            ..Default::default()
        },
    ))
}
#[test]
fn policy_request_credentials_require_https() {
    let req = policy_request("https://policy.invalid/", Some("fixture")).unwrap();
    assert_eq!(req.header("Authorization"), Some("Bearer fixture"));
    assert!(policy_request("http://127.0.0.1/", Some("fixture")).is_err());
    assert!(policy_request("https://user:password@policy.invalid/", None).is_err());
}
