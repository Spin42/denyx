//! Operator-selected enrollment. Neither the credential nor the TLS trust
//! anchor comes from a project file. Initialize before processing requests.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

pub const VERSION: &str = "2.1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub client_id: String,
    pub organization: String,
    pub project: String,
    pub machine: String,
    pub harness: String,
    pub protocol: String,
    #[serde(default)]
    pub managed: bool,
}
#[derive(Serialize, Deserialize)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    origin: String,
    token: String,
    ca: Option<String>,
    identity: Identity,
}
struct Active {
    record: Record,
    tls: Option<Arc<rustls::ClientConfig>>,
    path: PathBuf,
}
static ACTIVE: OnceLock<Active> = OnceLock::new();

pub fn identity() -> Option<&'static Identity> {
    ACTIVE.get().map(|a| &a.record.identity)
}
pub fn token() -> Option<String> {
    ACTIVE
        .get()
        .map(|a| a.record.token.clone())
        .or_else(|| std::env::var("DENYX_AUTH_TOKEN").ok())
}
pub fn endpoint(kind: &str) -> Result<String> {
    if let Some(active) = ACTIVE.get() {
        return Ok(format!("{}/{}", active.record.origin, kind));
    }
    let name = match kind {
        "audit" => "DENYX_AUDIT_URL",
        "policy" => "DENYX_POLICY_URL",
        _ => anyhow::bail!("unknown endpoint"),
    };
    std::env::var(name).with_context(|| format!("requires {name}"))
}
pub fn guard(policy: &crate::Policy) -> Result<()> {
    crate::delivery::guard_state(policy)?;
    if let Some(a) = ACTIVE.get() {
        policy.guard_audit_log(&a.path)?;
    }
    Ok(())
}
fn tls(ca: Option<&str>) -> Result<Option<Arc<rustls::ClientConfig>>> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let Some(pem) = ca else { return Ok(None) };
    let mut store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        store.add(cert?)?;
    }
    ensure!(!store.is_empty(), "no trust anchor in CA file");
    // Keep the same provider as ureq for private roots. ring only supports classical key exchange.
    #[expect(
        deprecated,
        reason = "ureq 2 uses ring on the supported cross-build targets"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Ok(Some(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(store)
            .with_no_client_auth(),
    )))
}
fn agent_with(seconds: u64, ca: Option<Arc<rustls::ClientConfig>>) -> ureq::Agent {
    let builder = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(seconds));
    match ca {
        Some(config) => builder.tls_config(config).build(),
        None => builder.build(),
    }
}
pub(crate) fn agent(seconds: u64) -> ureq::Agent {
    agent_with(seconds, ACTIVE.get().and_then(|a| a.tls.clone()))
}
fn location() -> Result<PathBuf> {
    let path = PathBuf::from(
        std::env::var_os("DENYX_TEAM_FILE")
            .context("set DENYX_TEAM_FILE to an absolute private file outside the project")?,
    );
    ensure!(
        path.is_absolute() && !path.is_symlink(),
        "unsafe team file path"
    );
    Ok(path)
}
fn load(path: &Path) -> Result<Record> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            path.metadata()?.permissions().mode() & 0o077 == 0,
            "team file must be private"
        );
    }
    let record: Record = serde_json::from_slice(&fs::read(path)?)?;
    check_origin(&record.origin)?;
    ensure!(
        record.identity.protocol == VERSION,
        "unsupported enrollment protocol"
    );
    Ok(record)
}
pub fn initialize() -> Result<()> {
    if std::env::var_os("DENYX_TEAM_FILE").is_none() {
        return Ok(());
    }
    let path = location()?;
    let record = load(&path)?;
    for (name, route) in [("DENYX_AUDIT_URL", "audit"), ("DENYX_POLICY_URL", "policy")] {
        if let Ok(url) = std::env::var(name) {
            ensure!(
                url == format!("{}/{route}", record.origin),
                "enrollment conflicts with {name}"
            );
        }
    }
    ensure!(
        std::env::var_os("DENYX_AUTH_TOKEN").is_none(),
        "choose enrollment or DENYX_AUTH_TOKEN"
    );
    let tls = tls(record.ca.as_deref())?;
    ACTIVE
        .set(Active {
            record,
            tls,
            path: path.canonicalize()?,
        })
        .map_err(|_| anyhow::anyhow!("duplicate initialization"))
}
fn check_origin(origin: &str) -> Result<()> {
    crate::audit::validate_control_endpoint(origin, true)?;
    let url = url::Url::parse(origin)?;
    ensure!(
        url.path() == "/" && url.query().is_none() && url.fragment().is_none(),
        "use an HTTPS origin without path, query or fragment"
    );
    Ok(())
}
fn verify(origin: &str, token: &str, ca: Option<&str>) -> Result<Identity> {
    check_origin(origin)?;
    ensure!(
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid token"
    );
    let response = agent_with(5, tls(ca)?)
        .get(&format!("{origin}/client"))
        .set("Authorization", &format!("Bearer {token}"))
        .set("Denyx-Protocol", VERSION)
        .call()
        .map_err(|_| anyhow::anyhow!("enrollment failed, check endpoint, trust and token"))?;
    ensure!(
        response.status() == 200 && response.header("Denyx-Protocol") == Some(VERSION),
        "incompatible server"
    );
    let id: Identity = serde_json::from_reader(response.into_reader().take(16384))?;
    ensure!(
        id.protocol == VERSION && !id.client_id.is_empty(),
        "invalid server identity"
    );
    Ok(id)
}
pub fn enroll(origin: Option<String>, ca: Option<&Path>, token: String) -> Result<Identity> {
    enroll_scoped(origin, ca, token, None)
}
fn enroll_scoped(
    origin: Option<String>,
    ca: Option<&Path>,
    token: String,
    session: Option<String>,
) -> Result<Identity> {
    let path = location()?;
    let prior = if origin.is_none() {
        Some(load(&path)?)
    } else {
        None
    };
    let origin = origin
        .or_else(|| prior.as_ref().map(|p| p.origin.clone()))
        .context("missing origin")?;
    let origin = origin.trim_end_matches('/').to_owned();
    let ca = ca
        .map(fs::read_to_string)
        .transpose()?
        .or_else(|| prior.as_ref().and_then(|p| p.ca.clone()));
    let identity = verify(&origin, &token, ca.as_deref())?;
    if let Some(old) = &prior {
        ensure!(old.session.is_none(), "sessions cannot rotate");
        ensure!(old.identity == identity, "rotation would change identity");
    }
    ensure!(
        session.is_none() || identity.managed,
        "session requires managed enrollment"
    );
    let parent = path.parent().context("missing parent")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&serde_json::to_vec(&Record {
        session,
        origin,
        token,
        ca,
        identity: identity.clone(),
    })?)?;
    tmp.as_file().sync_all()?;
    if prior.is_some() {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    Ok(identity)
}
pub fn whoami() -> Result<Identity> {
    let old = load(&location()?)?;
    let id = verify(&old.origin, &old.token, old.ca.as_deref())?;
    ensure!(id == old.identity, "server identity changed");
    Ok(id)
}
pub fn forget() -> Result<()> {
    let path = location()?;
    load(&path)?;
    fs::remove_file(path)?;
    Ok(())
}

pub(crate) fn check_protocol(resp: &ureq::Response) -> Result<()> {
    match resp.header("Denyx-Protocol") {
        Some(VERSION) => Ok(()),
        None | Some("2.0") if identity().is_none() => Ok(()),
        _ => anyhow::bail!("incompatible Denyx protocol"),
    }
}
pub(crate) fn ack(revision: &crate::provider::Revision) -> Result<()> {
    let active = ACTIVE.get().context("missing enrollment")?;
    let mut body = serde_json::to_value(revision)?;
    body["client_id"] = serde_json::json!(active.record.identity.client_id);
    post("ack", body)
}
pub(crate) fn post(route: &str, body: serde_json::Value) -> Result<()> {
    let active = ACTIVE.get().context("missing enrollment")?;
    let response = agent(3)
        .post(&format!("{}/{route}", active.record.origin))
        .set("Authorization", &format!("Bearer {}", active.record.token))
        .set("Denyx-Protocol", VERSION)
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .map_err(|_| anyhow::anyhow!("no acknowledgement receipt"))?;
    check_protocol(&response)?;
    ensure!(response.status() == 204, "expected HTTP 204");
    Ok(())
}

/// Used only in the trusted supervisor process. The worker receives a separate lease.
pub struct Supervisor {
    origin: String,
    credential: String,
    ca: Option<PathBuf>,
    agent: ureq::Agent,
}
impl Supervisor {
    pub fn new(origin: String, credential: String, ca: Option<PathBuf>) -> Result<Self> {
        check_origin(&origin)?;
        ensure!(
            credential.len() == 43
                && credential
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
            "invalid runner credential"
        );
        let roots = ca.as_ref().map(fs::read_to_string).transpose()?;
        Ok(Self {
            origin: origin.trim_end_matches('/').into(),
            credential,
            ca,
            agent: agent_with(10, tls(roots.as_deref())?),
        })
    }
    fn post(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value> {
        let response = self
            .agent
            .post(&format!("{}/v1/{path}", self.origin))
            .set("Authorization", &format!("Bearer {}", self.credential))
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
            .map_err(|e| match e {
                ureq::Error::Status(n, _) => anyhow::anyhow!("job {path} rejected (HTTP {n})"),
                _ => anyhow::anyhow!("job {path} transport failure, check the jobs dashboard"),
            })?;
        ensure!(response.status() == 200, "unexpected job response");
        Ok(serde_json::from_reader(response.into_reader().take(16384))?)
    }
    pub fn start_session(
        &self,
        producer: String,
        agent: &str,
        pipeline: Option<String>,
        job: Option<String>,
    ) -> Result<serde_json::Value> {
        check_origin(&producer)?;
        ensure!(
            !location()?.try_exists()?,
            "use a fresh DENYX_TEAM_FILE per session"
        );
        let mut data = serde_json::json!({"agent":agent});
        if let Some(value) = pipeline {
            data["pipeline"] = value.into();
        }
        if let Some(value) = job {
            data["job"] = value.into();
        }
        let reply = self.post("sessions/start", data)?;
        let key = reply["token"]
            .as_str()
            .context("missing session credential")?;
        let id = reply["producer"].as_str().context("missing session id")?;
        if let Err(e) = enroll_scoped(
            Some(producer),
            self.ca.as_deref(),
            key.to_owned(),
            Some(id.into()),
        ) {
            let _ = self.end_session(id, "failed");
            return Err(e);
        }
        Ok(serde_json::json!({"producer":id,"agent":agent,"expires":reply["expires"]}))
    }
    fn end_session(&self, id: &str, result: &str) -> Result<()> {
        let reply = self.post(
            "sessions/finish",
            serde_json::json!({"producer":id,"result":result}),
        )?;
        ensure!(reply["state"] == result, "unconfirmed session completion");
        Ok(())
    }
    pub fn finish_session(&self, result: &str) -> Result<()> {
        let record = load(&location()?)?;
        self.end_session(
            record.session.as_deref().context("not an agent session")?,
            result,
        )
    }
    pub fn start(&self, producer: String, pipeline: &str, job: &str) -> Result<serde_json::Value> {
        check_origin(&producer)?;
        ensure!(
            !location()?.try_exists()?,
            "use a fresh DENYX_TEAM_FILE per job"
        );
        let reply = self.post(
            "jobs/start",
            serde_json::json!({"pipeline":pipeline,"job":job}),
        )?;
        let key = reply["token"].as_str().context("missing job credential")?;
        if let Err(e) = enroll(Some(producer), self.ca.as_deref(), key.to_owned()) {
            let _ = self.finish(pipeline, job, "failed");
            return Err(e);
        }
        Ok(serde_json::json!({"producer":reply["producer"],"expires":reply["expires"]}))
    }
    pub fn finish(&self, pipeline: &str, job: &str, result: &str) -> Result<()> {
        let reply = self.post(
            "jobs/finish",
            serde_json::json!({"pipeline":pipeline,"job":job,"result":result}),
        )?;
        ensure!(reply["state"] == result, "unconfirmed job completion");
        Ok(())
    }
}

/// Wait for permission to fetch policy. Managed execution independently verifies
/// the signed release and receives an acknowledgement on every dispatch.
pub fn wait_approval(seconds: u64) -> Result<()> {
    let record = load(&location()?)?;
    let agent = agent_with(5, tls(record.ca.as_deref())?);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    loop {
        let response = agent
            .get(&format!("{}/policy", record.origin))
            .set("Authorization", &format!("Bearer {}", record.token))
            .set("Denyx-Protocol", VERSION)
            .timeout(
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_secs(5)),
            )
            .call();
        match response {
            Ok(r) if r.status() == 200 && r.header("Denyx-Protocol") == Some(VERSION) => {
                return Ok(())
            }
            Err(ureq::Error::Status(403, _)) => {}
            _ => anyhow::bail!("cannot confirm approval, check the lease, endpoint and trust"),
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(left.min(std::time::Duration::from_secs(3)));
        ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for fleet approval and policy assignment"
        );
    }
}
