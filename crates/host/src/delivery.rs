//! Optional disk queue. Producers never wait for the collector. A separately
//! supervised replay process owns the network and removes acknowledged records.
use crate::{
    audit::validate_control_endpoint, profile::fingerprint, AuditEvent, AuditSink, HttpAuditSink,
    Policy,
};
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub struct Delivery {
    http: HttpAuditSink,
    spool: Option<PathBuf>,
    policy: Option<Policy>,
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn publish(dir: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    sync_dir(dir)
}

fn prepare(dir: PathBuf, url: &str, policy: Option<&Policy>) -> Result<PathBuf> {
    ensure!(
        dir.is_absolute() && !dir.is_symlink(),
        "use an absolute private audit spool directory"
    );
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    let dir = dir.canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            dir.metadata()?.permissions().mode() & 0o077 == 0,
            "audit spool must be private (0700)"
        );
    }
    let marker = dir.join("destination");
    ensure!(!marker.is_symlink(), "invalid audit spool marker");
    if let Some(p) = policy {
        for target in [
            &dir,
            &marker,
            &dir.join("worker.lock"),
            &dir.join("position"),
            &dir.join("writer.lock"),
            &dir.join("sample.event"),
        ] {
            p.guard_audit_log(target)?;
        }
    }
    let digest = match crate::team::identity() {
        Some(id) => fingerprint(&format!("{}\n{}", url, id.client_id)),
        None => fingerprint(url),
    };
    if !marker.try_exists()? {
        // Concurrent first writers may race to install the immutable marker.
        if let Err(e) = publish(&dir, &marker, digest.as_bytes()) {
            if !marker.try_exists()? {
                return Err(e);
            }
        }
    }
    ensure!(
        fs::read_to_string(marker)? == digest,
        "audit spool belongs to another endpoint"
    );
    Ok(dir)
}

impl Delivery {
    pub fn new(url: &str, token: Option<&str>, policy: Option<&Policy>) -> Result<Self> {
        validate_control_endpoint(url, token.is_some())?;
        let spool = std::env::var_os("DENYX_AUDIT_SPOOL")
            .map(|dir| prepare(dir.into(), url, policy))
            .transpose()?;
        Ok(Self {
            http: HttpAuditSink::new(url, token),
            policy: spool.as_ref().and(policy).cloned(),
            spool,
        })
    }

    pub fn send(&self, mut event: AuditEvent) -> Result<()> {
        if let Some(dir) = &self.spool {
            let id = &event.meta.event_id;
            ensure!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid event identity"
            );
            let file = dir.join(format!(
                "{}-{id}.event",
                jiff::Timestamp::now().as_microsecond()
            ));
            if let Some(policy) = &self.policy {
                policy.guard_audit_log(&file)?;
            }
            let _writer = writer(dir)?;
            if crate::team::identity().is_some_and(|id| id.managed) {
                reserve(dir, &mut event)?;
            }
            let bytes = serde_json::to_vec(&event)?;
            ensure!(
                scan(dir)?.bytes.saturating_add(bytes.len() as u64) <= limit()?,
                "audit spool full"
            );
            publish(dir, &file, &bytes)?;
        } else {
            self.http.try_post(&serde_json::to_string(&event)?)?;
        }
        Ok(())
    }

    fn drain(&self, dir: &Path) -> Result<usize> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "event") {
                files.push(path);
            }
        }
        files.sort();
        let mut n = 0;
        for chunk in files.chunks(batch_size()?) {
            let mut rows = Vec::new();
            for path in chunk {
                ensure!(!path.is_symlink() && path.is_file(), "invalid spool entry");
                let body = fs::read_to_string(path)?;
                let valid = serde_json::from_str::<AuditEvent>(&body)
                    .ok()
                    .is_some_and(|e| {
                        path.file_stem()
                            .and_then(|p| p.to_str())
                            .and_then(|s| s.split_once('-'))
                            .is_some_and(|(_, id)| id == e.meta.event_id)
                    });
                if !valid {
                    reject(path)?;
                    continue;
                }
                rows.push((path, body));
            }
            let mut accepted = false;
            if rows.len() > 1 {
                let body = format!(
                    "[{}]",
                    rows.iter()
                        .map(|(_, b)| b.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                if body.len() <= 2 * 1024 * 1024 {
                    match self.http.batch(&body) {
                        Ok(()) => accepted = true,
                        Err(crate::audit::PostFailure::Rejected(_)) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            for (path, body) in rows {
                if !accepted {
                    match self.http.try_post(&body) {
                        Ok(()) => (),
                        Err(crate::audit::PostFailure::Rejected(_)) => {
                            reject(path)?;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                fs::remove_file(path)?;
                n += 1;
            }
            sync_dir(dir)?;
        }
        Ok(n)
    }
}
fn reject(path: &Path) -> Result<()> {
    eprintln!("AUDIT GAP: quarantining {}", path.display());
    fs::rename(path, path.with_extension("rejected"))?;
    Ok(())
}
pub fn blocking() -> Result<bool> {
    match std::env::var("DENYX_AUDIT_FAILURE").as_deref() {
        Ok("block") => Ok(true),
        Ok("warn") | Err(std::env::VarError::NotPresent) => Ok(false),
        _ => anyhow::bail!("expected DENYX_AUDIT_FAILURE=block or warn"),
    }
}
pub fn admit(result: Result<()>) -> Result<()> {
    if blocking()? {
        return result;
    }
    if let Err(e) = result {
        eprintln!("AUDIT GAP: {e}");
    }
    Ok(())
}
fn limit() -> Result<u64> {
    Ok(std::env::var("DENYX_AUDIT_MAX_BYTES")
        .unwrap_or_else(|_| "67108864".into())
        .parse()?)
}
fn batch_size() -> Result<usize> {
    let n = std::env::var("DENYX_AUDIT_BATCH")
        .unwrap_or_else(|_| "1".into())
        .parse()?;
    ensure!((1..=100).contains(&n), "expected batch size 1..100");
    Ok(n)
}

#[derive(Default, serde::Serialize)]
pub struct Health {
    pending: usize,
    rejected: usize,
    bytes: u64,
    max_bytes: u64,
    oldest_pending: Option<jiff::Timestamp>,
    last_delivery: Option<String>,
    last_policy_refresh: Option<String>,
    block: bool,
    batch: usize,
}
fn scan(dir: &Path) -> Result<Health> {
    let mut h = Health::default();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        match path.extension().and_then(|s| s.to_str()) {
            Some("rejected") => h.rejected += 1,
            Some("event") => {
                h.pending += 1;
                let time = jiff::Timestamp::try_from(meta.modified()?)?;
                h.oldest_pending = Some(h.oldest_pending.map_or(time, |prev| prev.min(time)));
            }
            _ => continue,
        }
        h.bytes += meta.len();
    }
    Ok(h)
}
fn state() -> Option<PathBuf> {
    std::env::var_os("DENYX_STATE_DIR")
        .or_else(|| std::env::var_os("DENYX_AUDIT_SPOOL"))
        .map(PathBuf::from)
        .or_else(|| {
            crate::team::identity()
                .and_then(|_| std::env::var_os("DENYX_TEAM_FILE"))
                .map(|p| PathBuf::from(p).with_extension("state"))
        })
}
fn marker(dir: &Path, kind: &str) -> PathBuf {
    let route = if kind == "policy" { "policy" } else { "audit" };
    let key = format!(
        "{}\n{}",
        crate::team::endpoint(route).unwrap_or_default(),
        crate::team::identity().map_or("", |i| &i.client_id)
    );
    dir.join(format!("last-{kind}-{}", fingerprint(&key)))
}
pub(crate) fn guard_state(policy: &Policy) -> Result<()> {
    if let Some(dir) = state() {
        for name in ["delivery", "policy"] {
            policy.guard_audit_log(&marker(&dir, name))?;
        }
    }
    Ok(())
}
pub(crate) fn mark(kind: &str) {
    let Some(dir) = state() else { return };
    let write = || -> Result<()> {
        ensure!(
            dir.is_absolute() && !dir.is_symlink(),
            "invalid status directory"
        );
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
        tmp.write_all(crate::audit::now_iso().as_bytes())?;
        tmp.persist(marker(&dir, kind))?;
        Ok(())
    };
    if let Err(e) = write() {
        eprintln!("denyx status tracking: {e}");
    }
}
pub fn health() -> Result<Health> {
    let mut h = Health::default();
    if let Some(dir) = std::env::var_os("DENYX_AUDIT_SPOOL").map(PathBuf::from) {
        ensure!(dir.is_absolute() && !dir.is_symlink(), "unsafe spool path");
        if dir.try_exists()? {
            h = scan(&dir)?;
        }
    }
    if let Some(dir) = state() {
        let read = |kind| {
            let path = marker(&dir, kind);
            if path.is_symlink() {
                return None;
            }
            fs::read_to_string(path)
                .ok()
                .and_then(|v| v.parse::<jiff::Timestamp>().ok())
                .map(crate::audit::format_timestamp)
        };
        h.last_delivery = read("delivery");
        h.last_policy_refresh = read("policy");
    }
    h.max_bytes = limit()?;
    h.block = blocking()?;
    h.batch = batch_size()?;
    Ok(h)
}
impl std::fmt::Display for Health {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f,"Queue  {} pending, {} rejected, {} / {} bytes\nOldest pending  {}\nLast delivery  {}\nLast policy refresh  {}",self.pending,self.rejected,self.bytes,self.max_bytes,self.oldest_pending.map(crate::audit::format_timestamp).as_deref().unwrap_or("-"),self.last_delivery.as_deref().unwrap_or("unknown"),self.last_policy_refresh.as_deref().unwrap_or("unknown"))
    }
}
impl AuditSink for Delivery {
    fn try_emit(&self, event: AuditEvent) -> Result<()> {
        self.send(event)
    }
    fn emit(&self, event: AuditEvent) {
        if let Err(e) = self.send(event) {
            eprintln!("AUDIT GAP: {e}");
        }
    }
}

pub fn replay(watch: bool) -> Result<()> {
    let url = crate::team::endpoint("audit")?;
    let transport = Delivery::new(&url, crate::team::token().as_deref(), None)?;
    let dir = transport
        .spool
        .as_deref()
        .context("replay requires DENYX_AUDIT_SPOOL")?;
    let path = dir.join("worker.lock");
    ensure!(!path.is_symlink(), "invalid worker lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    fs2::FileExt::try_lock_exclusive(&lock).context("another relay is active")?;
    let mut delay = 1;
    loop {
        match transport.drain(dir) {
            Ok(n) => {
                if !watch || n > 0 {
                    println!("Acknowledged {n} events");
                }
                delay = 1;
            }
            Err(e) if watch => {
                eprintln!("audit replay interrupted: {e}");
                delay = std::cmp::min(60, delay * 2);
            }
            Err(e) => return Err(e),
        }
        if !watch {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(delay));
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Position {
    stream_id: String,
    producer_seq: u64,
}

fn position(dir: &Path) -> Result<Position> {
    let path = dir.join("position");
    ensure!(!path.is_symlink(), "invalid audit position");
    if !path.try_exists()? {
        let start = Position {
            stream_id: crate::audit::new_id(),
            producer_seq: 0,
        };
        publish(dir, &path, &serde_json::to_vec(&start)?)?;
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn writer(dir: &Path) -> Result<fs::File> {
    let lock = dir.join("writer.lock");
    ensure!(!lock.is_symlink(), "invalid writer lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(lock)?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

/// Persist a reservation before publishing its record. A crash between
/// these writes leaves a detectable gap instead of reusing a position.
fn reserve(dir: &Path, event: &mut AuditEvent) -> Result<()> {
    let mut next = position(dir)?;
    ensure!(
        next.producer_seq < i64::MAX as u64,
        "audit stream exhausted"
    );
    next.producer_seq += 1;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, &next)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join("position"))?;
    sync_dir(dir)?;
    event
        .meta
        .fields
        .insert("producer_seq".into(), next.producer_seq.into());
    event
        .meta
        .fields
        .insert("stream_id".into(), next.stream_id.into());
    Ok(())
}

pub fn heartbeat() -> Result<()> {
    let id = crate::team::identity().context("heartbeat requires enrollment")?;
    let mut data =
        serde_json::json!({"client_id":id.client_id,"client_version":env!("CARGO_PKG_VERSION")});
    if id.managed {
        let dir = prepare(
            std::env::var_os("DENYX_AUDIT_SPOOL")
                .context("missing service spool")?
                .into(),
            &crate::team::endpoint("audit")?,
            None,
        )?;
        let _lock = writer(&dir)?;
        let current = position(&dir)?;
        data["stream_id"] = current.stream_id.into();
        data["producer_seq"] = current.producer_seq.into();
        data["coverage"] = crate::telemetry::adapters()["mcp"].clone();
    } else {
        data["coverage"] = serde_json::json!({"scope":"unspecified"});
    }
    data["health"] = serde_json::to_value(health()?)?;
    crate::team::post("heartbeat", data)
}
