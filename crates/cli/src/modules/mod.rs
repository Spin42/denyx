//! Explicit opt-in configuration. Legacy commands never discover this file.
mod events;
mod wiring;
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use denyx_host::profile::{read, Config, LOG};
pub use denyx_host::profile::{Feature, Setup};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};
pub use wiring::NativeHost;

const DEFAULT: &str = "denyx.config.toml";
// Keep the starter inside the CLI package for cargo install.
const STARTER: &str = r#"# Publish only model-readable files in inputs/.
inherits = "secure-defaults"
name = "strict-read-only"

[filesystem]
read_allow = ["inputs/*.txt"]

[runtime]
max_seconds = 5
max_total_calls = 16
no_output_after_local_only_read = true
"#;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Profile {
    Observe,
    Advisor,
    Protect,
    Strict,
}

impl Profile {
    fn features(self) -> BTreeMap<Feature, bool> {
        use Feature::*;
        let protect = matches!(self, Self::Protect | Self::Strict);
        BTreeMap::from([
            (Observe, self != Self::Strict),
            (Audit, true),
            (Policy, self != Self::Observe),
            (Enforce, protect),
            (Approval, protect),
            (Reporting, false),
            (Sandbox, self == Self::Strict),
            (Privacy, self == Self::Strict),
        ])
    }
}

#[derive(Debug, Args)]
pub struct Location {
    /// Operator file. Policy and state paths are relative to its directory.
    #[arg(long,default_value=DEFAULT,global=true)]
    config: PathBuf,
}
#[derive(Debug, Args)]
pub struct Status {
    /// Inspect local queue health without contacting the policy provider.
    #[arg(long)]
    offline: bool,
    #[command(flatten)]
    location: Location,
    #[arg(long)]
    json: bool,
}
#[derive(Debug, Subcommand)]
pub enum FeatureChange {
    Enable { feature: Feature },
    Disable { feature: Feature },
}
#[derive(Debug, Args)]
pub struct FeatureArgs {
    #[command(flatten)]
    location: Location,
    #[command(subcommand)]
    change: FeatureChange,
}
#[derive(Debug, Subcommand)]
pub enum ProfileChange {
    Switch { profile: Profile },
}
#[derive(Debug, Args)]
pub struct ProfileArgs {
    #[command(flatten)]
    location: Location,
    #[command(subcommand)]
    change: ProfileChange,
}
#[derive(Debug, Args)]
pub struct Connection {
    #[command(flatten)]
    location: Location,
    #[arg(value_enum)]
    host: NativeHost,
}

fn save(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    ensure!(
        !path.is_symlink(),
        "refusing symbolic link {}",
        path.display()
    );
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    Ok(())
}

fn commit(path: &Path, config: Config, new: bool, create_policy: bool) -> Result<()> {
    let path = std::path::absolute(path)?;
    if new {
        ensure!(!path.try_exists()?, "{} already exists", path.display());
    }
    ensure!(
        path.file_name() != Some(std::ffi::OsStr::new("policy.toml")),
        "choose different paths for configuration and policy"
    );
    config.validate()?;
    if config.enabled(Feature::Policy) {
        let root = path.parent().context("missing config directory")?;
        for &host in NativeHost::value_variants() {
            if host != NativeHost::Claude && wiring::installed(host, root, &path)? {
                bail!(
                    "{} is audit-only. Disconnect it before enabling policy.",
                    host.name()
                );
            }
        }
    }
    let policy_path = path.with_file_name(&config.policy);
    if config.enabled(Feature::Policy)
        && !config.remote_policy
        && create_policy
        && config.policy == Path::new("policy.toml")
        && !policy_path.try_exists()?
    {
        save(&policy_path, STARTER.as_bytes(), false)?;
        eprintln!(
            "Created {}. Review the read-only inputs/*.txt grant.",
            policy_path.display()
        );
    }
    let setup = Setup::resolve(&path, config)?;
    if !setup.config.enabled(Feature::Observe)
        && wiring::installed(NativeHost::Claude, &setup.root, &path)?
    {
        bail!("disconnect the native hook before switching to runtime-only mode");
    }
    let body = toml::to_string_pretty(&setup.config)?;
    save(&path, body.as_bytes(), !new)?;
    println!(
        "{} mode. Inspect with denyx status --config {}",
        setup.config.mode(),
        path.display()
    );

    Ok(())
}
pub fn init(
    profile: Profile,
    path: &Path,
    policy: Option<PathBuf>,
    remote_policy: bool,
) -> Result<()> {
    let create = policy.is_none() && !remote_policy;
    ensure!(
        create || profile != Profile::Observe,
        "choose advisor, protect or strict to load a policy"
    );
    let c = Config {
        version: 1,
        remote_policy,
        layered: false,
        policy: policy.unwrap_or_else(|| "policy.toml".into()),
        features: profile.features(),
    };
    commit(path, c, true, create)
}
pub fn feature(args: FeatureArgs) -> Result<()> {
    let path = args.location.config;
    let mut c = read(&path)?;
    let (key, on) = match args.change {
        FeatureChange::Enable { feature } => (feature, true),
        FeatureChange::Disable { feature } => (feature, false),
    };
    let create = key == Feature::Policy && on && !c.enabled(key);
    c.features.insert(key, on);
    commit(&path, c, false, create)
}
pub fn profile(args: ProfileArgs) -> Result<()> {
    let ProfileChange::Switch { profile } = args.change;
    let path = args.location.config;
    let mut c = read(&path)?;
    let create = !c.enabled(Feature::Policy);
    // Destinations reflect the operator's data-sharing choices.
    let mut defaults = profile.features();
    for feature in [Feature::Audit, Feature::Reporting] {
        defaults.insert(feature, c.enabled(feature));
    }
    c.features = defaults;
    commit(&path, c, false, create)
}
pub fn status(args: Status) -> Result<()> {
    let path = args.location.config;
    let health = denyx_host::delivery::health()?;
    if args.offline {
        if args.json {
            println!("{}", json!({"health":health}));
        } else {
            println!("{health}");
        }
        return Ok(());
    }
    let setup = Setup::load(&path)?;
    let connections = wiring::connections(&setup.root, &path)?;
    let installed = connections["claude"];
    let c = &setup.config;
    let coverage="Only submitted native attempts and explicit CLI or MCP --config calls. Host execution outcomes are unknown.";
    if args.json {
        println!(
            "{}",
            json!({"health":health,"adapters":denyx_host::telemetry::adapters(),"telemetry":denyx_host::telemetry::level(),"mode":c.mode(),"policy_source":setup.revision.policy_source,"policy_revision":setup.revision.policy_revision,"effective_revision":setup.revision.effective_revision,"snapshot":setup.revision,"features":c.features,"policy":c.policy,"native_hooks":connections,"claude_hook_installed":installed,"coverage":coverage,"runtime_build":cfg!(feature="runtime")})
        );
    } else {
        println!(
            "Mode  {}\nClaude project hook installed  {}\nScript runtime built  {}",
            c.mode(),
            installed,
            cfg!(feature = "runtime")
        );
        for (host, enabled) in connections {
            if host != "claude" && enabled {
                println!("{host} native observer configured  true");
            }
        }
        for (f, on) in &c.features {
            println!("{:<12} {}", f.name(), if *on { "on" } else { "off" });
        }
        println!("{coverage}\n{health}");
        if !c.enabled(Feature::Enforce) {
            println!("Denyx does not block policy violations in this mode.");
        }
        if c.enabled(Feature::Policy) {
            if c.remote_policy {
                println!("Policy  remote")
            } else {
                println!("Policy  {}", setup.root.join(&c.policy).display());
            }
            println!("Revision  {}", setup.revision.policy_revision);
        }
        if c.enabled(Feature::Audit) {
            println!("History  {}", setup.root.join(LOG).display());
        }
    }
    Ok(())
}
pub fn connect(args: Connection, install: bool) -> Result<()> {
    let path = &args.location.config;
    if install && path == Path::new(DEFAULT) && !path.try_exists()? {
        init(Profile::Observe, path, None, false)?;
    }
    wiring::change(args.host, path, install)
}
pub fn history(args: Location) -> Result<()> {
    events::history(&args.config)
}
pub fn hook(path: &Path, request: &Value, host: NativeHost) -> Result<String> {
    events::hook(&Setup::load(path)?, request, host)
}

#[derive(Debug, Args)]
pub struct Source {
    #[command(flatten)]
    location: Location,
    #[arg(value_parser=["local","remote","managed","layered"])]
    source: String,
}
pub fn source(args: Source) -> Result<()> {
    let path = args.location.config;
    let mut config = read(&path)?;
    config.remote_policy = args.source != "local";
    config.layered = args.source == "layered";
    config.features.insert(Feature::Policy, true);
    commit(&path, config, false, false)
}
