use anyhow::Result;
use clap::Subcommand;
use denyx_host::team;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Team {
    /// Claude Code PreToolUse filter for the administrator-managed Denyx MCP route.
    ClaudeGate,
    /// Route a managed client hook to the registered Denyx MCP tool only.
    ToolGate {
        #[arg(value_parser = ["codex", "hermes", "openclaude"])]
        client: String,
    },
    /// Announce an agent under this runner and save a private session credential.
    StartSession {
        management: String,
        producer: String,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        pipeline: Option<String>,
        #[arg(long)]
        job: Option<String>,
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Close only the session in DENYX_TEAM_FILE after replaying its audit spool.
    FinishSession {
        management: String,
        #[arg(long,value_parser=["success","failed","cancelled"])]
        result: String,
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Wait for administrator approval of a signed policy before starting the worker.
    WaitApproval {
        #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=86400))]
        timeout: u64,
    },
    /// Announce a job using the runner credential on stdin. Store only its temporary lease.
    StartJob {
        management: String,
        producer: String,
        #[arg(long)]
        pipeline: String,
        #[arg(long)]
        job: String,
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Retire the job after stopping the worker and replaying its audit spool.
    FinishJob {
        management: String,
        #[arg(long)]
        pipeline: String,
        #[arg(long)]
        job: String,
        #[arg(long,value_parser=["success","failed","cancelled"])]
        result: String,
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Send queue health and the current service checkpoint to the enrolled server.
    Heartbeat,
    /// Check the trusted service socket offers denyx_run before starting a managed client.
    #[cfg(unix)]
    CheckWorker {
        #[arg(default_value = "/run/denyxd.sock")]
        socket: PathBuf,
    },
    /// Relay MCP stdio to a local service without loading credentials.
    #[cfg(unix)]
    Connect {
        #[arg(default_value = "/run/denyxd.sock")]
        socket: PathBuf,
    },
    /// Verify a server-issued token from stdin, then save to DENYX_TEAM_FILE.
    Enroll {
        origin: String,
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Replace the credential from stdin, retaining the same scope.
    Rotate,
    /// Verify the enrolled identity with the service.
    Whoami,
    /// Delete the local record. Revoke separately on the service.
    Forget,
}
pub fn run(action: Team) -> Result<()> {
    let token = || -> Result<String> {
        use std::io::IsTerminal;
        anyhow::ensure!(
            !std::io::stdin().is_terminal(),
            "pipe the token on stdin from a trusted source"
        );
        let mut value = String::new();
        std::io::stdin().read_line(&mut value)?;
        Ok(value.trim().to_owned())
    };
    let scope = match action {
        Team::ClaudeGate => tool_gate("PreToolUse"),
        Team::ToolGate { client } => tool_gate(if client == "hermes" {
            "pre_tool_call"
        } else {
            "PreToolUse"
        }),
        Team::StartSession {
            management,
            producer,
            agent,
            pipeline,
            job,
            ca,
        } => {
            let supervisor = team::Supervisor::new(management, token()?, ca)?;
            println!(
                "{}",
                supervisor.start_session(producer, &agent, pipeline, job)?
            );
            return Ok(());
        }
        Team::FinishSession {
            management,
            result,
            ca,
        } => return team::Supervisor::new(management, token()?, ca)?.finish_session(&result),
        Team::WaitApproval { timeout } => return team::wait_approval(timeout),
        Team::StartJob {
            management,
            producer,
            pipeline,
            job,
            ca,
        } => {
            let supervisor = team::Supervisor::new(management, token()?, ca)?;
            println!("{}", supervisor.start(producer, &pipeline, &job)?);
            return Ok(());
        }
        Team::FinishJob {
            management,
            pipeline,
            job,
            result,
            ca,
        } => {
            return team::Supervisor::new(management, token()?, ca)?
                .finish(&pipeline, &job, &result)
        }
        Team::Heartbeat => {
            team::initialize()?;
            return denyx_host::delivery::heartbeat();
        }
        #[cfg(unix)]
        Team::CheckWorker { socket } => return check_worker(socket),
        #[cfg(unix)]
        Team::Connect { socket } => return connect(socket),
        Team::Enroll { origin, ca } => team::enroll(Some(origin), ca.as_deref(), token()?)?,
        Team::Rotate => team::enroll(None, None, token()?)?,
        Team::Whoami => team::whoami()?,
        Team::Forget => return team::forget(),
    };
    println!("{}", serde_json::to_string(&scope)?);
    Ok(())
}

#[cfg(unix)]
fn connect(path: PathBuf) -> Result<()> {
    use std::{io, os::unix::net::UnixStream};
    anyhow::ensure!(path.is_absolute(), "use an absolute service socket path");
    // A harness waits for each reply while keeping both streams open.
    // Forward short reads immediately, including the initialize response.
    fn forward(mut input: impl io::Read, mut output: impl io::Write) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        loop {
            let count = match input.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            output.write_all(&buf[..count])?;
            output.flush()?;
        }
    }
    let mut stream = UnixStream::connect(path)?;
    let mut writer = stream.try_clone()?;
    std::thread::spawn(move || {
        let _ = forward(io::stdin().lock(), &mut writer);
        let _ = writer.shutdown(std::net::Shutdown::Write);
    });
    forward(&mut stream, io::stdout().lock())?;
    Ok(())
}

/// Only select the route. Authorization happens inside the managed worker.
/// Never read project configuration or echo the hook payload.
fn tool_gate(event_name: &str) -> ! {
    use std::io::Read;
    const MAX: u64 = 1024 * 1024;
    let mut payload = Vec::new();
    let allowed = std::io::stdin()
        .take(MAX + 1)
        .read_to_end(&mut payload)
        .is_ok_and(|n| n <= MAX as usize)
        && serde_json::from_slice::<serde_json::Value>(&payload).is_ok_and(|event| {
            event["hook_event_name"] == event_name
                && event["tool_name"] == "mcp__denyx__denyx_run"
                && event["tool_input"].is_object()
        });
    if allowed {
        std::process::exit(0);
    }
    eprintln!("Managed execution requires the Denyx execution tool.");
    std::process::exit(2);
}

/// Admission check only. The worker must still revalidate each call.
#[cfg(unix)]
fn check_worker(path: PathBuf) -> Result<()> {
    use serde_json::{json, Value};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    anyhow::ensure!(path.is_absolute(), "use an absolute service socket path");
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut worker = BufReader::new(stream);
    let mut request = |message: Value| -> Result<Value> {
        writeln!(worker.get_mut(), "{message}")?;
        if message.get("id").is_none() {
            return Ok(Value::Null);
        }
        for _ in 0..4 {
            let mut line = Vec::new();
            (&mut worker)
                .take(1024 * 1024)
                .read_until(b'\n', &mut line)?;
            anyhow::ensure!(
                line.last() == Some(&b'\n'),
                "missing or oversized worker response"
            );
            let reply: Value = serde_json::from_slice(&line)?;
            anyhow::ensure!(
                reply["jsonrpc"] == "2.0" && reply.get("error").is_none(),
                "worker unavailable"
            );
            if reply["id"] == message["id"] {
                return Ok(reply);
            }
            anyhow::ensure!(reply["id"].is_null(), "unexpected worker response");
        }
        anyhow::bail!("missing worker response")
    };
    let init = request(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"denyx-check","version":env!("CARGO_PKG_VERSION")}
        }}),
    )?;
    anyhow::ensure!(
        init["result"]["capabilities"]["tools"].is_object(),
        "worker has no tools"
    );
    request(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    let reply = request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))?;
    anyhow::ensure!(
        reply["result"]["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|t| t["name"] == "denyx_run")),
        "managed execution unavailable"
    );
    Ok(())
}
