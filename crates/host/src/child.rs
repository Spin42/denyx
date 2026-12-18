//! Shared subprocess execution after authorization and confirmation.
use crate::{DenyxError, Policy};
use denyx_policy::SandboxMode;
use std::io::{self, Read};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::landlock_available;

const OUTPUT_LIMIT: usize = 1024 * 1024;

pub(crate) fn run(policy: &Policy, argv: &[String], start: Instant) -> Result<Output, DenyxError> {
    let env = policy.subprocess_env(&argv[0]);
    let mut cmd = if policy.sandbox_mode() == SandboxMode::Bwrap {
        let args = policy.bwrap_argv(argv, &env);
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..]).env_clear();
        cmd
    } else {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(policy.root())
            .env_clear()
            .envs(env);
        let confine = match policy.sandbox_mode() {
            SandboxMode::Auto if !landlock_available() => {
                crate::warn_auto_sandbox_unconfined(&argv[0]);
                false
            }
            SandboxMode::Auto | SandboxMode::Landlock => true,
            _ => false,
        };
        if confine {
            #[cfg(target_os = "linux")]
            {
                let (read, write) = policy.sandbox_fs_paths();
                // HTTP policy grants are brokered. Children never inherit them.
                crate::landlock_sandbox::wire_pre_exec(&mut cmd, read, write);
            }
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::other("Landlock requires Linux").into());
        }
        cmd
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        {
            let parent = std::process::id();
            // SAFETY: this pre-exec hook uses only scalar kernel calls.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Parent may have exited between fork and prctl.
                    if libc::getppid() as u32 != parent {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    Ok(())
                });
            }
        }
    }
    let limit = policy.runtime_max_seconds().map(Duration::from_secs);
    let expired = || limit.is_some_and(|budget| start.elapsed() >= budget);
    if expired() {
        return Err(timeout());
    }
    let mut guard = ChildGuard {
        reaped: false,
        child: cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    };
    let child = &mut guard.child;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut pipes = [pipe(stdout)?, pipe(stderr)?];
    let mut status = None;
    loop {
        if expired() {
            return Err(timeout());
        }
        let mut progress = false;
        for (stream, buf) in pipes.iter_mut().zip([&mut out, &mut err]) {
            if let Some(reader) = stream {
                let mut chunk = [0; 16384];
                match reader.read(&mut chunk) {
                    Ok(0) => *stream = None,
                    Ok(n) => {
                        if buf.len() + n > OUTPUT_LIMIT {
                            return Err(DenyxError::RuntimeLimit(
                                "subprocess output exceeds 1 MiB per stream".into(),
                            ));
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        progress = true;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if status.is_none() {
            status = poll_exit(child)?;
            if status.is_some() {
                guard.reaped = true;
                // Drain bytes written between the last read and child exit.
                continue;
            }
        }
        if let Some(status) = status {
            if pipes.iter().all(Option::is_none) || !progress {
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn timeout() -> DenyxError {
    DenyxError::RuntimeLimit("wall-time deadline exceeded during subprocess.exec".into())
}

#[cfg(unix)]
fn pipe(reader: impl Read + std::os::fd::AsRawFd + 'static) -> io::Result<Option<Box<dyn Read>>> {
    let fd = reader.as_raw_fd();
    // SAFETY: reader owns this live pipe descriptor exclusively.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(Some(Box::new(reader)))
}

#[cfg(windows)]
fn pipe<R: Read + std::os::windows::io::AsRawHandle + 'static>(
    reader: R,
) -> io::Result<Option<Box<dyn Read>>> {
    struct Pipe<R>(R);
    impl<R: Read + std::os::windows::io::AsRawHandle> Read for Pipe<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use windows_sys::Win32::{Foundation::ERROR_BROKEN_PIPE, System::Pipes::PeekNamedPipe};
            let mut available = 0;
            // SAFETY: self owns the pipe and available is writable for the call.
            if unsafe {
                PeekNamedPipe(
                    self.0.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    return Ok(0);
                }
                return Err(err);
            }
            if available == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = buf.len().min(available as usize);
            self.0.read(&mut buf[..n])
        }
    }
    Ok(Some(Box::new(Pipe(reader))))
}

struct ChildGuard {
    child: Child,
    reaped: bool,
}

#[cfg(unix)]
fn terminate_group(child: &Child) {
    use rustix::process::{kill_process_group, Pid, Signal};
    let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
}

#[cfg(unix)]
fn poll_exit(child: &mut Child) -> io::Result<Option<std::process::ExitStatus>> {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions as W};
    // Keep the leader waitable until the group is signalled so the
    // kernel cannot recycle its PID for an unrelated process group.
    match waitid(
        WaitId::Pid(Pid::from_child(child)),
        W::NOHANG | W::EXITED | W::NOWAIT,
    ) {
        Ok(None) | Err(rustix::io::Errno::INTR) => Ok(None),
        Ok(Some(_)) => {
            terminate_group(child);
            child.wait().map(Some)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(windows)]
fn poll_exit(child: &mut Child) -> io::Result<Option<std::process::ExitStatus>> {
    child.try_wait()
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            #[cfg(unix)]
            terminate_group(&self.child);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn cleanup_after_leader_exit_closes_descendant_pipe() {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions as W};
    use std::os::unix::process::CommandExt;
    let mut leader = Command::new("sh")
        .args(["-c", "sleep 3 &"])
        .process_group(0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = pipe(leader.stdout.take().unwrap()).unwrap().unwrap();
    waitid(WaitId::Pid(Pid::from_child(&leader)), W::EXITED | W::NOWAIT).unwrap();
    drop(ChildGuard {
        child: leader,
        reaped: false,
    });
    let start = Instant::now();
    loop {
        if matches!(reader.read(&mut [0]), Ok(0)) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
    }
}
