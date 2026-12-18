#![cfg(unix)]
use denyx_host::{DenyxError, Runner, WasmRunner};
use denyx_policy::{Policy, PolicyFile};

fn check(script: &str, expected: &str) {
    for wasm in [false, true] {
        let p = Policy::from_file(
            PolicyFile::from_toml_str(
                r#"
[runtime]
max_seconds = 1
[subprocess]
sandbox = "none"
allow_commands = ["sleep","seq"]
"#,
            )
            .unwrap(),
            std::env::current_dir().unwrap(),
        )
        .unwrap();
        let start = std::time::Instant::now();
        let result = if wasm {
            WasmRunner::new(p).run("t", script, "limits.star")
        } else {
            Runner::new(p).run("t", script, "limits.star")
        };
        let Err(DenyxError::RuntimeLimit(msg)) = result else {
            panic!(
                "expected {expected} for wasm={wasm}, got {:?}",
                result.err()
            )
        };
        assert!(msg.contains(expected), "{msg}");
        assert!(start.elapsed().as_secs_f32() < 1.9);
    }
}
#[test]
fn deadline_during_child() {
    check(r#"subprocess.exec(["sleep","2"])"#, "deadline");
}
#[test]
fn child_output_budget() {
    check(r#"subprocess.exec(["seq","250000"])"#, "output");
}

#[cfg(target_os = "linux")]
#[test]
fn http_grants_stay_in_the_host_and_child_stays_in_its_group() {
    if !denyx_policy::landlock_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("denyx-child-check-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    // Only check socket creation. No packets or requests are sent.
    std::fs::write(
        root.join("check.py"),
        r#"
import os, socket
for operation in [socket.socket, lambda: os.setpgid(0,0), lambda: open('/proc/self/status')]:
    try:
        operation()
    except PermissionError:
        continue
    raise AssertionError('unexpected grant')
print('checked')
"#,
    )
    .unwrap();
    for wasm in [false, true] {
        let p = Policy::from_file(
            PolicyFile::from_toml_str(
                r#"
[filesystem]
read_allow = ["check.py"]
[network]
http_get_allow = ["example.invalid"]
[subprocess]
sandbox = "landlock"
allow_commands = ["python3"]
"#,
            )
            .unwrap(),
            root.clone(),
        )
        .unwrap();
        let script = "print(subprocess.exec(['python3','-S','check.py']).strip())";
        let result = if wasm {
            WasmRunner::new(p).run("t", script, "confined.star")
        } else {
            Runner::new(p).run("t", script, "confined.star")
        };
        assert_eq!(result.unwrap().printed, ["checked"]);
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn supervised_child_has_parent_death_signal() {
    let p = Policy::from_file(
        PolicyFile::from_toml_str("[subprocess]\nsandbox='none'\nallow_commands=['python3']")
            .unwrap(),
        std::env::temp_dir(),
    )
    .unwrap();
    let script = r#"print(subprocess.exec(["python3","-c","import ctypes; s=ctypes.c_int(); ctypes.CDLL(None).prctl(2,ctypes.byref(s),0,0,0); print(s.value)"]).strip())"#;
    let result = Runner::new(p).run("t", script, "signal.star").unwrap();
    assert_eq!(result.printed, [libc::SIGKILL.to_string()]);
}
