#![cfg(all(unix, feature = "runtime"))]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn managed_enrollment_only_dispatches_through_the_managed_worker() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("team");
    fs::write(&file,r#"{"origin":"https://localhost","token":"test","identity":{"protocol":"2.1","client_id":"test","organization":"test","project":"test","machine":"test","harness":"test","managed":true}}"#).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(tmp.path().join("policy.toml"), "inherits='secure-defaults'").unwrap();
    fs::write(tmp.path().join("job.star"), "print(42)").unwrap();
    for args in [
        vec!["run", "--policy", "policy.toml", "job.star"],
        vec!["hook", "--policy", "policy.toml"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_denyx"))
            .env_clear()
            .env("DENYX_TEAM_FILE", &file)
            .current_dir(tmp.path())
            .args(&args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr)
            .contains("managed enrollment requires denyx-mcp --managed"));
        if args[0] == "hook" {
            assert_eq!(out.status.code(), Some(2));
        }
    }
}
