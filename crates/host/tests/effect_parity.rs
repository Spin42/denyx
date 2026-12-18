use denyx_host::{Runner, WasmRunner};
use denyx_policy::{Policy, PolicyFile};

#[test]
fn unused_large_result_preserves_print() {
    for wasm in [false, true] {
        let p = Policy::secure_defaults_at(std::env::temp_dir()).unwrap();
        let script = "print('ok')\n'x' * 70000";
        let result = if wasm {
            WasmRunner::new(p).run("t", script, "result.star")
        } else {
            Runner::new(p).run("t", script, "result.star")
        };
        assert_eq!(result.unwrap().printed, ["ok"]);
    }
}

#[cfg(unix)]
#[test]
fn changed_parent_after_authorization_is_refused() {
    use denyx_host::{ConfirmDecision, ConfirmHook, ConfirmRequest};
    use std::{fs, path::PathBuf, sync::Arc};
    struct Change(PathBuf);
    impl ConfirmHook for Change {
        fn confirm(&self, _: &ConfirmRequest) -> ConfirmDecision {
            fs::rename(self.0.join("data"), self.0.join("old")).unwrap();
            std::os::unix::fs::symlink(self.0.join("other"), self.0.join("data")).unwrap();
            ConfirmDecision::Allow
        }
    }
    let mut failures = Vec::new();
    for wasm in [false, true] {
        for (i, script) in [
            "fs.read('data/file')",
            "fs.read_range('data/file',0,1)",
            "fs.write('data/file','new')",
            "fs.delete('data/file')",
        ]
        .iter()
        .enumerate()
        {
            let root = std::env::temp_dir()
                .join(format!("denyx-changed-{}-{wasm}-{i}", std::process::id()));
            for name in ["data", "other"] {
                fs::create_dir_all(root.join(name)).unwrap();
                fs::write(root.join(name).join("file"), "fixture").unwrap();
            }
            let p = Policy::from_file(
                PolicyFile::from_toml_str(
                    r#"
requires_approval=["fs.read","fs.write","fs.delete"]
[filesystem]
read_allow=["data/**"]
write_allow=["data/**"]
delete_allow=["data/**"]
"#,
                )
                .unwrap(),
                root.clone(),
            )
            .unwrap();
            let hook = Arc::new(Change(root.clone()));
            let result = if wasm {
                WasmRunner::new(p)
                    .with_confirm_hook(hook)
                    .run("t", script, "changed.star")
            } else {
                Runner::new(p)
                    .with_confirm_hook(hook)
                    .run("t", script, "changed.star")
            };
            if result.is_ok()
                || !root.join("old").exists()
                || fs::read_to_string(root.join("other/file")).ok().as_deref() != Some("fixture")
            {
                failures.push((wasm, script));
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn missing_environment_entry_reports_failure() {
    for wasm in [false, true] {
        let p = Policy::from_file(
            PolicyFile::from_toml_str("[environment]\nallow_vars=['DENYX_UNSET_PARITY_FIXTURE']")
                .unwrap(),
            std::env::temp_dir(),
        )
        .unwrap();
        let script = "env.read('DENYX_UNSET_PARITY_FIXTURE')";
        let result = if wasm {
            WasmRunner::new(p).run("t", script, "env.star")
        } else {
            Runner::new(p).run("t", script, "env.star")
        };
        assert!(result.is_err(), "wasm={wasm}");
    }
}
#[test]
fn strict_profile_reads_only_inputs() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/policies/strict.toml"
    ))
    .unwrap();
    let root = std::env::temp_dir().join(format!("denyx-strict-{}", std::process::id()));
    std::fs::create_dir_all(root.join("inputs")).unwrap();
    std::fs::write(root.join("inputs/report.txt"), "fixture").unwrap();
    std::fs::write(root.join("other.txt"), "private").unwrap();
    for wasm in [false, true] {
        let p = Policy::from_file(
            PolicyFile::from_toml_str(&source)
                .unwrap()
                .resolve_inheritance()
                .unwrap(),
            root.clone(),
        )
        .unwrap();
        assert_eq!(p.effective_functions(), ["fs.read"]);
        let run = |script: &str| {
            if wasm {
                WasmRunner::new(p.clone()).run("t", script, "strict.star")
            } else {
                Runner::new(p.clone()).run("t", script, "strict.star")
            }
        };
        assert_eq!(
            run("print(fs.read('inputs/report.txt'))").unwrap().printed,
            ["fixture"]
        );
        for script in [
            "fs.read('other.txt')",
            "fs.write('inputs/report.txt','x')",
            "env.read('PATH')",
            "subprocess.exec(['echo','x'])",
            "net.http_get('https://example.invalid')",
        ] {
            assert!(run(script).is_err(), "{script}");
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn strict_flow_tracks_source_even_for_small_values_and_derived_errors() {
    use denyx_host::DenyxError;
    let root = std::env::temp_dir().join(format!("denyx-flow-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let mut failures = Vec::new();
    for wasm in [false, true] {
        for value in ["", "a", "  ", "longer fixture"] {
            std::fs::write(root.join("private"), value).unwrap();
            for action in [
                "print('unrelated')",
                "fail('dynamic diagnostic')",
                "fs.read('second')",
            ] {
                let p=Policy::from_file(PolicyFile::from_toml_str("[filesystem]\nlocal_only_read=['private']\nread_allow=['second']\n[runtime]\nno_output_after_local_only_read=true").unwrap(),root.clone()).unwrap();
                let script = format!("x = fs.read('private')\n{action}");
                let result = if wasm {
                    WasmRunner::new(p).run("t", &script, "flow.star")
                } else {
                    Runner::new(p).run("t", &script, "flow.star")
                };
                if !matches!(result,Err(DenyxError::Policy(ref msg)) if msg=="no_output_after_local_only_read: operation refused after local-only read")
                {
                    failures.push((wasm, value, action, result));
                }
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn oversized_diagnostic_stays_a_script_error() {
    for wasm in [false, true] {
        let p = Policy::secure_defaults_at(std::env::temp_dir()).unwrap();
        let script = "fail('x' * 70000)";
        let result = if wasm {
            WasmRunner::new(p).run("t", script, "diagnostic.star")
        } else {
            Runner::new(p).run("t", script, "diagnostic.star")
        };
        assert!(
            matches!(result, Err(denyx_host::DenyxError::Starlark(_))),
            "wasm={wasm}"
        );
    }
}

#[test]
fn post_read_denial_precedes_confirmation_and_omits_derived_arguments() {
    use denyx_host::{
        AuditEvent, AuditSink, AuditStatus, ConfirmDecision, ConfirmHook, ConfirmRequest,
    };
    use std::sync::{Arc, Mutex};
    #[derive(Default)]
    struct Capture {
        events: Mutex<Vec<AuditEvent>>,
        approvals: Mutex<usize>,
    }
    impl AuditSink for Capture {
        fn emit(&self, event: AuditEvent) {
            self.events.lock().unwrap().push(event);
        }
    }
    impl ConfirmHook for Capture {
        fn confirm(&self, _: &ConfirmRequest) -> ConfirmDecision {
            *self.approvals.lock().unwrap() += 1;
            ConfirmDecision::Allow
        }
    }
    let root = std::env::temp_dir().join(format!("denyx-audit-flow-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("private"), "derived-name").unwrap();
    std::fs::write(root.join("derived-name"), "fixture").unwrap();
    for wasm in [false, true] {
        let p = Policy::from_file(
            PolicyFile::from_toml_str(
                r#"
requires_approval=["fs.read"]
[filesystem]
local_only_read=["private"]
read_allow=["derived-name"]
[runtime]
no_output_after_local_only_read=true
"#,
            )
            .unwrap(),
            root.clone(),
        )
        .unwrap();
        let capture = Arc::new(Capture::default());
        let script = "fs.read(fs.read('private'))";
        let result = if wasm {
            WasmRunner::new(p)
                .with_audit(capture.clone())
                .with_confirm_hook(capture.clone())
                .run("t", script, "flow.star")
        } else {
            Runner::new(p)
                .with_audit(capture.clone())
                .with_confirm_hook(capture.clone())
                .run("t", script, "flow.star")
        };
        assert!(matches!(result, Err(denyx_host::DenyxError::Policy(_))));
        assert_eq!(*capture.approvals.lock().unwrap(), 1);
        let events = capture.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].status, AuditStatus::Allowed);
        assert_eq!(events[1].status, AuditStatus::Denied);
        assert!(!format!("{events:?}").contains("derived-name"));
    }
    std::fs::remove_dir_all(root).unwrap();
}
