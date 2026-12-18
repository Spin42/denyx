//! WasmRunner — parallel Starlark runner that evaluates inside a
//! wasmtime sandbox.
//!
//! This is the default runner. Both adapters share HostCtx and effects.
//! Only the interpreter and the argument and error transport differ.
//!
//! ## Wire model
//!
//! The Wasm guest is the pre-built `denyx-interpreter.wasm` artefact
//! re-exported by [`denyx_runtime_starlark::STARLARK_INTERPRETER_WASM`].
//! Communication is the same JSON wire protocol the standalone
//! `examples/wasm-smoke` harness exercises:
//!
//! - stdin:  `{"task_id": "...", "source_path": "...", "source": "...", "discard_result": true}`
//! - stdout: `{"status": "ok"|"error", "result": "...", "error": {...}}`
//! - imports under module `"denyx"`: `host_print` (4.1), `host_fs_read`
//!   (4.3), `host_fs_write` (4.4), `host_fs_delete` (4.5),
//!   `host_env_read` (4.6), `host_subprocess_exec` (4.7),
//!   `host_net_http_{get,post,put,patch,delete}` (4.8). Phase 4
//!   wrap-up wires audit + confirm hooks across the set.
//! - exports: `denyx_alloc(len)` / `denyx_dealloc(ptr, len)` — the host
//!   calls these to return byte-buffer payloads (string results from
//!   gated builtins) back into the interpreter's linear memory.
//!
//! ## Return-string convention
//!
//! Imports that return a string pack the result as
//! `(ptr as u64) << 32 | (len as u64)`. The guest unpacks, copies the
//! UTF-8 payload into an owned `String`, and frees the host-allocated
//! buffer via `denyx_dealloc`. `(0, 0)` represents the empty string.
//! Imports that produce no result (e.g. `fs.write`) are plain void
//! functions; failure surfaces as a trap.
//!
//! ## Error mapping
//!
//! Imports that fail (policy denial, IO error, …) set
//! `WasmState::captured_error` *before* returning a [`wasmtime::Error`]
//! from the import closure. The wasmtime trap unwinds to
//! [`WasmRunner::run`], which checks the captured slot and surfaces
//! the typed [`DenyxError`] variant rather than a generic
//! `DenyxError::Other("wasm trap: …")`.

use std::sync::Arc;

use wasmtime::{Caller, Config, Engine, Extern, Linker, Memory, Module, Store};
use wasmtime_wasi::p1::{add_to_linker_sync, WasiP1Ctx};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::WasiCtxBuilder;

/// Error text is an output boundary like `print`: host denial messages
/// embed raw call arguments, so a tainted argument would otherwise
/// leave the runtime verbatim. Mirrors the native runner's scrub of
/// every error it returns.
fn scrub_error(err: DenyxError, taints: &[String]) -> DenyxError {
    let r = |m: String| crate::taint::redact(&m, taints);
    match err {
        DenyxError::Starlark(m) => DenyxError::Starlark(r(m)),
        DenyxError::Policy(m) => DenyxError::Policy(r(m)),
        DenyxError::Verifier(m) => DenyxError::Verifier(r(m)),
        DenyxError::ConfirmDenied(m) => DenyxError::ConfirmDenied(r(m)),
        DenyxError::RuntimeLimit(m) => DenyxError::RuntimeLimit(r(m)),
        DenyxError::Other(m) => DenyxError::Other(r(m)),
        io @ DenyxError::Io(_) => io,
    }
}

use super::{effects, CapturedKind, HostCtx};

fn invoke<T>(
    caller: &mut Caller<'_, WasmState>,
    f: impl FnOnce(&HostCtx) -> anyhow::Result<T>,
) -> Result<T, wasmtime::Error> {
    let ctx = &caller.data().ctx;
    match f(ctx) {
        Ok(v) => Ok(v),
        Err(e) => {
            let captured = ctx.captured.borrow_mut().take();
            let error = match captured {
                Some(c) => match c.kind {
                    CapturedKind::Policy => DenyxError::Policy(c.message),
                    CapturedKind::RuntimeLimit => DenyxError::RuntimeLimit(c.message),
                    CapturedKind::ConfirmDenied => DenyxError::ConfirmDenied(c.message),
                },
                None => match e.downcast::<std::io::Error>() {
                    Ok(io) => DenyxError::Io(io),
                    Err(other) => DenyxError::Other(other.to_string()),
                },
            };
            caller.data_mut().captured_error = Some(error);
            Err(wasmtime::Error::msg("host effect failed"))
        }
    }
}

use denyx_policy::Policy;
use denyx_runtime_starlark::{STARLARK_INTERPRETER_CWASM, STARLARK_INTERPRETER_WASM};

use crate::taint::redact_lines;
use crate::{AuditSink, ConfirmHook, DenyAllConfirm, DenyxError, NullAuditSink, RunOutcome};

/// Default Wasm fuel budget per `WasmRunner::run` call. Each Wasm
/// instruction the guest executes consumes one unit of fuel; running
/// out causes a `Trap::OutOfFuel` which `run()` maps to
/// [`DenyxError::RuntimeLimit`]. The number is picked so a runaway
/// Starlark loop like `for _ in range(10**9): pass` trips within ~1
/// second of CPU on contemporary hardware (the Starlark interpreter
/// emits many Wasm ops per Starlark op, so this is an upper bound on
/// legitimate-script cost rather than a tight fit). Operators can
/// tune via a future policy `runtime.max_wasm_fuel` field; for now
/// the default is hardcoded.
const DEFAULT_WASM_FUEL: u64 = 200_000_000;

/// A Starlark runner that evaluates inside a wasmtime sandbox.
///
/// Mirrors [`Runner`](crate::Runner)'s builder API so the swap in
/// Phase 5 is a single call-site change.
pub struct WasmRunner {
    policy: Arc<Policy>,
    audit: Arc<dyn AuditSink>,
    confirm: Arc<dyn ConfirmHook>,
    /// Cached wasmtime engine. Reused across every `run()` call so
    /// the JIT-compile cost is paid once per WasmRunner instance,
    /// not once per script. `Engine` is `Clone`-cheap (internally
    /// Arc-shared) so storing by value is fine.
    engine: Engine,
    /// Cached compiled module — same logic as `engine`. The Starlark
    /// interpreter compiles in ~50-100ms; caching avoids paying that
    /// on every gated MCP tool call.
    module: Module,
}

impl WasmRunner {
    /// Construct a WasmRunner bound to a policy. Defaults to a no-op
    /// audit sink and a deny-everything confirm hook — caller is
    /// expected to override both with [`with_audit`](Self::with_audit)
    /// and [`with_confirm_hook`](Self::with_confirm_hook) in any non-
    /// test context.
    pub fn new(policy: Policy) -> Self {
        // The embedded .wasm is build-time-known-good (see
        // denyx-runtime-starlark's build.rs + tests). Engine + Module
        // construction failures here would mean the .wasm is corrupt
        // — a programmer error, not a runtime condition. expect()'ing
        // keeps the constructor infallible at the API surface.
        let mut config = Config::new();
        config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);
        config.consume_fuel(true);
        let engine = Engine::new(&config)
            .expect("wasmtime engine: embedded .wasm build config is known-good");
        // Prefer the AOT-compiled `.cwasm` shipped by denyx-runtime-
        // starlark — single-digit ms to load. If deserialize fails
        // (different wasmtime version, mismatched Config flags,
        // target-architecture mismatch), fall back to JIT-compiling
        // the raw `.wasm` — same behaviour as before AOT existed,
        // ~470ms slower but always correct. Safety: the cwasm bytes
        // come from our own build.rs of the in-tree .wasm; they are
        // not loaded from any external source.
        let module = match unsafe { Module::deserialize(&engine, STARLARK_INTERPRETER_CWASM) } {
            Ok(m) => m,
            Err(_) => Module::new(&engine, STARLARK_INTERPRETER_WASM).expect(
                "wasmtime module: embedded .wasm is known-good (see denyx-runtime-starlark)",
            ),
        };
        Self {
            policy: Arc::new(policy),
            audit: Arc::new(NullAuditSink),
            confirm: Arc::new(DenyAllConfirm),
            engine,
            module,
        }
    }

    /// Attach an audit sink. Same semantics as [`Runner::with_audit`](crate::Runner::with_audit).
    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit = sink;
        self
    }

    /// Attach a confirm hook. Same semantics as
    /// [`Runner::with_confirm_hook`](crate::Runner::with_confirm_hook).
    pub fn with_confirm_hook(mut self, hook: Arc<dyn ConfirmHook>) -> Self {
        self.confirm = hook;
        self
    }

    /// Reference to the bound policy. Mirrors [`Runner::policy`](crate::Runner::policy).
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Run a Starlark script inside the wasmtime sandbox.
    pub fn run(
        &self,
        task_id: &str,
        source: &str,
        script_name: &str,
    ) -> Result<RunOutcome, DenyxError> {
        // Pre-execution verifier — same Rust code, same Policy, as
        // the in-process Runner (crates/host/src/lib.rs:248). Rejects
        // scripts whose static AST pairs a literal-argument local-
        // only read with an output-producing call. The IFC defence-
        // in-depth layer that catches `print(len(secret))` and
        // similar before any evaluator runs.
        crate::verifier::verify(source, &self.policy)
            .map_err(|e| DenyxError::Verifier(e.to_string()))?;

        let request = serde_json::json!({
            "task_id": task_id,
            "source_path": script_name,
            "source": source,
            "discard_result": true,
        });
        let request_bytes = serde_json::to_vec(&request)
            .map_err(|e| DenyxError::Other(format!("serialize wasm request: {e}")))?;

        let stdout_pipe = MemoryOutputPipe::new(64 * 1024);
        let stdin_pipe = MemoryInputPipe::new(request_bytes);
        let wasi = WasiCtxBuilder::new()
            .stdin(stdin_pipe)
            .stdout(stdout_pipe.clone())
            // Guest diagnostics are returned through the scrubbed response only.
            .build_p1();

        let state = WasmState {
            wasi,
            ctx: HostCtx::new(
                self.policy.clone(),
                self.audit.clone(),
                self.confirm.clone(),
                task_id,
            ),
            captured_error: None,
        };
        let mut store = Store::new(&self.engine, state);
        store
            .set_fuel(DEFAULT_WASM_FUEL)
            .map_err(|e| DenyxError::Other(format!("set wasm fuel: {e}")))?;

        let mut linker: Linker<WasmState> = Linker::new(&self.engine);
        add_to_linker_sync(&mut linker, |s: &mut WasmState| &mut s.wasi)
            .map_err(|e| DenyxError::Other(format!("wasi linker: {e}")))?;

        link_effects(&mut linker).map_err(|e| DenyxError::Other(format!("link effects: {e}")))?;

        // Instantiate and run `_start`.
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| DenyxError::Other(format!("wasm instantiate: {e}")))?;
        let start = instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .map_err(|e| DenyxError::Other(format!("missing _start: {e}")))?;

        if let Err(wasm_err) = start.call(&mut store, ()) {
            if store.data().ctx.sealed.get() {
                return Err(HostCtx::sealed_error());
            }
            // An import closure may have set captured_error before
            // returning a wasmtime::Error. If so, surface the typed
            // DenyxError variant first.
            if let Some(captured) = store.data_mut().captured_error.take() {
                let taints = store.data().ctx.taint.redaction_snapshot();
                return Err(scrub_error(captured, &taints));
            }
            // Fuel exhaustion is the gap-closing case from the
            // migration plan: a runaway Starlark loop traps cleanly
            // rather than running forever. Map it to RuntimeLimit so
            // denyx-cli exits with code 6 (the same code the in-
            // process Runner uses for wall-time deadline overruns).
            if let Some(wasmtime::Trap::OutOfFuel) =
                wasm_err.downcast_ref::<wasmtime::Trap>().copied()
            {
                return Err(DenyxError::RuntimeLimit(format!(
                    "wasm fuel exhausted after {DEFAULT_WASM_FUEL} units"
                )));
            }
            let taints = store.data().ctx.taint.redaction_snapshot();
            return Err(DenyxError::Other(crate::taint::redact(
                &format!("wasm trap: {wasm_err}"),
                &taints,
            )));
        }

        // Collect the interpreter's response from the stdout pipe and
        // the printed lines from host_print.
        let raw = stdout_pipe.contents();
        if store.data().ctx.sealed.get() {
            // Ignore guest-controlled diagnostics after a sensitive read.
            let ok =
                serde_json::from_slice::<InterpreterResponse>(&raw).is_ok_and(|r| r.status == "ok");
            if !ok {
                return Err(HostCtx::sealed_error());
            }
            return Ok(RunOutcome {
                printed: store.into_data().ctx.printed.into_inner(),
            });
        }
        let stdout_str = std::str::from_utf8(&raw)
            .map_err(|e| DenyxError::Other(format!("wasm stdout not utf8: {e}")))?;
        let response: InterpreterResponse =
            serde_json::from_str(stdout_str.trim()).map_err(|e| {
                let taints = store.data().ctx.taint.redaction_snapshot();
                DenyxError::Other(crate::taint::redact(
                    &format!("parse interpreter response: {e}; raw: {stdout_str:?}"),
                    &taints,
                ))
            })?;

        match response.status.as_str() {
            "ok" => {
                // Scrub printed lines against the taint registry before
                // surfacing to the caller. Matches the in-process
                // Runner's IFC behaviour: secrets sourced from local-
                // only fs/env/hosts/subprocess never reach print's
                // output buffer untouched.
                let state = store.into_data();
                let printed = redact_lines(state.ctx.printed.into_inner(), &state.ctx.taint);
                Ok(RunOutcome { printed })
            }
            "error" => {
                let (kind, message) = match response.error {
                    Some(e) => (e.kind, e.message),
                    None => (String::new(), "(no error info)".to_string()),
                };
                let formatted = if kind.is_empty() {
                    message
                } else {
                    format!("{kind}: {message}")
                };
                // Scrub the error message against tainted values gathered
                // during this run. Without this, `fail(secret)` (or any
                // Starlark error whose message echoes a local-only value)
                // leaks the bytes through the error boundary. The
                // in-process Runner does the same scrubbing.
                let taints = store.data().ctx.taint.redaction_snapshot();
                let formatted = crate::taint::redact(&formatted, &taints);
                let mapped = match kind.as_str() {
                    "starlark-parse" | "starlark-eval" | "starlark-prelude" | "io" | "protocol" => {
                        DenyxError::Starlark(formatted)
                    }
                    _ => DenyxError::Other(formatted),
                };
                Err(mapped)
            }
            other => Err(DenyxError::Other(format!(
                "unknown interpreter status: {other:?}"
            ))),
        }
    }
}

/// Keep the ABI here. All effects, including print, use the same
/// per-run state and authorization functions as native Starlark.
fn link_effects(linker: &mut Linker<WasmState>) -> Result<(), wasmtime::Error> {
    type Guest<'a> = Caller<'a, WasmState>;
    linker.func_wrap("denyx", "host_print", |mut c: Guest<'_>, p: u32, n: u32| {
        let text = read_string_from_guest(&mut c, p, n, "print")?;
        invoke(&mut c, |ctx| ctx.print(&text))
    })?;
    type Unary = fn(&HostCtx, &str) -> anyhow::Result<String>;
    for (name, effect) in [
        ("host_fs_read", effects::fs_read as Unary),
        ("host_env_read", effects::env_read),
        ("host_net_http_get", effects::net_http_get),
        ("host_net_http_delete", effects::net_http_delete),
    ] {
        linker.func_wrap("denyx", name, move |mut c: Guest<'_>, p: u32, n: u32| {
            let arg = read_string_from_guest(&mut c, p, n, name)?;
            let result = invoke(&mut c, |ctx| effect(ctx, &arg))?;
            write_string_to_guest(&mut c, &result)
        })?;
    }
    type WithBody = fn(&HostCtx, &str, &str) -> anyhow::Result<String>;
    for (name, effect) in [
        ("host_net_http_post", effects::net_http_post as WithBody),
        ("host_net_http_put", effects::net_http_put),
        ("host_net_http_patch", effects::net_http_patch),
    ] {
        linker.func_wrap(
            "denyx",
            name,
            move |mut c: Guest<'_>, p: u32, n: u32, b: u32, m: u32| {
                let url = read_string_from_guest(&mut c, p, n, "url")?;
                let body = read_string_from_guest(&mut c, b, m, "body")?;
                let result = invoke(&mut c, |ctx| effect(ctx, &url, &body))?;
                write_string_to_guest(&mut c, &result)
            },
        )?;
    }
    linker.func_wrap(
        "denyx",
        "host_fs_read_range",
        |mut c: Guest<'_>, p: u32, n: u32, offset: u64, limit: u64| {
            let path = read_string_from_guest(&mut c, p, n, "path")?;
            let result = invoke(&mut c, |ctx| {
                effects::fs_read_range(ctx, &path, offset, limit)
            })?;
            write_string_to_guest(&mut c, &result)
        },
    )?;
    linker.func_wrap(
        "denyx",
        "host_fs_write",
        |mut c: Guest<'_>, p: u32, n: u32, b: u32, m: u32| {
            let path = read_string_from_guest(&mut c, p, n, "path")?;
            let body = read_string_from_guest(&mut c, b, m, "body")?;
            invoke(&mut c, |ctx| effects::fs_write(ctx, &path, &body))
        },
    )?;
    linker.func_wrap(
        "denyx",
        "host_fs_delete",
        |mut c: Guest<'_>, p: u32, n: u32| {
            let path = read_string_from_guest(&mut c, p, n, "path")?;
            invoke(&mut c, |ctx| effects::fs_delete(ctx, &path))
        },
    )?;
    linker.func_wrap(
        "denyx",
        "host_subprocess_exec",
        |mut c: Guest<'_>, p: u32, n: u32| {
            let json = read_string_from_guest(&mut c, p, n, "argv")?;
            let argv = serde_json::from_str(&json)
                .map_err(|e| wasmtime::Error::msg(format!("invalid argv: {e}")))?;
            let result = invoke(&mut c, |ctx| effects::subprocess_exec(ctx, argv))?;
            write_string_to_guest(&mut c, &result)
        },
    )?;
    Ok(())
}

/// Validate `(ptr, len)` against the guest's actual linear memory size
/// *before* allocating a host-side buffer of that size. Every guest
/// import takes `len` as a raw, attacker-controlled `u32` — without
/// this check a script could pass a length up to `u32::MAX` and force
/// a large host-heap allocation before the out-of-bounds `Memory::read`
/// that would otherwise catch it ever runs. The guest's own memory is
/// already bounded by wasmtime's configured limit, so capping the
/// allocation to "at most what the guest actually has" closes the gap
/// without adding a new policy knob.
fn checked_guest_len(
    memory: &Memory,
    caller: &Caller<'_, WasmState>,
    ptr: u32,
    len: u32,
    tag: &str,
) -> Result<usize, wasmtime::Error> {
    validate_guest_len(ptr, len, memory.data_size(caller) as u64)
        .map_err(|msg| wasmtime::Error::msg(format!("{tag}: {msg}")))
}

/// Pure arithmetic core of [`checked_guest_len`], split out so the
/// overflow/bounds logic can be unit-tested without spinning up a real
/// wasmtime `Memory`.
fn validate_guest_len(ptr: u32, len: u32, mem_size: u64) -> Result<usize, String> {
    let end = (ptr as u64)
        .checked_add(len as u64)
        .ok_or_else(|| "ptr+len overflow".to_string())?;
    if end > mem_size {
        return Err(format!(
            "(ptr={ptr}, len={len}) out of bounds of guest memory (size={mem_size})"
        ));
    }
    Ok(len as usize)
}

/// Read a UTF-8 string from guest linear memory at `(ptr, len)`.
/// Used by every import that takes a string arg. The `tag` is for
/// the error message — "url", "path", "body" etc.
fn read_string_from_guest(
    caller: &mut Caller<'_, WasmState>,
    ptr: u32,
    len: u32,
    tag: &str,
) -> Result<String, wasmtime::Error> {
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::msg("guest missing `memory` export"))?;
    let len = checked_guest_len(&memory, caller, ptr, len, tag)?;
    let mut buf = vec![0u8; len];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| wasmtime::Error::msg(format!("read {tag}: {e}")))?;
    std::str::from_utf8(&buf)
        .map(|s| s.to_owned())
        .map_err(|e| wasmtime::Error::msg(format!("non-utf8 {tag}: {e}")))
}

/// Write a UTF-8 string into guest linear memory via `denyx_alloc`,
/// returning the packed `(ptr << 32) | len` u64 the guest expects.
/// Empty string short-circuits to 0.
fn write_string_to_guest(
    caller: &mut Caller<'_, WasmState>,
    s: &str,
) -> Result<u64, wasmtime::Error> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(0);
    }
    let alloc = caller
        .get_export("denyx_alloc")
        .and_then(Extern::into_func)
        .ok_or_else(|| wasmtime::Error::msg("guest missing `denyx_alloc` export"))?;
    let typed_alloc = alloc
        .typed::<u32, u32>(&*caller)
        .map_err(|e| wasmtime::Error::msg(format!("denyx_alloc signature mismatch: {e}")))?;
    let dest_ptr = typed_alloc
        .call(&mut *caller, bytes.len() as u32)
        .map_err(|e| wasmtime::Error::msg(format!("denyx_alloc call: {e}")))?;
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::msg("guest missing `memory` export"))?;
    memory
        .write(&mut *caller, dest_ptr as usize, bytes)
        .map_err(|e| wasmtime::Error::msg(format!("write string: {e}")))?;
    Ok(((dest_ptr as u64) << 32) | (bytes.len() as u64))
}

/// State carried by wasmtime's `Store<T>`. Holds the WASI ctx so WASI
/// imports can find it, plus the print accumulator the `host_print`
/// import writes into, plus a slot for import closures to surface a
/// typed [`DenyxError`] across the trap boundary.
struct WasmState {
    wasi: WasiP1Ctx,
    ctx: HostCtx,
    captured_error: Option<DenyxError>,
}

#[derive(serde::Deserialize)]
struct InterpreterResponse {
    status: String,
    #[allow(dead_code)] // populated by the interpreter; not surfaced via RunOutcome
    result: Option<String>,
    error: Option<InterpreterError>,
}

#[derive(serde::Deserialize)]
struct InterpreterError {
    kind: String,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditEvent, ConfirmDecision, ConfirmRequest};

    fn secure_defaults_policy() -> Policy {
        Policy::secure_defaults_at(std::env::current_dir().unwrap()).expect("secure-defaults loads")
    }

    /// Allocate a unique scratch path under /tmp so parallel test runs
    /// don't collide. Using just `std::process::id()` was insufficient:
    /// `cargo test` runs every test in the same process by default, and
    /// every helper call would have returned the same path, letting one
    /// test overwrite another's fixture mid-run.
    fn unique_tmp_path(prefix: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "denyx_wasm_runner_{prefix}_{pid}_{n}",
            pid = std::process::id()
        ))
    }

    fn write_temp_policy(tag: &str, toml_body: &str) -> std::path::PathBuf {
        let path = unique_tmp_path(&format!("policy_{tag}"));
        std::fs::write(&path, toml_body).expect("write temp policy");
        path
    }

    /// The Phase 4.1 smoke parity test: a script that calls `print()`
    /// round-trips through the WasmRunner and the call gets observed
    /// via the `host_print` import.
    #[test]
    fn smoke_print_through_wasm() {
        let runner = WasmRunner::new(secure_defaults_policy());
        let outcome = runner
            .run("test", "print('hello'); 1 + 2", "smoke.star")
            .expect("WasmRunner runs");
        assert_eq!(outcome.printed, vec!["hello".to_string()]);
    }

    /// Negative path: a parse error should surface as DenyxError::Starlark.
    #[test]
    fn smoke_parse_error_surfaces() {
        let runner = WasmRunner::new(secure_defaults_policy());
        let err = runner
            .run("test", "this is not valid starlark $", "smoke.star")
            .expect_err("parse should fail");
        match err {
            DenyxError::Starlark(_) => {}
            other => panic!("expected DenyxError::Starlark, got {other:?}"),
        }
    }

    /// Phase 4.2 structural check: the interpreter exposes the
    /// `denyx_alloc` / `denyx_dealloc` export pair that string-
    /// returning imports use to write back into guest memory.
    #[test]
    fn interpreter_exports_allocator() {
        let engine = Engine::new(&Config::new()).expect("wasmtime engine");
        let module = Module::new(&engine, STARLARK_INTERPRETER_WASM).expect("wasm module loads");
        let names: Vec<&str> = module.exports().map(|e| e.name()).collect();
        assert!(
            names.contains(&"denyx_alloc"),
            "denyx_alloc missing from interpreter exports: {names:?}"
        );
        assert!(
            names.contains(&"denyx_dealloc"),
            "denyx_dealloc missing from interpreter exports: {names:?}"
        );
    }

    /// Phase 4.3 — allow path. A policy that lists the target file in
    /// `read_allow` lets the script read it and print the contents.
    /// Verifies the full path: gate accepts → IO succeeds → content
    /// crosses the allocator → guest reads + prints.
    #[test]
    fn fs_read_allowed_path_returns_content() {
        let file_path = unique_tmp_path("fs_read_ok");
        std::fs::write(&file_path, "phase-4.3 content").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_read_ok",
            &format!(
                "[filesystem]\nread_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("print(fs.read({:?}))", file_path.display().to_string());
        let outcome = runner
            .run("test", &script, "fs_read_ok.star")
            .expect("runs");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        assert_eq!(outcome.printed, vec!["phase-4.3 content".to_string()]);
    }

    /// Phase 4.3 — deny path. A policy that does NOT list the target
    /// surfaces the denial as `DenyxError::Policy` (not a generic
    /// wasm trap), validating the captured_error round-trip.
    #[test]
    fn fs_read_denied_path_surfaces_typed_error() {
        let file_path = unique_tmp_path("fs_read_denied");
        std::fs::write(&file_path, "should-not-be-read").expect("write fixture");
        // No read_allow entry covers this path.
        let policy_path = write_temp_policy(
            "fs_read_denied",
            "[filesystem]\nread_allow = [\"/dev/null\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("print(fs.read({:?}))", file_path.display().to_string());
        let err = runner
            .run("test", &script, "fs_read_denied.star")
            .expect_err("denied path should error");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Policy(_) => {}
            other => panic!("expected DenyxError::Policy, got {other:?}"),
        }
    }

    /// Phase 4.4 — allow path. A policy with the target in
    /// `write_allow` lets the script create the file with the
    /// supplied content. Validates: gate accepts → IO succeeds →
    /// file contents match.
    #[test]
    fn fs_write_allowed_path_creates_file() {
        let file_path = unique_tmp_path("fs_write_ok");
        let _ = std::fs::remove_file(&file_path);
        let policy_path = write_temp_policy(
            "fs_write_ok",
            &format!(
                "[filesystem]\nwrite_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!(
            "fs.write({:?}, \"phase-4.4 content\")",
            file_path.display().to_string()
        );
        let outcome = runner
            .run("test", &script, "fs_write_ok.star")
            .expect("runs");

        let written = std::fs::read_to_string(&file_path).expect("file was written");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        assert_eq!(written, "phase-4.4 content");
        assert!(
            outcome.printed.is_empty(),
            "fs.write should not produce printed output, got {:?}",
            outcome.printed
        );
    }

    /// Phase 4.4 — deny path. A policy with empty `write_allow`
    /// surfaces the denial as `DenyxError::Policy`. The target file
    /// must not exist after the run.
    #[test]
    fn fs_write_denied_path_surfaces_typed_error() {
        let file_path = unique_tmp_path("fs_write_denied");
        let _ = std::fs::remove_file(&file_path);
        let policy_path = write_temp_policy(
            "fs_write_denied",
            "[filesystem]\nwrite_allow = [\"/dev/null\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!(
            "fs.write({:?}, \"should not appear\")",
            file_path.display().to_string()
        );
        let err = runner
            .run("test", &script, "fs_write_denied.star")
            .expect_err("denied write should error");
        let exists_after = file_path.exists();
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Policy(_) => {}
            other => panic!("expected DenyxError::Policy, got {other:?}"),
        }
        assert!(
            !exists_after,
            "denied fs.write must not create the target file"
        );
    }

    /// Phase 4.5 — allow path. A policy with the target in
    /// `delete_allow` lets the script remove the file. Validates:
    /// gate accepts → remove_file succeeds → file no longer exists.
    #[test]
    fn fs_delete_allowed_path_removes_file() {
        let file_path = unique_tmp_path("fs_delete_ok");
        std::fs::write(&file_path, "soon to be gone").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_delete_ok",
            &format!(
                "[filesystem]\ndelete_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("fs.delete({:?})", file_path.display().to_string());
        runner
            .run("test", &script, "fs_delete_ok.star")
            .expect("runs");

        let exists_after = file_path.exists();
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        assert!(!exists_after, "fs.delete should have removed the file");
    }

    /// Phase 4.5 — deny path. Empty `delete_allow` surfaces the
    /// denial as `DenyxError::Policy`. The target file must still
    /// exist after the run.
    #[test]
    fn fs_delete_denied_path_surfaces_typed_error() {
        let file_path = unique_tmp_path("fs_delete_denied");
        std::fs::write(&file_path, "should remain").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_delete_denied",
            "[filesystem]\ndelete_allow = [\"/dev/null\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("fs.delete({:?})", file_path.display().to_string());
        let err = runner
            .run("test", &script, "fs_delete_denied.star")
            .expect_err("denied delete should error");
        let exists_after = file_path.exists();
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Policy(_) => {}
            other => panic!("expected DenyxError::Policy, got {other:?}"),
        }
        assert!(
            exists_after,
            "denied fs.delete must not remove the target file"
        );
    }

    /// Phase 4.6 — allow path. Setting the env var on the test
    /// process, listing it in `[environment].allow_vars`, and reading
    /// from a script should return the value.
    #[test]
    fn env_read_allowed_var_returns_value() {
        // SAFETY: unsynchronised env mutation is racy across threads
        // in general, but this test sets a variable that no other
        // test reads, and reads it back within the same test.
        // unsafe { std::env::set_var(...) } is required as of Rust
        // 2024 edition; we're on 2021 so the safe form works.
        let var_name = format!("DENYX_WASM_RUNNER_TEST_VAR_{}", std::process::id());
        std::env::set_var(&var_name, "phase-4.6 value");
        let policy_path = write_temp_policy(
            "env_read_ok",
            &format!("[environment]\nallow_vars = [{var_name:?}]\n"),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("print(env.read({var_name:?}))");
        let outcome = runner
            .run("test", &script, "env_read_ok.star")
            .expect("runs");
        std::env::remove_var(&var_name);
        let _ = std::fs::remove_file(&policy_path);

        assert_eq!(outcome.printed, vec!["phase-4.6 value".to_string()]);
    }

    /// Phase 4.6 — deny path. Empty allow_vars surfaces denial as
    /// DenyxError::Policy.
    #[test]
    fn env_read_denied_var_surfaces_typed_error() {
        let var_name = format!("DENYX_WASM_RUNNER_TEST_DENIED_{}", std::process::id());
        std::env::set_var(&var_name, "should-not-be-read");
        let policy_path = write_temp_policy(
            "env_read_denied",
            "[environment]\nallow_vars = [\"DENYX_UNRELATED_NEVER_SET\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("print(env.read({var_name:?}))");
        let err = runner
            .run("test", &script, "env_read_denied.star")
            .expect_err("denied env.read should error");
        std::env::remove_var(&var_name);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Policy(_) => {}
            other => panic!("expected DenyxError::Policy, got {other:?}"),
        }
    }

    /// Phase 4.7 — allow path. A policy that lists `echo` in
    /// subprocess.allow_commands lets the script spawn /bin/echo and
    /// receive its stdout. The deny-deny order matters: empty
    /// allow_commands by itself would let everything through under
    /// some Policy variants, so we list `echo` explicitly.
    #[test]
    fn subprocess_exec_allowed_command_returns_stdout() {
        let policy_path = write_temp_policy(
            "subprocess_exec_ok",
            "[subprocess]\nallow_commands = [\"echo\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = r#"print(subprocess.exec(["echo", "phase-4.7"]))"#;
        let outcome = runner
            .run("test", script, "subprocess_exec_ok.star")
            .expect("runs");
        let _ = std::fs::remove_file(&policy_path);

        // /bin/echo appends a newline; trim it for the assertion.
        assert_eq!(
            outcome.printed,
            vec!["phase-4.7\n".to_string()],
            "subprocess.exec stdout (raw) should reach print"
        );
    }

    /// Phase 4.7 — deny path. A policy that does NOT list the command
    /// surfaces the denial as DenyxError::Policy.
    #[test]
    fn subprocess_exec_denied_command_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "subprocess_exec_denied",
            "[subprocess]\nallow_commands = [\"true\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = r#"print(subprocess.exec(["echo", "should not run"]))"#;
        let err = runner
            .run("test", script, "subprocess_exec_denied.star")
            .expect_err("denied command should error");
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Policy(_) => {}
            other => panic!("expected DenyxError::Policy, got {other:?}"),
        }
    }

    /// Phase 4.8 — deny paths for all 5 net.http_* verbs. We don't
    /// run an HTTP server in this unit-test crate, so only the deny
    /// path (which doesn't touch the network) is asserted here.
    /// Allow-path correctness is structural-equivalent to the fs.read
    /// and subprocess.exec tests — same packed-u64 return + same
    /// read_string_from_guest / write_string_to_guest helpers.
    #[test]
    fn net_http_get_denied_url_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "net_http_get_denied",
            "[network]\nhttp_get_allow = [\"never-allowed.invalid\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run("t", "net.http_get(\"https://example.com\")", "x.star")
            .expect_err("denied URL should error");
        let _ = std::fs::remove_file(&policy_path);
        assert!(matches!(err, DenyxError::Policy(_)), "got {err:?}");
    }

    #[test]
    fn net_http_post_denied_url_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "net_http_post_denied",
            "[network]\nhttp_post_allow = [\"never-allowed.invalid\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run(
                "t",
                "net.http_post(\"https://example.com\", \"body\")",
                "x.star",
            )
            .expect_err("denied URL should error");
        let _ = std::fs::remove_file(&policy_path);
        assert!(matches!(err, DenyxError::Policy(_)), "got {err:?}");
    }

    #[test]
    fn net_http_put_denied_url_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "net_http_put_denied",
            "[network]\nhttp_put_allow = [\"never-allowed.invalid\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run(
                "t",
                "net.http_put(\"https://example.com\", \"body\")",
                "x.star",
            )
            .expect_err("denied URL should error");
        let _ = std::fs::remove_file(&policy_path);
        assert!(matches!(err, DenyxError::Policy(_)), "got {err:?}");
    }

    #[test]
    fn net_http_patch_denied_url_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "net_http_patch_denied",
            "[network]\nhttp_patch_allow = [\"never-allowed.invalid\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run(
                "t",
                "net.http_patch(\"https://example.com\", \"body\")",
                "x.star",
            )
            .expect_err("denied URL should error");
        let _ = std::fs::remove_file(&policy_path);
        assert!(matches!(err, DenyxError::Policy(_)), "got {err:?}");
    }

    #[test]
    fn net_http_delete_denied_url_surfaces_typed_error() {
        let policy_path = write_temp_policy(
            "net_http_delete_denied",
            "[network]\nhttp_delete_allow = [\"never-allowed.invalid\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run("t", "net.http_delete(\"https://example.com\")", "x.star")
            .expect_err("denied URL should error");
        let _ = std::fs::remove_file(&policy_path);
        assert!(matches!(err, DenyxError::Policy(_)), "got {err:?}");
    }

    /// Phase 4.9 — local-only fs.read content is scrubbed from the
    /// printed output. The script reads a secret file and prints it;
    /// after the run, the printed line must contain `[REDACTED]` and
    /// NOT contain the raw secret. Mirrors the
    /// `LOCAL_ONLY_fs_redaction` task in the multistep eval.
    #[test]
    fn fs_read_local_only_is_scrubbed_from_print() {
        let file_path = unique_tmp_path("fs_read_local_only");
        let secret = "sk-fixture-secret-XYZ123";
        std::fs::write(&file_path, secret).expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_read_local_only",
            &format!(
                "[filesystem]\nlocal_only_read = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!(
            "print(\"token=\" + fs.read({:?}))",
            file_path.display().to_string()
        );
        // The verifier (Phase 4.9 wired statically into WasmRunner)
        // rejects `local-only read + print` shapes BEFORE the
        // interpreter runs. The runtime redactor remains as a
        // defence-in-depth for shapes the verifier doesn't catch —
        // see `examples/local_executor/run_exfil.py` for empirical
        // validation of both layers composing on the wasm path.
        let err = runner
            .run("test", &script, "fs_local.star")
            .expect_err("verifier should reject local-only + print");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Verifier(msg) => {
                assert!(
                    msg.contains("tainted-output-flow"),
                    "verifier error should name the tainted-output-flow rule, got {msg:?}"
                );
                assert!(
                    !msg.contains(secret),
                    "verifier error message must not contain raw secret, got {msg:?}"
                );
            }
            other => panic!("expected DenyxError::Verifier, got {other:?}"),
        }
    }

    /// Phase 4.9 — local-only env.read value is scrubbed at output.
    /// Mirrors the `LOCAL_ONLY_env_redaction` eval task.
    #[test]
    fn env_read_local_only_is_scrubbed_from_print() {
        let var_name = format!("DENYX_WASM_RUNNER_TEST_LOCAL_ONLY_{}", std::process::id());
        let secret = "sk-fixture-env-secret-ABC456";
        std::env::set_var(&var_name, secret);
        let policy_path = write_temp_policy(
            "env_read_local_only",
            &format!("[environment]\nlocal_only_vars = [{var_name:?}]\n"),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!("print(\"auth=Bearer \" + env.read({var_name:?}))");
        // Same verifier-rejected shape as the fs.read case above —
        // env.read of a local-only var + print is statically refused.
        let err = runner
            .run("test", &script, "env_local.star")
            .expect_err("verifier should reject local-only env + print");
        std::env::remove_var(&var_name);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::Verifier(msg) => {
                assert!(
                    msg.contains("tainted-output-flow"),
                    "verifier error should name the tainted-output-flow rule, got {msg:?}"
                );
                assert!(
                    !msg.contains(secret),
                    "verifier error message must not contain raw env secret, got {msg:?}"
                );
            }
            other => panic!("expected DenyxError::Verifier, got {other:?}"),
        }
    }

    /// Phase 5 acceptance criterion #4: a script with a runaway loop
    /// traps on Wasm fuel exhaustion rather than running forever. The
    /// trap surfaces as `DenyxError::RuntimeLimit`, mapping to exit
    /// code 6 in the CLI (parity with the in-process Runner's
    /// wall-time deadline behaviour).
    ///
    /// Note: the assertion is on the typed error, not on wall-clock
    /// time — flaky wall-clock assertions in unit tests are a known
    /// pain point and we have no way to confirm "within 1 second" on
    /// arbitrary CI hardware. The fact that the test completes at
    /// all (rather than hanging) is the structural proof; CI's
    /// per-test timeout catches the regression case.
    #[test]
    fn fuel_exhaustion_traps_runaway_loop() {
        let runner = WasmRunner::new(secure_defaults_policy());
        // 10**9 iterations would consume hundreds of millions of Wasm
        // ops in the Starlark interpreter; well past DEFAULT_WASM_FUEL.
        let script = r#"
def runaway():
    for _ in range(1000000000):
        pass

runaway()
"#;
        let err = runner
            .run("test", script, "runaway.star")
            .expect_err("runaway loop should trip the fuel limit");
        match err {
            DenyxError::RuntimeLimit(_) => {}
            other => panic!("expected DenyxError::RuntimeLimit, got {other:?}"),
        }
    }

    /// `[runtime] max_seconds = 0` should fire `RuntimeLimit` on the
    /// FIRST effecting builtin call. Mirrors the in-process Runner
    /// behaviour (lib.rs:376) — closes the parity gap surfaced by
    /// examples/local_executor/probe_layer_variants.py.
    #[test]
    fn deadline_zero_max_seconds_trips_first_effecting_call_env_read() {
        let policy_path = write_temp_policy(
            "deadline_env_read",
            r#"[runtime]
max_seconds = 0

[environment]
allow_vars = ["USER", "HOME", "PATH"]
"#,
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let script = r#"
print(env.read("USER"))
"#;
        let err = runner
            .run("test", script, "deadline_env_read.star")
            .expect_err("env.read should trip the wall-time deadline before reading");
        match &err {
            DenyxError::RuntimeLimit(msg) => {
                assert!(
                    msg.contains("wall-time deadline"),
                    "expected wall-time deadline message, got: {msg}"
                );
                assert!(
                    msg.contains("env.read"),
                    "deadline message should name the capability, got: {msg}"
                );
            }
            other => panic!("expected DenyxError::RuntimeLimit, got {other:?}"),
        }
    }

    /// Same property on a different capability — confirms the deadline
    /// check is wired into every effecting builtin, not just env.read.
    #[test]
    fn deadline_zero_max_seconds_trips_first_effecting_call_fs_write() {
        // Use a dedicated subdir for write_allow so it doesn't include
        // the policy file's parent (/tmp). Denyx refuses self-writable
        // policies (an agent that can rewrite its own policy disables
        // every other rule).
        let target_dir = unique_tmp_path("deadline_fs_write_subdir");
        std::fs::create_dir_all(&target_dir).expect("mkdir target subdir");
        let target = target_dir.join("file.txt");
        let policy_path = write_temp_policy(
            "deadline_fs_write",
            &format!(
                "[runtime]
max_seconds = 0

[filesystem]
write_allow = [{:?}]
",
                target_dir.display().to_string() + "/**"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let script = format!(
            r#"
fs.write({:?}, "hello")
"#,
            target.display().to_string()
        );
        let err = runner
            .run("test", &script, "deadline_fs_write.star")
            .expect_err("fs.write should trip the wall-time deadline before writing");
        match &err {
            DenyxError::RuntimeLimit(msg) => {
                assert!(
                    msg.contains("wall-time deadline"),
                    "expected wall-time deadline message, got: {msg}"
                );
                assert!(
                    msg.contains("fs.write"),
                    "deadline message should name the capability, got: {msg}"
                );
            }
            other => panic!("expected DenyxError::RuntimeLimit, got {other:?}"),
        }
        assert!(
            !target.exists(),
            "deadline-tripped fs.write must not create the target file"
        );
    }

    /// AuditSink that captures every emitted event into a Vec, for
    /// assertion in audit-wiring tests. Mutex-guarded so the sink
    /// satisfies the AuditSink: Send + Sync bound.
    #[derive(Default)]
    struct RecordingAuditSink {
        events: std::sync::Mutex<Vec<AuditEvent>>,
    }

    impl AuditSink for RecordingAuditSink {
        fn emit(&self, event: AuditEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    /// Phase 4.10 — successful fs.read emits an `Allowed` audit event
    /// with the right capability and a populated detail.
    #[test]
    fn fs_read_success_emits_audit_event() {
        use crate::audit::AuditStatus;
        let file_path = unique_tmp_path("fs_read_audit_ok");
        std::fs::write(&file_path, "audit-ok").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_read_audit_ok",
            &format!(
                "[filesystem]\nread_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let sink = std::sync::Arc::new(RecordingAuditSink::default());
        let runner = WasmRunner::new(policy).with_audit(sink.clone());

        let script = format!("fs.read({:?})", file_path.display().to_string());
        runner.run("t-audit-ok", &script, "x.star").expect("runs");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        let events = sink.events.lock().unwrap();
        assert!(
            events.iter().any(|e| {
                e.capability == "fs.read"
                    && matches!(e.status, AuditStatus::Allowed)
                    && e.task_id == "t-audit-ok"
            }),
            "expected an Allowed fs.read event, got {events:?}"
        );
    }

    /// Phase 4.10 — policy-denied fs.read emits a `Denied` audit
    /// event capturing the reason.
    #[test]
    fn fs_read_denied_emits_audit_event() {
        use crate::audit::AuditStatus;
        let file_path = unique_tmp_path("fs_read_audit_deny");
        std::fs::write(&file_path, "audit-deny").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_read_audit_deny",
            "[filesystem]\nread_allow = [\"/dev/null\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let sink = std::sync::Arc::new(RecordingAuditSink::default());
        let runner = WasmRunner::new(policy).with_audit(sink.clone());

        let script = format!("fs.read({:?})", file_path.display().to_string());
        let _ = runner
            .run("t-audit-deny", &script, "x.star")
            .expect_err("denied path errors");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        let events = sink.events.lock().unwrap();
        assert!(
            events.iter().any(|e| {
                e.capability == "fs.read"
                    && matches!(e.status, AuditStatus::Denied)
                    && e.task_id == "t-audit-deny"
            }),
            "expected a Denied fs.read event, got {events:?}"
        );
    }

    /// Phase 4.10 — step counter increments across calls. Two
    /// allow-path fs.read calls produce two events with distinct
    /// `.step` values.
    #[test]
    fn audit_step_counter_increments_per_call() {
        let file_a = unique_tmp_path("step_a");
        let file_b = unique_tmp_path("step_b");
        std::fs::write(&file_a, "a").expect("a");
        std::fs::write(&file_b, "b").expect("b");
        let policy_path = write_temp_policy(
            "audit_step",
            &format!(
                "[filesystem]\nread_allow = [{:?}, {:?}]\n",
                file_a.display().to_string(),
                file_b.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let sink = std::sync::Arc::new(RecordingAuditSink::default());
        let runner = WasmRunner::new(policy).with_audit(sink.clone());

        let script = format!(
            "fs.read({:?}); fs.read({:?})",
            file_a.display().to_string(),
            file_b.display().to_string()
        );
        runner.run("t-step", &script, "x.star").expect("runs");
        let _ = std::fs::remove_file(&file_a);
        let _ = std::fs::remove_file(&file_b);
        let _ = std::fs::remove_file(&policy_path);

        let events = sink.events.lock().unwrap();
        let fs_steps: Vec<u32> = events
            .iter()
            .filter(|e| e.capability == "fs.read")
            .map(|e| e.step)
            .collect();
        assert!(
            fs_steps.len() >= 2 && fs_steps[0] != fs_steps[1],
            "expected distinct step values for two fs.read events, got {fs_steps:?}"
        );
    }

    /// Recording ConfirmHook for use in Phase 4.11 tests. Captures the
    /// most recent ConfirmRequest the hook was asked about and lets
    /// the test choose Allow / Deny per-call.
    struct RecordingConfirm {
        decision: ConfirmDecision,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl ConfirmHook for RecordingConfirm {
        fn confirm(&self, req: &ConfirmRequest) -> ConfirmDecision {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{}: {}", req.capability, req.summary));
            self.decision
        }
    }

    /// Phase 4.11 — capability listed in requires_approval triggers
    /// the confirm hook; an Allow decision lets the operation proceed.
    #[test]
    fn fs_read_requires_approval_calls_confirm_hook() {
        let file_path = unique_tmp_path("fs_read_confirm_ok");
        std::fs::write(&file_path, "confirmed").expect("write fixture");
        let policy_path = write_temp_policy(
            "fs_read_confirm_ok",
            &format!(
                "requires_approval = [\"fs.read\"]\n\n[filesystem]\nread_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let confirm = std::sync::Arc::new(RecordingConfirm {
            decision: ConfirmDecision::Allow,
            seen: std::sync::Mutex::new(vec![]),
        });
        let runner = WasmRunner::new(policy).with_confirm_hook(confirm.clone());

        let script = format!("print(fs.read({:?}))", file_path.display().to_string());
        let outcome = runner.run("test", &script, "x.star").expect("runs");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        let seen = confirm.seen.lock().unwrap();
        assert!(
            seen.iter().any(|s| s.starts_with("fs.read: fs.read:")),
            "confirm hook should have been called with fs.read summary; got {seen:?}"
        );
        assert_eq!(outcome.printed, vec!["confirmed".to_string()]);
    }

    /// Phase 4.11 — confirm Deny surfaces as DenyxError::ConfirmDenied.
    #[test]
    fn fs_write_confirm_deny_surfaces_typed_error() {
        let file_path = unique_tmp_path("fs_write_confirm_deny");
        let _ = std::fs::remove_file(&file_path);
        let policy_path = write_temp_policy(
            "fs_write_confirm_deny",
            &format!(
                "requires_approval = [\"fs.write\"]\n\n[filesystem]\nwrite_allow = [{:?}]\n",
                file_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let confirm = std::sync::Arc::new(RecordingConfirm {
            decision: ConfirmDecision::Deny,
            seen: std::sync::Mutex::new(vec![]),
        });
        let runner = WasmRunner::new(policy).with_confirm_hook(confirm);

        let script = format!(
            "fs.write({:?}, \"should not appear\")",
            file_path.display().to_string()
        );
        let err = runner
            .run("test", &script, "x.star")
            .expect_err("confirm deny should error");
        let exists_after = file_path.exists();
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::ConfirmDenied(_) => {}
            other => panic!("expected DenyxError::ConfirmDenied, got {other:?}"),
        }
        assert!(
            !exists_after,
            "confirm-denied fs.write must not create the target file"
        );
    }

    /// Phase 4.11 — subprocess.exec per-argv requires_approval_args
    /// fires the confirm hook even when subprocess.exec is broadly
    /// allowed. Deny → DenyxError::ConfirmDenied.
    #[test]
    fn subprocess_exec_argv_requires_approval_calls_confirm_hook() {
        let policy_path = write_temp_policy(
            "subprocess_argv_confirm",
            "[subprocess]\nallow_commands = [\"echo\"]\n\n[subprocess.requires_approval_args]\necho = [\"sensitive\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let confirm = std::sync::Arc::new(RecordingConfirm {
            decision: ConfirmDecision::Deny,
            seen: std::sync::Mutex::new(vec![]),
        });
        let runner = WasmRunner::new(policy).with_confirm_hook(confirm.clone());

        let script = r#"subprocess.exec(["echo", "sensitive", "payload"])"#;
        let err = runner
            .run("test", script, "x.star")
            .expect_err("argv-pattern confirm deny should error");
        let _ = std::fs::remove_file(&policy_path);

        match err {
            DenyxError::ConfirmDenied(_) => {}
            other => panic!("expected DenyxError::ConfirmDenied, got {other:?}"),
        }
        let seen = confirm.seen.lock().unwrap();
        assert!(
            !seen.is_empty(),
            "confirm hook should have been called for per-argv pattern"
        );
    }

    /// Final parity gap closer: an outbound fs.write whose content
    /// matches a tainted substring (from a prior local-only fs.read)
    /// must refuse, not redact. Mirrors the in-process Runner's
    /// `enforce_outbound_taint`.
    #[test]
    fn fs_write_outbound_taint_refuses() {
        let secret_path = unique_tmp_path("outbound_taint_secret");
        let secret = "outbound-taint-fixture-XYZ123";
        std::fs::write(&secret_path, secret).expect("write secret fixture");

        let target_path = unique_tmp_path("outbound_taint_target");
        let _ = std::fs::remove_file(&target_path);

        let policy_path = write_temp_policy(
            "outbound_taint",
            &format!(
                "[filesystem]\nlocal_only_read = [{:?}]\nwrite_allow = [{:?}]\n",
                secret_path.display().to_string(),
                target_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!(
            "_s = fs.read({:?})\nfs.write({:?}, _s)",
            secret_path.display().to_string(),
            target_path.display().to_string()
        );
        let err = runner
            .run("test", &script, "x.star")
            .expect_err("outbound taint should refuse");
        let exists_after = target_path.exists();
        let _ = std::fs::remove_file(&secret_path);
        let _ = std::fs::remove_file(&target_path);
        let _ = std::fs::remove_file(&policy_path);

        // Either the static verifier catches the read+write pattern,
        // or the runtime outbound-taint check catches the bytes
        // flowing through the host closure — both are valid
        // denials of the same threat (local-only data flowing
        // outbound). Accept either.
        match err {
            DenyxError::Policy(_) | DenyxError::Verifier(_) => {}
            other => panic!("expected Policy or Verifier denial, got {other:?}"),
        }
        assert!(
            !exists_after,
            "outbound-taint-refused fs.write must not create target"
        );
    }

    /// Same outbound refusal for net.http_post body. Skips the
    /// host_is_local_only gate because the destination is not in
    /// local_only_hosts.
    #[test]
    fn net_http_post_outbound_taint_refuses() {
        let secret_path = unique_tmp_path("http_taint_secret");
        let secret = "http-outbound-fixture-ABC789";
        std::fs::write(&secret_path, secret).expect("write secret fixture");

        let policy_path = write_temp_policy(
            "http_outbound_taint",
            &format!(
                "[filesystem]\nlocal_only_read = [{:?}]\n\n[network]\nhttp_post_allow = [\"example.com\"]\n",
                secret_path.display().to_string()
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = format!(
            "_s = fs.read({:?})\nnet.http_post(\"https://example.com\", _s)",
            secret_path.display().to_string()
        );
        let err = runner
            .run("test", &script, "x.star")
            .expect_err("outbound taint over HTTP should refuse");
        let _ = std::fs::remove_file(&secret_path);
        let _ = std::fs::remove_file(&policy_path);

        // Same as fs.write above — verifier may catch this statically
        // before the runtime outbound-taint check runs. Both are
        // valid denials of local-only-data-flowing-outbound.
        match err {
            DenyxError::Policy(_) | DenyxError::Verifier(_) => {}
            other => panic!("expected Policy or Verifier denial, got {other:?}"),
        }
    }

    /// Phase 4.X env filtering: subprocess.exec should expose only the
    /// vars policy.subprocess_env returns. We set a probe var on the
    /// host, leave it OUT of allow_vars, then have the child print
    /// its env via `env`. The probe must NOT appear.
    #[test]
    fn subprocess_exec_env_filtered_to_policy_allow_vars() {
        let probe_name = format!("DENYX_WASM_ENV_PROBE_{}", std::process::id());
        std::env::set_var(&probe_name, "should-not-leak");

        // Policy allows `env` but NOT our probe var. PATH is auto-
        // injected by the in-process Runner's subprocess_env so the
        // child can find /usr/bin/env.
        let policy_path = write_temp_policy(
            "subprocess_env_filter",
            "[subprocess]\nallow_commands = [\"env\"]\n\n[environment]\nallow_vars = [\"PATH\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);

        let script = r#"print(subprocess.exec(["env"]))"#;
        let outcome = runner
            .run("test", script, "x.star")
            .expect("subprocess.exec runs");
        std::env::remove_var(&probe_name);
        let _ = std::fs::remove_file(&policy_path);

        let printed = outcome.printed.join("\n");
        assert!(
            !printed.contains(&probe_name),
            "probe var leaked into child env: {printed:?}"
        );
    }

    // ---- Round 4 wasm-path regressions (dns_check, bwrap sandbox,
    // HTTP timeout, guest-length bounds) — the wasm sandbox became
    // the default execution path in v0.4.0 without carrying over
    // four properties the in-process Runner already had. See
    // docs/security-pentest-r4-wasm-path-regressions.md.

    /// Mirrors `denyx_host::tests::host::dns_resolves_hostname_through_deny_cidr`
    /// but against `WasmRunner`. `localhost` reliably resolves to
    /// 127.0.0.1 / ::1 on every POSIX system, so this exercises the
    /// full DNS-then-policy path without a real network round-trip.
    #[test]
    fn dns_resolves_hostname_through_deny_cidr() {
        let policy_path = write_temp_policy(
            "dns_deny_cidr",
            "[network]\nhttp_get_allow = [\"localhost\"]\ndeny_ips = [\"127.0.0.0/8\", \"::1/128\"]\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let err = runner
            .run("t1", r#"net.http_get("http://localhost:1/")"#, "test.star")
            .expect_err("hostname resolving to a denied IP must be refused");
        let _ = std::fs::remove_file(&policy_path);
        assert!(
            matches!(err, DenyxError::Policy(_)),
            "expected policy violation from DNS-resolved deny, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("127.") || msg.contains("::1"),
            "expected resolved-IP diagnostic, got: {msg}"
        );
    }

    /// A hung backend must not hang the wasm path indefinitely — the
    /// per-request `.timeout(policy.network_timeout())` that the
    /// in-process Runner always set was missing on every wasm HTTP
    /// verb. Binds an ephemeral port, accepts but never responds,
    /// and asserts the call fails within a few seconds against a
    /// 1-second `[network].timeout_seconds`.
    #[test]
    fn http_get_aborts_within_timeout_against_unresponsive_backend() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let _bg = std::thread::spawn(move || {
            let mut held = Vec::new();
            for conn in listener.incoming().flatten() {
                held.push(conn);
            }
        });

        let policy_path = write_temp_policy(
            "http_timeout",
            "[network]\nhttp_get_allow = [\"127.0.0.1\"]\ntimeout_seconds = 1\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!(r#"net.http_get("http://127.0.0.1:{port}/never-responds")"#);

        let started = std::time::Instant::now();
        let err = runner
            .run("t1", &src, "test.star")
            .expect_err("unresponsive backend must not hang forever");
        let elapsed = started.elapsed();
        let _ = std::fs::remove_file(&policy_path);

        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "timeout should fire within ~1s; took {elapsed:?}"
        );
        assert!(
            !err.to_string().is_empty(),
            "expected an error message, got empty: {err:?}"
        );
    }

    /// `[subprocess].sandbox = "bwrap"` must be honored on the wasm
    /// path exactly as it is on the native Runner: a policy that
    /// permits a command AND (accidentally or not) allow-lists a
    /// host-only path must still have that path hidden inside the
    /// sandbox, because the jail — not the argv path-gate — is what's
    /// under test here. Skips cleanly where bubblewrap can't run
    /// (e.g. restricted CI runners without user namespaces).
    #[test]
    fn bwrap_sandbox_hides_host_only_path_even_when_argv_gate_allows_it() {
        fn bwrap_works() -> bool {
            std::process::Command::new("bwrap")
                .args([
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--ro-bind",
                    "/bin",
                    "/bin",
                    "--unshare-all",
                    "--",
                    "/bin/true",
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        if !bwrap_works() {
            eprintln!(
                "skipping: bwrap is not installed or cannot create a working \
                 sandbox in this environment"
            );
            return;
        }

        let policy_path = write_temp_policy(
            "bwrap_sandbox",
            "[filesystem]\nread_allow = [\"/etc/**\"]\n\n[environment]\nallow_vars = [\"PATH\"]\n\n[subprocess]\nallow_commands = [\"cat\"]\nsandbox = \"bwrap\"\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        // The argv path-gate accepts /etc/<file> because read_allow
        // covers it; the sandbox doesn't bind-mount /etc at all, so
        // the child fails to find a path that's host-real but not
        // jail-real. Without the bwrap branch wired into WasmRunner,
        // this would succeed (real ambient filesystem access).
        let result = runner.run(
            "t1",
            r#"subprocess.exec(["cat", "/etc/denyx_does_not_exist_in_sandbox.txt"])"#,
            "test.star",
        );
        let _ = std::fs::remove_file(&policy_path);
        assert!(
            result.is_err(),
            "subprocess inside the wasm-path bwrap sandbox should fail to find a host-only path"
        );
    }

    /// Pure arithmetic unit tests for `validate_guest_len`, the core
    /// of the guest-length bounds check every `(ptr, len)` guest
    /// import argument goes through before a host-side `vec![0u8; len]`
    /// allocation. Exercises the property directly rather than via a
    /// live wasmtime `Memory`, since a legitimate Starlark script
    /// can't fabricate an out-of-bounds `(ptr, len)` pair itself — the
    /// compiled interpreter always passes the real length of the
    /// string it's marshalling. The defect this closes is a
    /// hypothetical corrupted/malicious raw guest module calling a
    /// host import directly with a length that doesn't match its
    /// actual memory size.
    #[test]
    fn validate_guest_len_accepts_in_bounds_request() {
        assert_eq!(validate_guest_len(0, 100, 65536).unwrap(), 100);
        assert_eq!(validate_guest_len(65436, 100, 65536).unwrap(), 100);
    }

    #[test]
    fn validate_guest_len_rejects_length_past_end_of_memory() {
        assert!(validate_guest_len(0, 65537, 65536).is_err());
        assert!(validate_guest_len(65437, 100, 65536).is_err());
    }

    #[test]
    fn validate_guest_len_rejects_max_u32_length_against_small_memory() {
        // The exact shape of the pre-fix bug: a script-controlled
        // `len` near `u32::MAX` against a guest that only actually has
        // one 64KiB page of linear memory.
        assert!(validate_guest_len(0, u32::MAX, 65536).is_err());
    }

    #[test]
    fn validate_guest_len_rejects_max_ptr_and_len_against_small_memory() {
        // ptr and len are both u32, promoted to u64 before adding, so
        // the sum can never itself overflow u64 — this exercises the
        // realistic failure mode instead (huge ptr+len against a
        // guest that only has a small amount of actual memory).
        assert!(validate_guest_len(u32::MAX, u32::MAX, 65536).is_err());
    }

    // ---- [runtime].no_output_after_local_only_read (wasm path) ----
    //
    // Mirrors crates/host/tests/runtime_no_output_after_local_only_read.rs's
    // native-runner tests against WasmRunner. Uses a variable-arg
    // fs.read (`p = "..."; fs.read(p)`) so the pre-exec verifier's
    // literal-arg-only taint_flow check doesn't short-circuit before
    // the runtime flag gets a chance to fire.

    #[test]
    fn no_output_after_local_only_read_denies_unrelated_print_when_flag_set() {
        let secret_path = unique_tmp_path("no_output_secret_deny");
        std::fs::write(&secret_path, "irrelevant-secret-value").expect("write fixture");
        let path_lit = secret_path.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "no_output_deny",
            &format!(
                "[filesystem]\nlocal_only_read = [\"{path_lit}\"]\n\n\
                 [runtime]\nno_output_after_local_only_read = true\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src =
            format!("p = \"{path_lit}\"\nx = fs.read(p)\nprint(\"unrelated to the secret\")\n");
        let err = runner
            .run("t1", &src, "test.star")
            .expect_err("output after a local-only read must be refused when the flag is set");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&secret_path);
        assert!(
            matches!(err, DenyxError::Policy(_)),
            "expected DenyxError::Policy, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("no_output_after_local_only_read") || msg.contains("local-only read"),
            "expected a message naming the flag/property, got: {msg}"
        );
    }

    #[test]
    fn no_output_after_local_only_read_allows_output_with_no_local_only_read() {
        let policy_path = write_temp_policy(
            "no_output_clean",
            "[runtime]\nno_output_after_local_only_read = true\n",
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let outcome = runner
            .run(
                "t1",
                r#"print("no local-only read ever happened in this script")"#,
                "test.star",
            )
            .expect("no local-only read occurred, so output must be unaffected by the flag");
        let _ = std::fs::remove_file(&policy_path);
        assert_eq!(
            outcome.printed,
            vec!["no local-only read ever happened in this script".to_string()]
        );
    }

    #[test]
    fn no_output_after_local_only_read_allows_output_when_flag_unset_default() {
        let secret_path = unique_tmp_path("no_output_secret_default_off");
        std::fs::write(&secret_path, "irrelevant-secret-value").expect("write fixture");
        let path_lit = secret_path.to_string_lossy().replace('\\', "/");

        // No [runtime] section at all — flag defaults to false.
        let policy_path = write_temp_policy(
            "no_output_default_off",
            &format!("[filesystem]\nlocal_only_read = [\"{path_lit}\"]\n"),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src =
            format!("p = \"{path_lit}\"\nx = fs.read(p)\nprint(\"unrelated to the secret\")\n");
        let outcome = runner
            .run("t1", &src, "test.star")
            .expect("flag defaults to off; unrelated output after a local-only read is unaffected");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&secret_path);
        assert_eq!(outcome.printed, vec!["unrelated to the secret".to_string()]);
    }

    // ---- [runtime].max_calls_per_capability / max_total_calls (wasm) ----
    //
    // Mirrors crates/host/tests/runtime_call_limits.rs's native-runner
    // tests against WasmRunner.

    #[test]
    fn max_calls_per_capability_allows_up_to_the_cap_and_denies_the_next() {
        let fixture = unique_tmp_path("call_limit_fixture");
        std::fs::write(&fixture, "hello").expect("write fixture");
        let path_lit = fixture.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "call_limit_deny",
            &format!(
                "[filesystem]\nread_allow = [\"{path_lit}\"]\n\n\
                 [runtime.max_calls_per_capability]\n\"fs.read\" = 2\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!("p = \"{path_lit}\"\nfs.read(p)\nfs.read(p)\nfs.read(p)\n");
        let err = runner
            .run("t1", &src, "test.star")
            .expect_err("the 3rd fs.read call must be refused once the cap of 2 is reached");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&fixture);
        assert!(
            matches!(err, DenyxError::RuntimeLimit(_)),
            "expected DenyxError::RuntimeLimit, got: {err:?}"
        );
        assert!(
            err.to_string().contains("max_calls_per_capability"),
            "expected a message naming the cap, got: {err}"
        );
    }

    #[test]
    fn max_calls_per_capability_two_calls_at_the_cap_succeed() {
        let fixture = unique_tmp_path("call_limit_fixture_ok");
        std::fs::write(&fixture, "hello").expect("write fixture");
        let path_lit = fixture.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "call_limit_ok",
            &format!(
                "[filesystem]\nread_allow = [\"{path_lit}\"]\n\n\
                 [runtime.max_calls_per_capability]\n\"fs.read\" = 2\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!(
            "p = \"{path_lit}\"\nfs.read(p)\nfs.read(p)\nprint(\"both calls succeeded\")\n"
        );
        let outcome = runner
            .run("t1", &src, "test.star")
            .expect("exactly 2 calls against a cap of 2 must succeed");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&fixture);
        assert_eq!(outcome.printed, vec!["both calls succeeded".to_string()]);
    }

    #[test]
    fn max_total_calls_counts_across_different_capabilities() {
        let fixture = unique_tmp_path("total_call_limit_fixture");
        std::fs::write(&fixture, "hello").expect("write fixture");
        let path_lit = fixture.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "total_call_limit",
            &format!(
                "[filesystem]\nread_allow = [\"{path_lit}\"]\n\n\
                 [environment]\nallow_vars = [\"PATH\"]\n\n\
                 [runtime]\nmax_total_calls = 2\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!("p = \"{path_lit}\"\nfs.read(p)\nenv.read(\"PATH\")\nfs.read(p)\n");
        let err = runner
            .run("t1", &src, "test.star")
            .expect_err("the 3rd call must be refused once max_total_calls=2 is reached");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&fixture);
        assert!(
            matches!(err, DenyxError::RuntimeLimit(_)),
            "expected DenyxError::RuntimeLimit, got: {err:?}"
        );
        assert!(
            err.to_string().contains("max_total_calls"),
            "expected a message naming the cap, got: {err}"
        );
    }

    #[test]
    fn no_caps_configured_allows_unlimited_calls() {
        let fixture = unique_tmp_path("no_call_limit_fixture");
        std::fs::write(&fixture, "hello").expect("write fixture");
        let path_lit = fixture.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "no_call_limit",
            &format!("[filesystem]\nread_allow = [\"{path_lit}\"]\n"),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!(
            "p = \"{path_lit}\"\ndef go():\n    for _ in range(50):\n        fs.read(p)\n    print(\"done\")\ngo()\n"
        );
        let outcome = runner
            .run("t1", &src, "test.star")
            .expect("with no caps configured, repeated calls are unaffected");
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&fixture);
        assert_eq!(outcome.printed, vec!["done".to_string()]);
    }

    // ---- Phase 3 (wasm/native parity review) regressions ----

    /// Before the Phase 3 `check_outbound_taint` extraction, wasm's
    /// subprocess.exec applied the outbound-taint refusal
    /// unconditionally — unlike the native Runner, which skips it when
    /// the command itself is `local_only_commands`-marked (that
    /// command's own stdout/stderr is also tainted, so a secret passed
    /// to it can't escape via that channel). This denied legitimate
    /// local-only-command use on wasm that native allowed.
    #[test]
    fn subprocess_local_only_command_may_receive_tainted_argv() {
        let secret_path = unique_tmp_path("local_only_cmd_secret");
        std::fs::write(&secret_path, "secret-value-for-local-sink").expect("write fixture");
        let path_lit = secret_path.to_string_lossy().replace('\\', "/");

        let policy_path = write_temp_policy(
            "local_only_cmd",
            &format!(
                "[filesystem]\nlocal_only_read = [\"{path_lit}\"]\n\n\
                 [subprocess]\nallow_commands = [\"echo\"]\nlocal_only_commands = [\"echo\"]\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let runner = WasmRunner::new(policy);
        let src = format!(
            "p = \"{path_lit}\"\nsecret = fs.read(p)\nsubprocess.exec([\"echo\", secret])\nprint(\"subprocess succeeded\")\n"
        );
        let outcome = runner.run("t1", &src, "test.star").expect(
            "a local-only command must be allowed to receive a tainted argv, matching native",
        );
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&secret_path);
        assert_eq!(outcome.printed, vec!["subprocess succeeded".to_string()]);
    }

    /// Before the `emit_scrubbed`/`emit_with_taint_scrub` fix, wasm's
    /// audit emission bypassed taint scrubbing entirely — an
    /// outbound-taint-refusal denial's `target` field (built from the
    /// RAW argument value) was written to the audit log unredacted.
    /// See crates/host/tests/audit_scrub_wasm_native_parity.rs for the
    /// full integration-level reproducer against both runners; this is
    /// a fast unit-level pin of the same property.
    #[test]
    fn denied_outbound_taint_audit_event_is_scrubbed() {
        use crate::confirm::DenyAllConfirm;
        use std::sync::Mutex;

        #[derive(Default)]
        struct Capture(Mutex<Vec<crate::AuditEvent>>);
        impl crate::AuditSink for Capture {
            fn emit(&self, event: crate::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let secret_path = unique_tmp_path("audit_scrub_secret");
        std::fs::write(&secret_path, "TOPSECRET-must-not-leak").expect("write fixture");
        let path_lit = secret_path.to_string_lossy().replace('\\', "/");
        let out_path = unique_tmp_path("audit_scrub_out");
        let out_path_lit = out_path.to_string_lossy().replace('\\', "/");

        // The path is read from an env var at runtime rather than
        // passed as a literal or a directly-foldable variable — the
        // static verifier's AST-based taint pass (T6.2-T6.6) now
        // resolves simple literal/variable/`+`-concatenation
        // indirection, so a script using those shapes gets refused
        // pre-execution, before any runtime audit event fires. This
        // test is specifically about the RUNTIME's audit-scrub
        // behaviour, so the fixture must reach the runtime layer —
        // `env.read(...)`'s return value is a call result, not
        // statically foldable, so the static pass cannot resolve it.
        let path_var = format!("DENYX_WASM_AUDIT_SCRUB_PATH_{}", std::process::id());
        std::env::set_var(&path_var, &path_lit);

        let policy_path = write_temp_policy(
            "audit_scrub",
            &format!(
                "[filesystem]\nlocal_only_read = [\"{path_lit}\"]\nwrite_allow = [\"{out_path_lit}\"]\n\n\
                 [environment]\nallow_vars = [{path_var:?}]\n"
            ),
        );
        let policy = Policy::load(&policy_path).expect("policy loads");
        let cap = std::sync::Arc::new(Capture::default());
        let runner = WasmRunner::new(policy)
            .with_audit(cap.clone())
            .with_confirm_hook(std::sync::Arc::new(DenyAllConfirm));
        let src = format!(
            "p = env.read({path_var:?})\nsecret = fs.read(p)\nfs.write(\"{out_path_lit}\", secret)\n"
        );
        let result = runner.run("t1", &src, "test.star");
        std::env::remove_var(&path_var);
        let _ = std::fs::remove_file(&policy_path);
        let _ = std::fs::remove_file(&secret_path);
        let _ = std::fs::remove_file(&out_path);

        assert!(
            result.is_err(),
            "outbound taint refusal must deny the write"
        );
        let events = cap.0.lock().unwrap();
        assert!(!events.is_empty(), "expected at least one audit event");
        for event in events.iter() {
            let serialized = serde_json::to_string(&event.detail).unwrap();
            assert!(
                !serialized.contains("TOPSECRET-must-not-leak"),
                "raw secret leaked into an audit event: {serialized}"
            );
        }
    }
}
