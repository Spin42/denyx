# Defensive review, 17 December 2026

Scope was one local Linux checkout of the Rust workspace (6263c93),
Elixir server (3e65b8e) and dashboard (1e95537). This was a dependency
and regression review. It cannot establish that every path is safe.

## Dependencies

Cargo Audit 0.23.0 loaded 1,654 RustSec advisories. On the original
workspace lock it reported 47 vulnerability matches in 406 dependencies.
These counts include multiple advisories for the same crate and features
that may be inactive. No reachability estimate was made. One example is
the [cap-primitives filesystem advisory](https://rustsec.org/advisories/RUSTSEC-2026-0482.html).

After updating Wasmtime and WASI to 48.0.11 and refreshing affected
dependencies, the same database reported no vulnerability matches for
the workspace (399 dependencies) or fuzz lock (372). Five unmaintained
crates remain in the workspace, including chrono, derivative, fxhash,
paste and unsafe-libyaml. Check their dependency paths before replacing
them. The Python smoke example had an unused Cargo.lock without a Cargo
manifest. Removing it does not check the Python environment.

Both Elixir projects reported no retired or advisory packages under
`mix hex.audit`. Scans depend on published data. The Rust client retains
ring with classical TLS key exchange for private trust roots. Rebuild
and deploy the Rust binaries and the validator to pick up the updates.

## Checks and boundaries

- Rust 1.100.1, rebuilt wasm32-wasip1 interpreter. 910 workspace tests
  and 15 loopback client tests passed. The fuzz workspace compiled.
  No sustained fuzzing or external penetration test was conducted.
- Nine server and 19 dashboard tests passed. Regression cases cover
  a review presented in a different login session, a non-private
  operator directory, and validator files with unsafe permissions.
  The file checks assume trusted owners and ancestors and cannot
  prevent replacement between inspection and use.
- The dashboard contract used disposable PostgreSQL roles and two local
  TLS listeners. One Rust worker accepted a signed policy and delivered
  a tool result. Checks also covered named registration, rotation,
  revocation, stale receipts, conflicting edits and rollback.
- The test ran the worker over standard input under the test user.
  Verify Unix socket and service-user separation on installed hosts.
  Check the real identity provider, proxy, private key custody and
  database roles before deployment. An operator with database ownership
  can change history. A compromised dashboard can use its mounted
  credentials. Evidence cannot establish what ran outside Denyx.

See the [threat model](04-security-threat-model.md) for additional limits.

## Dependency follow-up (693ba81)

The earlier scan describes the graph before the timestamp and YAML changes.
Jiff now supplies timestamps. Hermes configuration uses yaml_serde 0.10.7
and libyaml-rs in place of serde_yaml and unsafe-libyaml. The YAML library
requires Rust 1.82. The full runtime still requires at least Rust 1.95.

With 1,659 advisories loaded, Cargo Audit reported three maintenance
warnings and no vulnerability matches for each lockfile (394 workspace
dependencies, 367 fuzz dependencies). The monitoring-only CLI includes
none of the original five packages. In the runtime graph, Starlark 0.13
uses derivative and paste, starlark_syntax uses derivative, and starlark_map
uses fxhash. Checking the published manifests of starlark 0.14.3,
starlark_syntax 0.14.2 and starlark_map 0.14.2 showed the same requirements.
No interpreter upgrade or advisory suppression was applied. TASK-23 tracks
reassessment when the upstream dependencies change.
