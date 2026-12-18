//! Denyx host: embeds Starlark, registers capability-typed builtins,
//! enforces a [`Policy`] at every effecting call, and emits an audit log.
//!
//! The integration shape is:
//!
//! 1. Caller builds a [`Runner`] with a loaded `Policy`, an audit sink,
//!    and a [`ConfirmHook`].
//! 2. Caller hands a Starlark source string to [`Runner::run`].
//! 3. Runner runs the pre-execution verifier (rejects calls to
//!    not-allowed builtins before any code executes).
//! 4. Runner evaluates the script. Each capability-gated builtin
//!    re-checks the policy at call time and emits an audit event.

pub use denyx_policy::{Policy, PolicyError};
use thiserror::Error;

pub mod audit;
pub mod confirm;
pub mod delivery;
pub mod policy_host_consistency;
pub mod profile;
pub mod project_diagnosis;
pub mod provider;
pub mod startup_block;
pub mod team;
pub mod telemetry;
pub use audit::{
    verify_chain, AuditEvent, AuditSink, AuditStatus, HttpAuditSink, JsonlAuditSink, NullAuditSink,
    VerifyFailure, VerifyReport, GENESIS_PREV_HASH,
};
pub use confirm::{AllowAllConfirm, ConfirmDecision, ConfirmHook, ConfirmRequest, DenyAllConfirm};
#[derive(Debug, Error)]
pub enum DenyxError {
    #[error("starlark error: {0}")]
    Starlark(String),
    #[error("policy violation: {0}")]
    Policy(String),
    #[error("verifier rejected script: {0}")]
    Verifier(String),
    #[error("confirm hook denied capability {0}")]
    ConfirmDenied(String),
    #[error("runtime cap exceeded: {0}")]
    RuntimeLimit(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl From<PolicyError> for DenyxError {
    fn from(e: PolicyError) -> Self {
        DenyxError::Policy(e.to_string())
    }
}

/// Re-export the path type used by [`AuditEvent`] helpers.
pub use std::path::Path as AuditPath;

#[cfg(target_os = "linux")]
pub(crate) use denyx_policy::landlock_available;
#[cfg(not(target_os = "linux"))]
pub(crate) fn landlock_available() -> bool {
    false
}

#[cfg(feature = "runtime")]
mod child;
#[cfg(feature = "runtime")]
mod files;
#[cfg(all(feature = "runtime", target_os = "linux"))]
mod landlock_sandbox;
#[cfg(all(feature = "runtime", target_os = "linux"))]
mod seccomp;
#[cfg(feature = "runtime")]
pub mod taint;
#[cfg(feature = "runtime")]
pub mod verifier;
#[cfg(feature = "runtime")]
pub use taint::{redact, redact_lines, TaintRegistry, REDACTED};
#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
pub use runtime::*;
