//! `lrd` library: forge-agent-infra tooling.
//!
//! Agentic remote development environments for OS engineering: compile a
//! Nickel environment spec into cloud provisioning, and operate the
//! resulting sandbox. The CLI entry point is thin; everything testable
//! lives here.

pub mod acp_session;
pub mod artifact;
pub mod bootstrap;
pub mod bounds;
pub mod broker;
pub mod buildenv;
pub mod cli;
pub mod container_auth;
pub mod gitlab;
pub mod homegit;
pub mod poll;
pub mod reap;
pub mod reconcile;
pub mod registry;
pub mod resolve;
pub mod run;
pub mod runner_exec;
pub mod runner_publish;
pub mod safe_outputs;
pub mod trust;
pub mod watch;
pub mod worker;
