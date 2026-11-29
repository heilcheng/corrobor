//! Session-transcript engine inherited from VectorInstitute/backcheck (Apache-2.0).
//!
//! These modules parse Claude Code session records, build a ledger of what the recorded tool
//! calls show, extract checkable statements from assistant prose, and recognise test-runner
//! output. Corrobor's own detectors, reports and integrity checks are built on top of them.
//! Upstream: https://github.com/VectorInstitute/backcheck (archived), commit 9d796e4.

pub mod claims;
pub mod evidence;
pub mod runners;
pub mod session;
pub mod tamper;
pub mod transcript;
pub mod verify;
