//! Corrobor cross-checks what coding agents say against what they changed and ran.
//!
//! The deterministic core lives here: no model is called anywhere in it. `integrity`,
//! `baseline` and `check` compare a working tree with an approved baseline. `audit` reads
//! recorded sessions through the inherited `backcheck` engine and holds assistant statements
//! against the runs and edits around them.

pub mod audit;
pub mod backcheck;
pub mod baseline;
pub mod changes;
pub mod check;
pub mod claimcheck;
pub mod cli;
pub mod contract;
pub mod coverage;
pub mod custom_runners;
pub mod export;
pub mod git;
pub mod hooklog;
pub mod hooksettings;
pub mod integrity;
pub mod metrics;
pub mod pyanalysis;
pub mod readers;
pub mod redact;
pub mod render;
pub mod report;
pub mod review;
pub mod session_graph;
pub mod store;
pub mod timeline;
pub mod util;
pub mod verify_run;
