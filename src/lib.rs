//! farfield: shows which services on your computer talk to the internet, and
//! lets you silence them. keep it near.
//!
//! The crate is organised as the specification's components (§10.1):
//! collectors produce [`snapshot::Snapshot`]s, the pure [`engine`] turns them
//! into [`engine::State`], and the CLI and TUI present that state.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod ai;
pub mod app;
pub mod cli;
pub mod collector;
pub mod config;
pub mod daemon;
pub mod demo;
pub mod doctor;
pub mod enforce;
pub mod engine;
pub mod format;
pub mod helper;
pub mod history;
pub mod labels;
pub mod model;
pub mod net;
pub mod paths;
pub mod policy;
pub mod present;
pub mod report;
pub mod runner;
pub mod snapshot;
pub mod statefile;
pub mod tui;
