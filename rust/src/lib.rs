//! WARDEN core library.
//!
//! Exposed as a library so multiple binaries can share it — chiefly the main
//! agent (`warden`) and the browser native-messaging host (`warden-nmh`).
//!
//! SRS refs: SRS-WARDEN-001.

pub mod agent;
pub mod analysis_endpoint;
pub mod capture;
pub mod client;
pub mod config;
pub mod crypto;
pub mod dashboard;
pub mod dns;
pub mod doh;
pub mod enforcement;
pub mod hosts_block;
pub mod logging;
pub mod notify;
pub mod proxy;
pub mod service;
pub mod store;
pub mod urlutil;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
