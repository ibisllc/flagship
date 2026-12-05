//! Box key custody: the Rust backend for the flagship-keyd v1 contract (packages/keyd).
//!
//! Same wire protocol, operations, error codes, rate limits, audit lines and state files as the
//! TS service, so either backend can run against the same `/var/lib/flagship-keyd`. On top of
//! it: peer-credential caller checks, no core dumps, and zeroized key memory.
#![forbid(unsafe_code)]

pub mod acme;
pub mod archive;
pub mod authority;
pub mod boot_share;
pub mod crypto;
pub mod der;
pub mod files;
pub mod hardening;
pub mod org_cgk;
pub mod policy;
pub mod rekey;
pub mod revocation_list;
pub mod revocations;
pub mod server;
pub mod service;
pub mod tls;
pub mod wire;
