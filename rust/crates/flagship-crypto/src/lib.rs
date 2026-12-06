//! Small reviewed wrapper over the selected crypto providers: classical suites, hybrid X25519+ML-KEM-768 sealing and Ed25519+ML-DSA-65 AND-signatures.
//!
//! Status: draft, pending Q01 external cryptographic review. The box pilot (keyd's hybrid sign, `trust`) uses it.
//! Specification: `docs/architecture-v2/pq-suites.md`.
#![forbid(unsafe_code)]

pub mod access_execution;
pub mod access_orders;
pub mod account_backup;
pub mod auth_state;
pub mod authority_records;
pub mod ca_time;
pub mod command;
pub mod credential;
pub mod disk_backup_manifest;
pub mod disk_unlock_wrap;
mod ed25519_strict;
pub mod entitlements;
pub mod error;
pub mod head_receipt;
pub mod key_id;
pub mod maintainer_ca;
pub mod relay_feed_seal;
pub mod relay_mesh;
pub mod release;
mod rng;
pub mod seal;
pub mod server_share;
pub mod service_invite;
pub mod serving;
pub mod session;
pub mod sig;
pub mod trust;
pub mod tunnel_hello;

pub use error::CryptoError;
pub use key_id::key_id;
pub use seal::{
    HybridSealPublicKey, HybridSealSecretKey, Opened, SealOptions, open, seal, seal_with_randomness,
};
pub use sig::{HybridSigningKey, HybridVerifyingKey};
