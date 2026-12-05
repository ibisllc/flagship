//! Flagship's early-boot unlock client in Rust (architecture v2, BO01).
//!
//! Unlock v3 (docs/architecture-v2/pq-suites.md §30). Two entry points share
//! one implementation of the wire formats ([`v3`]):
//!
//! - [`compat`]: the `flagship-unseal` command line of
//!   `installer/unseal-helper`, byte for byte (flags, stdin/stdout, exit
//!   codes, stderr), so the binary can replace `/boot/flagship-unseal`.
//! - [`unlock`]: the whole premount unlock flow (lease, relay, cryptsetup) in
//!   one process, with the secret handed to cryptsetup through a pipe.
//!
//! Also: [`canonical`] (the box-auth header on the worker's GETs),
//! [`identity`] (the Ed25519 PKCS#8 boot key, `/boot/flagship-boot-key.pem`),
//! [`tpm`] (TPM custody and the projection counter).
#![forbid(unsafe_code)]

pub mod canonical;
pub mod compat;
pub mod goerr;
pub mod goflag;
pub mod gohex;
pub mod gojson;
pub mod hardening;
pub mod identity;
pub mod tpm;
pub mod unlock;
pub mod v3;
