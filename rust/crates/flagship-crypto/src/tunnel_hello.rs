//! The hybrid tunnel hello (`packages/protocol/src/tunnelHelloV3.ts`, pq-suites.md §35).
//!
//! A box proves at the relay that it is the server `.com` registered under a name, with one fresh statement signed by
//! both halves of its STK (hybrid only). Same order of checks and same codes as the TypeScript port.

use crate::trust::{
    BindingWire, Envelope, Expectation, PolicyState, Role, VerifiedBinding, hex,
    verify_binding, verify_critical_signature,
};
use flagship_protocol::parse::parse_lower_hex;
use sha2::{Digest, Sha256};

pub const TAG: &str = "flagship/tunnel-hello/v3";
/// How far a hello's clock may be from the relay's.
pub const SKEW_MS: u64 = 120_000;
const HYBRID_SUITE: &str = "hybrid-ed25519-mldsa65/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    Malformed,
    Stale,
    ServerMismatch,
    Suite,
    Binding,
    Signature,
}

impl HelloError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "hello-malformed",
            Self::Stale => "hello-stale",
            Self::ServerMismatch => "hello-server-mismatch",
            Self::Suite => "hello-suite",
            Self::Binding => "hello-binding",
            Self::Signature => "hello-signature",
        }
    }
}

fn server_id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.len() <= 253
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
}

/// `flagship/tunnel-hello/v3|<serverId>|<stkPub hex>|<nonce hex>|<issuedAt>`.
///
/// # Errors
/// [`HelloError::Malformed`] for a name, key or nonce that is not in its fixed shape.
pub fn canonical(
    server_id: &str,
    stk_ed25519_pub_hex: &str,
    nonce_hex: &str,
    issued_at: u64,
) -> Result<Vec<u8>, HelloError> {
    let hex_ok = |s: &str| parse_lower_hex(s, 32, 32).is_ok();
    if !server_id_ok(server_id)
        || !hex_ok(stk_ed25519_pub_hex)
        || !hex_ok(nonce_hex)
        || issued_at > 9_007_199_254_740_991
    {
        return Err(HelloError::Malformed);
    }
    Ok(format!("{TAG}|{server_id}|{stk_ed25519_pub_hex}|{nonce_hex}|{issued_at}").into_bytes())
}

/// Verifies one hello. Hybrid only, whatever the scope's policy says.
///
/// # Errors
/// A [`HelloError`]; its [`code`](HelloError::code) is the vectors' `expect`.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    server_id: &str,
    nonce_hex: &str,
    issued_at: u64,
    stk_ed25519_pub_hex: &str,
    suite: &str,
    signature_hex: &str,
    binding: Option<&VerifiedBinding>,
    now: u64,
) -> Result<(), HelloError> {
    let b = binding.ok_or(HelloError::Binding)?;
    if b.role() != Role::BoxStk || b.subject_id() != server_id {
        return Err(HelloError::ServerMismatch);
    }
    if suite != HYBRID_SUITE {
        return Err(HelloError::Suite);
    }
    if now.abs_diff(issued_at) > SKEW_MS {
        return Err(HelloError::Stale);
    }
    let stk = stk_ed25519_pub_hex.to_ascii_lowercase();
    let message = canonical(server_id, &stk, nonce_hex, issued_at)?;
    verify_critical_signature(
        &message,
        TAG,
        Envelope {
            suite,
            signature_hex,
        },
        &stk,
        Some(b),
        &PolicyState::legacy(),
    )
    .map(|_| ())
    .map_err(|e| match e.code() {
        "no-binding" | "binding-key-mismatch" => HelloError::Binding,
        _ => HelloError::Signature,
    })
}

/// The hello statement's bytes as lowercase hex, for callers that log or compare.
#[must_use]
pub fn canonical_hex(message: &[u8]) -> String {
    hex(message)
}

/// What `.com` and the relay log commit to for a server: SHA-256 of its STK's ML-DSA public key, lowercase hex.
///
/// # Errors
/// [`HelloError::Binding`] for a key that is not lowercase hex.
pub fn binding_digest_hex(mldsa_pub_hex: &str) -> Result<String, HelloError> {
    let key = parse_lower_hex(mldsa_pub_hex, 1, 1 << 16).map_err(|_| HelloError::Binding)?;
    Ok(hex(&Sha256::digest(&key)))
}

/// The binding a hello carries: verified under the registered STK, and only for the committed ML-DSA key.
///
/// # Errors
/// [`HelloError::Binding`] for anything that does not verify or whose ML-DSA key is not the committed one.
pub fn verify_hello_binding(
    w: &BindingWire<'_>,
    server_id: &str,
    stk_ed25519_pub_hex: &str,
    digest_hex: &str,
    now: u64,
) -> Result<VerifiedBinding, HelloError> {
    let b = verify_binding(
        w,
        &Expectation {
            role: Role::BoxStk,
            subject_id: server_id,
            ed25519_pub_hex: &stk_ed25519_pub_hex.to_ascii_lowercase(),
            mldsa_pub_hex: None,
            now,
            min_issued_at: None,
        },
    )
    .map_err(|_| HelloError::Binding)?;
    if binding_digest_hex(w.mldsa_pub_hex)? != digest_hex.to_ascii_lowercase() {
        return Err(HelloError::Binding);
    }
    Ok(b)
}

/// [`verify_hello_binding`] for the JSON a hello carries (the TypeScript `pqKeyBindingFromWire` shape).
///
/// # Errors
/// [`HelloError::Binding`] for a malformed wire or any failure of [`verify_hello_binding`].
pub fn verify_hello_binding_json(
    wire: &serde_json::Value,
    server_id: &str,
    stk_ed25519_pub_hex: &str,
    digest_hex: &str,
    now: u64,
) -> Result<VerifiedBinding, HelloError> {
    let w = crate::ca_time::binding_wire(wire).ok_or(HelloError::Binding)?;
    verify_hello_binding(&w, server_id, stk_ed25519_pub_hex, digest_hex, now)
}
