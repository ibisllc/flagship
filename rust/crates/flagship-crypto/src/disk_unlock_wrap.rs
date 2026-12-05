//! Unlock v3's boot share and per-credential unlock wraps (pq-suites.md §30.1-§30.2; q01-plan-v2 P17), the Rust
//! twin of `packages/protocol/src/diskUnlockWrap.ts`. Vectors: `test-vectors/disk-unlock-wrap`.
//!
//! `S = P XOR K_boot` is sealed to each unlock holder's `kemUnlockPub`; keyd deposits the set at `.com` signed with
//! the STK, and rotates `K_boot` when a credential that received `S` is no longer a holder.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::auth_state::{AuthState, canonical_json};
use crate::seal::{
    ENCAPSULATION_RANDOMNESS_LEN, HybridSealPublicKey, HybridSealSecretKey, SECRET_KEY_LEN,
    SealOptions, open, seal, seal_with_randomness,
};
use crate::sig::{HybridSigningKey, HybridVerifyingKey};

pub const TAG_DISK_UNLOCK_WRAP: &str = "flagship/disk-unlock-wrap/v1";
pub const TAG_BOOT_SHARE_ID: &str = "flagship/boot-share-id/v1";
pub const TAG_UNLOCK_WRAPS_DEPOSIT: &str = "flagship/unlock-wraps-deposit/v1";
pub const BOOT_SHARE_LEN: usize = 64;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const WRAP_KEYS: [&str; 8] = [
    "v",
    "accountId",
    "serverId",
    "credId",
    "shareGen",
    "shareId",
    "authVersion",
    "sealed",
];
const DEPOSIT_KEYS: [&str; 8] = [
    "v",
    "accountId",
    "serverId",
    "shareGen",
    "shareId",
    "authVersion",
    "issuedAt",
    "wraps",
];

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push(char::from(*D.get(usize::from(x >> 4)).unwrap_or(&b'0')));
        s.push(char::from(*D.get(usize::from(x & 0x0f)).unwrap_or(&b'0')));
    }
    s
}

fn is_lower_hex(s: &str) -> bool {
    s.len().is_multiple_of(2)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !is_lower_hex(s) {
        return None;
    }
    let nib = |c: u8| -> u8 {
        if c.is_ascii_digit() {
            c.wrapping_sub(b'0')
        } else {
            c.wrapping_sub(b'a').wrapping_add(10)
        }
    };
    Some(
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| (nib(*a) << 4) | nib(*b))
            .collect(),
    )
}

fn hex_n(v: Option<&Value>, bytes: usize) -> Option<&str> {
    v.and_then(Value::as_str)
        .filter(|s| s.len() == bytes.saturating_mul(2) && is_lower_hex(s))
}

fn gen_of(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64)
        .filter(|n| (1..=MAX_SAFE).contains(n))
}

fn time_of(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64).filter(|n| *n <= MAX_SAFE)
}

fn exact_keys(o: &Map<String, Value>, keys: &[&str]) -> Result<(), &'static str> {
    if o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)) {
        Ok(())
    } else {
        Err("bad-encoding")
    }
}

/// §30.1: `SHA-256("flagship/boot-share-id/v1" ‖ u64be(shareGen) ‖ K_boot)[0..16]`, hex.
///
/// # Errors
/// `bad-encoding` for a generation of 0 or above 2^53-1, or a key that is not 64 bytes.
pub fn boot_share_id(share_gen: u64, k_boot: &[u8]) -> Result<String, &'static str> {
    if !(1..=MAX_SAFE).contains(&share_gen) || k_boot.len() != BOOT_SHARE_LEN {
        return Err("bad-encoding");
    }
    let mut h = Sha256::new();
    h.update(TAG_BOOT_SHARE_ID.as_bytes());
    h.update(share_gen.to_be_bytes());
    h.update(k_boot);
    let d = h.finalize();
    Ok(hex(d.get(..16).unwrap_or_default()))
}

/// Bytewise XOR of two 64-byte values (S = P ⊕ K_boot; P = S ⊕ K_boot).
///
/// # Errors
/// `bad-encoding` when either is not 64 bytes.
pub fn xor_share(a: &[u8], b: &[u8]) -> Result<Zeroizing<[u8; BOOT_SHARE_LEN]>, &'static str> {
    if a.len() != BOOT_SHARE_LEN || b.len() != BOOT_SHARE_LEN {
        return Err("bad-encoding");
    }
    let mut out = Zeroizing::new([0u8; BOOT_SHARE_LEN]);
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        *o = x ^ y;
    }
    Ok(out)
}

/// A credential that gets a wrap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockHolder {
    pub id: String,
    pub record_hash: String,
    pub kem_unlock_pub: String,
}

impl UnlockHolder {
    /// `id:recordHash`, the unit keyd remembers per generation.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}:{}", self.id, self.record_hash)
    }

    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({ "id": self.id, "recordHash": self.record_hash, "kemUnlockPub": self.kem_unlock_pub })
    }
}

/// The credentials of `head` that get a wrap for `server_id` (§30.2: active at `now`, `unlock:<server>`,
/// `unlock:*` or `lease:<server>`, a share only for a server it covers), sorted by id. `head` must be the
/// effective head (§28.3). P02R SWITCH POINT: callers pass the chain's head until `effective_head` lands.
#[must_use]
pub fn unlock_holders(head: &AuthState, server_id: &str, now: u64) -> Vec<UnlockHolder> {
    let creds = head
        .body
        .get("credentials")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    unlock_holders_from(creds, &head.records, server_id, now)
}

/// [`unlock_holders`] over bare entries and records keyed by record hash.
#[must_use]
pub fn unlock_holders_from(
    credentials: &[Value],
    records: &BTreeMap<String, Value>,
    server_id: &str,
    now: u64,
) -> Vec<UnlockHolder> {
    let this = format!("unlock:{server_id}");
    let lease = format!("lease:{server_id}");
    let mut out = Vec::new();
    for c in credentials {
        if c.get("expiresAt")
            .and_then(Value::as_u64)
            .is_some_and(|e| now > e)
        {
            continue;
        }
        let perms: Vec<&str> = c
            .get("permissions")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !perms
            .iter()
            .any(|p| *p == "unlock:*" || *p == this || *p == lease)
        {
            continue;
        }
        if c.get("kind").and_then(Value::as_str) == Some("share") {
            let covers = c
                .get("servers")
                .and_then(Value::as_array)
                .is_some_and(|s| s.iter().any(|x| x.as_str() == Some(server_id)));
            if !covers {
                continue;
            }
        }
        let rh = c
            .get("recordHash")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(kem) = records
            .get(rh)
            .and_then(|r| r.get("kemUnlockPub"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        out.push(UnlockHolder {
            id: c
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            record_hash: rh.to_owned(),
            kem_unlock_pub: kem.to_owned(),
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// §30.1: rotate when a credential that received S for this generation is not a holder under the same record.
#[must_use]
pub fn needs_share_rotation(wrapped: &[String], holders: &[UnlockHolder]) -> bool {
    let now: BTreeSet<String> = holders.iter().map(UnlockHolder::key).collect();
    wrapped.iter().any(|k| !now.contains(k))
}

/// The fields a wrap binds besides the sealed share.
#[derive(Clone, Debug)]
pub struct WrapFields<'a> {
    pub account_id: &'a str,
    pub server_id: &'a str,
    pub cred_id: &'a str,
    pub share_gen: u64,
    pub share_id: &'a str,
    pub auth_version: u64,
}

fn context(f: &WrapFields<'_>) -> Option<[Vec<u8>; 5]> {
    Some([
        unhex(f.account_id)?,
        unhex(f.server_id)?,
        f.share_gen.to_be_bytes().to_vec(),
        unhex(f.cred_id)?,
        f.auth_version.to_be_bytes().to_vec(),
    ])
}

/// §30.2: S sealed to `kem_unlock_pub`. `eseed` is for the vectors only.
///
/// # Errors
/// `bad-encoding` for a malformed field or key.
pub fn seal_unlock_wrap(
    f: &WrapFields<'_>,
    kem_unlock_pub: &str,
    share: &[u8],
    issued_at: u64,
    eseed: Option<&[u8; ENCAPSULATION_RANDOMNESS_LEN]>,
) -> Result<Value, &'static str> {
    let ok = hex_n(Some(&Value::from(f.account_id)), 16).is_some()
        && hex_n(Some(&Value::from(f.server_id)), 32).is_some()
        && hex_n(Some(&Value::from(f.cred_id)), 32).is_some()
        && hex_n(Some(&Value::from(f.share_id)), 16).is_some()
        && (1..=MAX_SAFE).contains(&f.share_gen)
        && (1..=MAX_SAFE).contains(&f.auth_version)
        && issued_at <= MAX_SAFE
        && share.len() == BOOT_SHARE_LEN;
    if !ok {
        return Err("bad-encoding");
    }
    let ctx = context(f).ok_or("bad-encoding")?;
    let ctx_refs: Vec<&[u8]> = ctx.iter().map(Vec::as_slice).collect();
    let sender: [u8; 32] = unhex(f.server_id)
        .and_then(|b| b.try_into().ok())
        .ok_or("bad-encoding")?;
    let pk = HybridSealPublicKey::from_bytes(&unhex(kem_unlock_pub).ok_or("bad-encoding")?)
        .map_err(|_| "bad-encoding")?;
    let opts = SealOptions {
        purpose: TAG_DISK_UNLOCK_WRAP,
        sender_key_id: sender,
        issued_at,
        expires_at: None,
        installation_id: None,
        authority_generation: None,
        session_nonce: None,
        policy_digest: None,
    };
    let sealed = match eseed {
        Some(e) => seal_with_randomness(&pk, &opts, &ctx_refs, share, e),
        None => seal(&pk, &opts, &ctx_refs, share),
    }
    .map_err(|_| "bad-encoding")?;
    Ok(json!({
        "v": 1,
        "accountId": f.account_id,
        "serverId": f.server_id,
        "credId": f.cred_id,
        "shareGen": f.share_gen,
        "shareId": f.share_id,
        "authVersion": f.auth_version,
        "sealed": hex(&sealed),
    }))
}

/// A parsed wrap.
#[derive(Clone, Debug)]
pub struct UnlockWrap {
    pub account_id: String,
    pub server_id: String,
    pub cred_id: String,
    pub share_gen: u64,
    pub share_id: String,
    pub auth_version: u64,
    pub sealed: Vec<u8>,
}

/// Parses a wrap's wire form.
///
/// # Errors
/// `unsupported-version` or `bad-encoding`.
pub fn parse_unlock_wrap(x: &Value) -> Result<UnlockWrap, &'static str> {
    let o = x.as_object().ok_or("bad-encoding")?;
    if o.get("v") != Some(&json!(1)) {
        return Err("unsupported-version");
    }
    exact_keys(o, &WRAP_KEYS)?;
    let account_id = hex_n(o.get("accountId"), 16).ok_or("bad-encoding")?;
    let server_id = hex_n(o.get("serverId"), 32).ok_or("bad-encoding")?;
    let cred_id = hex_n(o.get("credId"), 32).ok_or("bad-encoding")?;
    let share_id = hex_n(o.get("shareId"), 16).ok_or("bad-encoding")?;
    let share_gen = gen_of(o.get("shareGen")).ok_or("bad-encoding")?;
    let auth_version = gen_of(o.get("authVersion")).ok_or("bad-encoding")?;
    let sealed_hex = o
        .get("sealed")
        .and_then(Value::as_str)
        .ok_or("bad-encoding")?;
    if sealed_hex.is_empty() {
        return Err("bad-encoding");
    }
    let sealed = unhex(sealed_hex).ok_or("bad-encoding")?;
    Ok(UnlockWrap {
        account_id: account_id.to_owned(),
        server_id: server_id.to_owned(),
        cred_id: cred_id.to_owned(),
        share_gen,
        share_id: share_id.to_owned(),
        auth_version,
        sealed,
    })
}

/// Opens a wrap with the credential's unlock KEM seed after checking it is for `account_id`/`server_id`/`cred_id`.
///
/// # Errors
/// `unsupported-version`, `bad-encoding`, `wrong-server` or `decrypt-failed`.
pub fn open_unlock_wrap(
    kem_unlock_seed: &[u8; SECRET_KEY_LEN],
    wire: &Value,
    account_id: &str,
    server_id: &str,
    cred_id: &str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let w = parse_unlock_wrap(wire)?;
    if w.account_id != account_id || w.server_id != server_id || w.cred_id != cred_id {
        return Err("wrong-server");
    }
    let f = WrapFields {
        account_id: &w.account_id,
        server_id: &w.server_id,
        cred_id: &w.cred_id,
        share_gen: w.share_gen,
        share_id: &w.share_id,
        auth_version: w.auth_version,
    };
    let ctx = context(&f).ok_or("bad-encoding")?;
    let ctx_refs: Vec<&[u8]> = ctx.iter().map(Vec::as_slice).collect();
    let sk = HybridSealSecretKey::from_seed(kem_unlock_seed).map_err(|_| "decrypt-failed")?;
    let opened =
        open(&sk, TAG_DISK_UNLOCK_WRAP, &ctx_refs, &w.sealed).map_err(|_| "decrypt-failed")?;
    if hex(&opened.header.sender_key_id) != w.server_id || opened.plaintext.len() != BOOT_SHARE_LEN
    {
        return Err("decrypt-failed");
    }
    Ok(opened.plaintext)
}

/// One wrap per holder of `head` for `server_id`, all under generation `share_gen`.
///
/// # Errors
/// `bad-encoding` for malformed inputs.
pub fn make_unlock_wraps(
    head: &AuthState,
    server_id: &str,
    p: &[u8],
    k_boot: &[u8],
    share_gen: u64,
    issued_at: u64,
) -> Result<(Vec<UnlockHolder>, String, Vec<Value>), &'static str> {
    let holders = unlock_holders(head, server_id, issued_at);
    let share_id = boot_share_id(share_gen, k_boot)?;
    let s = xor_share(p, k_boot)?;
    let account_id = head
        .body
        .get("accountId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let auth_version = head
        .body
        .get("version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut wraps = Vec::with_capacity(holders.len());
    for h in &holders {
        let f = WrapFields {
            account_id,
            server_id,
            cred_id: &h.id,
            share_gen,
            share_id: &share_id,
            auth_version,
        };
        wraps.push(seal_unlock_wrap(
            &f,
            &h.kem_unlock_pub,
            s.as_slice(),
            issued_at,
            None,
        )?);
    }
    Ok((holders, share_id, wraps))
}

/// Signs a deposit body with the STK (purpose `flagship/unlock-wraps-deposit/v1`, payload canonicalJson(body)).
///
/// # Errors
/// `bad-encoding` when the body cannot be put in canonical form or signed.
pub fn sign_unlock_wraps_deposit(
    body: &Value,
    stk: &HybridSigningKey,
    deterministic: bool,
) -> Result<Value, &'static str> {
    let payload = canonical_json(body).map_err(|_| "bad-encoding")?;
    let sig = if deterministic {
        stk.sign_deterministic(TAG_UNLOCK_WRAPS_DEPOSIT, payload.as_bytes())
    } else {
        stk.sign(TAG_UNLOCK_WRAPS_DEPOSIT, payload.as_bytes())
    }
    .map_err(|_| "bad-encoding")?;
    Ok(json!({ "body": body, "sig": hex(&sig) }))
}

/// `.com`'s intake check of a deposit (shape, wraps consistent with the body, sorted ids, the path's STK).
///
/// # Errors
/// `unsupported-version`, `bad-encoding`, `wrong-server`, `share-gen-mismatch` or `bad-signature`.
pub fn verify_unlock_wraps_deposit(
    x: &Value,
    stk_pub: &[u8],
    server_id: &str,
) -> Result<usize, &'static str> {
    let o = x.as_object().ok_or("bad-encoding")?;
    let b = o
        .get("body")
        .and_then(Value::as_object)
        .ok_or("bad-encoding")?;
    exact_keys(o, &["body", "sig"])?;
    if b.get("v") != Some(&json!(1)) {
        return Err("unsupported-version");
    }
    exact_keys(b, &DEPOSIT_KEYS)?;
    let account_id = hex_n(b.get("accountId"), 16).ok_or("bad-encoding")?;
    let sid = hex_n(b.get("serverId"), 32).ok_or("bad-encoding")?;
    let share_id = hex_n(b.get("shareId"), 16).ok_or("bad-encoding")?;
    let share_gen = gen_of(b.get("shareGen")).ok_or("bad-encoding")?;
    let auth_version = gen_of(b.get("authVersion")).ok_or("bad-encoding")?;
    time_of(b.get("issuedAt")).ok_or("bad-encoding")?;
    let wraps = b
        .get("wraps")
        .and_then(Value::as_array)
        .filter(|w| w.len() <= 1024)
        .ok_or("bad-encoding")?;
    if sid != server_id {
        return Err("wrong-server");
    }
    let mut prev = String::new();
    for raw in wraps {
        let w = parse_unlock_wrap(raw)?;
        if w.account_id != account_id || w.server_id != sid {
            return Err("wrong-server");
        }
        if w.share_gen != share_gen || w.share_id != share_id {
            return Err("share-gen-mismatch");
        }
        if w.auth_version != auth_version || w.cred_id <= prev {
            return Err("bad-encoding");
        }
        prev = w.cred_id;
    }
    let sig = o
        .get("sig")
        .and_then(Value::as_str)
        .and_then(unhex)
        .ok_or("bad-encoding")?;
    let payload = canonical_json(&Value::Object(b.clone())).map_err(|_| "bad-encoding")?;
    let vk = HybridVerifyingKey::from_bytes(stk_pub).map_err(|_| "bad-signature")?;
    vk.verify(TAG_UNLOCK_WRAPS_DEPOSIT, payload.as_bytes(), &sig)
        .map_err(|_| "bad-signature")?;
    Ok(wraps.len())
}
