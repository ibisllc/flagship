//! Head receipts, the receipt key and recovery decisions (pq-suites.md §26.7, §32.3; Q01 P46). Port of
//! `packages/protocol/src/headReceipt.ts`; vectors `test-vectors/head-receipt/`.
//!
//! `.com` signs short-lived statements of an account's effective head with a dedicated hybrid key that the cold CA key
//! certifies for at most 90 days. Holders accept sensitive work only with a receipt younger than 24 h on their own
//! elapsed clock ([`freshness`]) and compare every two statements they see ([`cross_check`]): two signed views that
//! cannot both be true are an equivocation proof anyone can check ([`verify_equivocation_proof`]).
//!
//! Refusals are the TypeScript codes: `bad-encoding`, `unsupported-version`, `receipt-bad`, `equivocation`,
//! `auth-state-stale`. Wire text goes through the duplicate-member-safe parser (§26.8) in the `*_text` entry points.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::auth_state::{
    AUTH_SKEW_MS, RECEIPT_MAX_AGE_MS, VerifiedHeadReceipt, canonical_json, decision_fields,
    receipt_freshness,
};
use crate::credential::parse_json_strict;
use crate::key_id::key_id;
use crate::sig::{
    ED25519_PK_LEN, ED25519_SIG_LEN, HybridSigningKey, HybridVerifyingKey, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, SEED_LEN,
};
use flagship_protocol::SuiteId;

pub const TAG_HEAD_RECEIPT: &str = "flagship/head-receipt/v1";
pub const TAG_RECOVERY_DECISION: &str = "flagship/recovery-decision/v1";
pub const TAG_HEAD_RECEIPT_KEY: &str = "flagship/head-receipt-key/v1";
pub const TAG_EQUIVOCATION_PROOF: &str = "flagship/equivocation-proof/v1";
/// §26.7.1: a receipt-key certificate covers at most 90 days.
pub const RECEIPT_KEY_MAX_SPAN_MS: u64 = 90 * 86_400_000;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const ROLE_RECEIPT: &str = "head-receipt";
const ROLE_DECISION: &str = "recovery-decision";

const BAD_ENCODING: &str = "bad-encoding";
const UNSUPPORTED: &str = "unsupported-version";
const RECEIPT_BAD: &str = "receipt-bad";

// ── helpers ──────────────────────────────────────────────────────────────

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push(char::from(*D.get(usize::from(x >> 4)).unwrap_or(&b'0')));
        s.push(char::from(*D.get(usize::from(x & 0x0f)).unwrap_or(&b'0')));
    }
    s
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    let nib = |c: u8| {
        if c.is_ascii_digit() {
            c.wrapping_sub(b'0')
        } else {
            c.wrapping_sub(b'a').wrapping_add(10)
        }
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| match p {
            [h, l] => (nib(*h) << 4) | nib(*l),
            _ => 0,
        })
        .collect()
}

fn lower_hex_str(s: &str, bytes: usize) -> bool {
    s.len() == bytes.saturating_mul(2)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_lower_hex(v: Option<&Value>, bytes: usize) -> bool {
    matches!(v, Some(Value::String(s)) if lower_hex_str(s, bytes))
}

fn time(v: Option<&Value>) -> bool {
    v.is_some_and(|x| !x.is_f64()) && v.and_then(Value::as_u64).is_some_and(|x| x <= MAX_SAFE)
}

fn pos(v: Option<&Value>) -> bool {
    time(v) && v.and_then(Value::as_u64).is_some_and(|x| x >= 1)
}

fn exact_keys(o: &Map<String, Value>, req: &[&str]) -> bool {
    o.len() == req.len() && req.iter().all(|k| o.contains_key(*k))
}

fn is_v1(o: &Map<String, Value>) -> bool {
    o.get("v") == Some(&Value::from(1))
}

fn s<'a>(o: &'a Value, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or("")
}

fn n(o: &Value, k: &str) -> u64 {
    o.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn pending_ok(p: &str) -> bool {
    if p == "none" {
        return true;
    }
    let Some((hash, cancel_by)) = p.split_once(':') else {
        return false;
    };
    let digits = cancel_by.bytes().all(|c| c.is_ascii_digit());
    lower_hex_str(hash, 32)
        && digits
        && (cancel_by == "0" || (matches!(cancel_by.len(), 1..=15) && !cancel_by.starts_with('0')))
}

fn sig_shape<'a>(v: Option<&'a Value>, role: &str) -> Option<&'a Map<String, Value>> {
    let o = v?.as_object()?;
    (exact_keys(o, &["role", "key", "ed", "mldsa"])
        && o.get("role").and_then(Value::as_str) == Some(role)
        && is_lower_hex(o.get("key"), 32)
        && is_lower_hex(o.get("ed"), ED25519_SIG_LEN)
        && is_lower_hex(o.get("mldsa"), MLDSA65_SIG_LEN))
    .then_some(o)
}

fn hybrid_pub(ed_pub_hex: &str, mldsa_pub_hex: &str) -> Vec<u8> {
    let mut out = unhex(ed_pub_hex);
    out.extend_from_slice(&unhex(mldsa_pub_hex));
    out
}

fn join_sig(o: &Map<String, Value>) -> Vec<u8> {
    let mut out = unhex(o.get("ed").and_then(Value::as_str).unwrap_or(""));
    out.extend_from_slice(&unhex(o.get("mldsa").and_then(Value::as_str).unwrap_or("")));
    out
}

fn verifies(
    pk: &HybridVerifyingKey,
    purpose: &str,
    payload: &[u8],
    sig: &Map<String, Value>,
) -> bool {
    pk.verify(purpose, payload, &join_sig(sig)).is_ok()
}

/// The receipt key's id: keyId(0x0002, ed ‖ mldsa), hex.
#[must_use]
pub fn receipt_key_id(public_key: &[u8]) -> String {
    hex(&key_id(SuiteId::HybridSigEd25519MlDsa65V1, public_key))
}

// ── canonical statements ─────────────────────────────────────────────────

/// The signed fields of a head receipt (§26.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadReceiptFields {
    pub account_id: String,
    pub version: u64,
    pub state_hash: String,
    /// `"none"` or `"<proposalHash hex>:<cancelBy>"` (a recovery waiting, §32.3).
    pub pending: String,
    pub issued_at: u64,
}

impl HeadReceiptFields {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "accountId": self.account_id,
            "version": self.version,
            "stateHash": self.state_hash,
            "pending": self.pending,
            "issuedAt": self.issued_at,
        })
    }
}

/// `flagship/head-receipt/v1|<accountId>|<version>|<stateHash>|<pending>|<issuedAt>` (§26.7.2).
#[must_use]
pub fn head_receipt_bytes(r: &HeadReceiptFields) -> Vec<u8> {
    format!(
        "{TAG_HEAD_RECEIPT}|{}|{}|{}|{}|{}",
        r.account_id, r.version, r.state_hash, r.pending, r.issued_at
    )
    .into_bytes()
}

/// `flagship/recovery-decision/v1|<accountId>|<proposalHash>|<outcome>|<baseVersion>|<baseHash>|<cancelBy>|<decidedAt>|<cancelDigest|none>`
/// (§32.3), over decision fields as [`decision_fields`] returns them.
#[must_use]
pub fn recovery_decision_bytes(d: &Value) -> Vec<u8> {
    format!(
        "{TAG_RECOVERY_DECISION}|{}|{}|{}|{}|{}|{}|{}|{}",
        s(d, "accountId"),
        s(d, "proposalHash"),
        s(d, "outcome"),
        n(d, "baseVersion"),
        s(d, "baseHash"),
        n(d, "cancelBy"),
        n(d, "decidedAt"),
        s(d, "cancelDigest"),
    )
    .into_bytes()
}

/// What the cold CA key certifies (§26.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptKeyCertFields {
    pub key_id: String,
    pub ed_pub: String,
    pub mldsa_pub: String,
    pub not_before: u64,
    pub not_after: u64,
}

/// `flagship/head-receipt-key/v1|<keyId>|<edPub hex>|<mldsaPub hex>|<notBefore>|<notAfter>` (§26.7.1).
#[must_use]
pub fn receipt_key_cert_bytes(c: &ReceiptKeyCertFields) -> Vec<u8> {
    format!(
        "{TAG_HEAD_RECEIPT_KEY}|{}|{}|{}|{}|{}",
        c.key_id, c.ed_pub, c.mldsa_pub, c.not_before, c.not_after
    )
    .into_bytes()
}

/// `cancelDigest = SHA-256(canonicalJson(cancel))` for a `cancelled` decision (§32.3).
///
/// # Errors
/// `bad-encoding` when `cancel` holds a float or an unsafe integer.
pub fn cancel_digest(cancel: &Value) -> Result<String, &'static str> {
    let c = canonical_json(cancel).map_err(|r| r.code)?;
    Ok(hex(&Sha256::digest(c.as_bytes())))
}

// ── the certificate ──────────────────────────────────────────────────────

/// A receipt key whose certificate verified: what [`verify_head_receipt`] and [`verify_recovery_decision`] take.
#[derive(Clone, Debug)]
pub struct ReceiptKey {
    pub key_id: String,
    pub public_key: HybridVerifyingKey,
    pub not_before: u64,
    pub not_after: u64,
}

fn cert_fields(x: &Value) -> Result<(ReceiptKeyCertFields, &Map<String, Value>), &'static str> {
    let o = x.as_object().ok_or(BAD_ENCODING)?;
    if !is_v1(o) {
        return Err(UNSUPPORTED);
    }
    if !exact_keys(
        o,
        &[
            "v",
            "keyId",
            "edPub",
            "mldsaPub",
            "notBefore",
            "notAfter",
            "ca",
        ],
    ) || !is_lower_hex(o.get("keyId"), 32)
        || !is_lower_hex(o.get("edPub"), ED25519_PK_LEN)
        || !is_lower_hex(o.get("mldsaPub"), MLDSA65_PK_LEN)
        || !time(o.get("notBefore"))
        || !time(o.get("notAfter"))
    {
        return Err(BAD_ENCODING);
    }
    let ca = o.get("ca").and_then(Value::as_object).ok_or(BAD_ENCODING)?;
    if !exact_keys(ca, &["edPub", "mldsaPub", "ed", "mldsa"])
        || !is_lower_hex(ca.get("edPub"), ED25519_PK_LEN)
        || !is_lower_hex(ca.get("mldsaPub"), MLDSA65_PK_LEN)
        || !is_lower_hex(ca.get("ed"), ED25519_SIG_LEN)
        || !is_lower_hex(ca.get("mldsa"), MLDSA65_SIG_LEN)
    {
        return Err(BAD_ENCODING);
    }
    Ok((
        ReceiptKeyCertFields {
            key_id: s(x, "keyId").to_owned(),
            ed_pub: s(x, "edPub").to_owned(),
            mldsa_pub: s(x, "mldsaPub").to_owned(),
            not_before: n(x, "notBefore"),
            not_after: n(x, "notAfter"),
        },
        ca,
    ))
}

/// Verifies a receipt-key certificate (§26.7.1): signed by a pinned CA key (both halves; `ca_pin` is the set of the
/// CA keys' keyId(0x0002, ed ‖ mldsa)), `keyId` is the key's own id, the span is at most 90 days, it has started
/// (`now + SKEW`) and receipts it covers can still be young (`now ≤ notAfter + 24 h`).
///
/// # Errors
/// `bad-encoding`, `unsupported-version` or `receipt-bad`.
pub fn verify_receipt_key_cert<S: AsRef<str>>(
    cert: &Value,
    ca_pin: &[S],
    now: u64,
) -> Result<ReceiptKey, &'static str> {
    let (c, ca) = cert_fields(cert)?;
    let ca_bytes = hybrid_pub(
        ca.get("edPub").and_then(Value::as_str).unwrap_or(""),
        ca.get("mldsaPub").and_then(Value::as_str).unwrap_or(""),
    );
    let ca_id = receipt_key_id(&ca_bytes);
    if !ca_pin
        .iter()
        .any(|k| k.as_ref().to_ascii_lowercase() == ca_id)
    {
        return Err(RECEIPT_BAD);
    }
    let pk_bytes = hybrid_pub(&c.ed_pub, &c.mldsa_pub);
    if receipt_key_id(&pk_bytes) != c.key_id {
        return Err(RECEIPT_BAD);
    }
    if c.not_after <= c.not_before
        || c.not_after.saturating_sub(c.not_before) > RECEIPT_KEY_MAX_SPAN_MS
    {
        return Err(RECEIPT_BAD);
    }
    if c.not_before > now.saturating_add(AUTH_SKEW_MS)
        || now > c.not_after.saturating_add(RECEIPT_MAX_AGE_MS)
    {
        return Err(RECEIPT_BAD);
    }
    let ca_pk = HybridVerifyingKey::from_bytes(&ca_bytes).map_err(|_| RECEIPT_BAD)?;
    if !verifies(
        &ca_pk,
        TAG_HEAD_RECEIPT_KEY,
        &receipt_key_cert_bytes(&c),
        ca,
    ) {
        return Err(RECEIPT_BAD);
    }
    let public_key = HybridVerifyingKey::from_bytes(&pk_bytes).map_err(|_| RECEIPT_BAD)?;
    Ok(ReceiptKey {
        key_id: c.key_id,
        public_key,
        not_before: c.not_before,
        not_after: c.not_after,
    })
}

/// [`verify_receipt_key_cert`] of a certificate's wire text, read with the duplicate-member-safe parser (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member, else as [`verify_receipt_key_cert`].
pub fn verify_receipt_key_cert_text<S: AsRef<str>>(
    text: &str,
    ca_pin: &[S],
    now: u64,
) -> Result<ReceiptKey, &'static str> {
    let v = parse_json_strict(text).map_err(|_| BAD_ENCODING)?;
    verify_receipt_key_cert(&v, ca_pin, now)
}

/// Every certificate in `certs` that verifies (a box's checkout plus `GET /api/receipt-keys`); the rest do not count.
#[must_use]
pub fn receipt_keys_from<S: AsRef<str>>(
    certs: &[Value],
    ca_pin: &[S],
    now: u64,
) -> Vec<ReceiptKey> {
    let mut out: Vec<ReceiptKey> = Vec::new();
    for c in certs {
        if let Ok(k) = verify_receipt_key_cert(c, ca_pin, now)
            && !out.iter().any(|o| {
                o.key_id == k.key_id && o.not_before == k.not_before && o.not_after == k.not_after
            })
        {
            out.push(k);
        }
    }
    out
}

fn key_for<'a>(keys: &'a [ReceiptKey], key_id: &str, at: u64) -> Option<&'a ReceiptKey> {
    keys.iter()
        .find(|k| k.key_id == key_id && k.not_before <= at && at <= k.not_after)
}

// ── receipts ─────────────────────────────────────────────────────────────

fn parse_head_receipt(x: &Value) -> Result<(HeadReceiptFields, &Map<String, Value>), &'static str> {
    let o = x.as_object().ok_or(BAD_ENCODING)?;
    if !is_v1(o) {
        return Err(UNSUPPORTED);
    }
    if !exact_keys(
        o,
        &[
            "v",
            "accountId",
            "version",
            "stateHash",
            "pending",
            "issuedAt",
            "sig",
        ],
    ) || !is_lower_hex(o.get("accountId"), 16)
        || !pos(o.get("version"))
        || !is_lower_hex(o.get("stateHash"), 32)
        || !o
            .get("pending")
            .and_then(Value::as_str)
            .is_some_and(pending_ok)
        || !time(o.get("issuedAt"))
    {
        return Err(BAD_ENCODING);
    }
    let sig = sig_shape(o.get("sig"), ROLE_RECEIPT).ok_or(BAD_ENCODING)?;
    Ok((
        HeadReceiptFields {
            account_id: s(x, "accountId").to_owned(),
            version: n(x, "version"),
            state_hash: s(x, "stateHash").to_owned(),
            pending: s(x, "pending").to_owned(),
            issued_at: n(x, "issuedAt"),
        },
        sig,
    ))
}

/// Verifies a receipt's signature under a receipt key certified at its `issuedAt` (§26.7.2); returns its fields.
///
/// # Errors
/// `bad-encoding`, `unsupported-version` or `receipt-bad`.
pub fn verify_head_receipt(
    r: &Value,
    keys: &[ReceiptKey],
) -> Result<HeadReceiptFields, &'static str> {
    let (f, sig) = parse_head_receipt(r)?;
    let key_id = sig.get("key").and_then(Value::as_str).unwrap_or("");
    let key = key_for(keys, key_id, f.issued_at).ok_or(RECEIPT_BAD)?;
    if !verifies(
        &key.public_key,
        TAG_HEAD_RECEIPT,
        &head_receipt_bytes(&f),
        sig,
    ) {
        return Err(RECEIPT_BAD);
    }
    Ok(f)
}

/// [`verify_head_receipt`] of a receipt's wire text, read with the duplicate-member-safe parser (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member, else as [`verify_head_receipt`].
pub fn verify_head_receipt_text(
    text: &str,
    keys: &[ReceiptKey],
) -> Result<HeadReceiptFields, &'static str> {
    let v = parse_json_strict(text).map_err(|_| BAD_ENCODING)?;
    verify_head_receipt(&v, keys)
}

/// `pending` of a receipt as `(proposalHash, cancelBy)`, or `None` for `"none"` (or a malformed value).
#[must_use]
pub fn receipt_pending(pending: &str) -> Option<(&str, u64)> {
    if pending == "none" {
        return None;
    }
    let (hash, cancel_by) = pending.split_once(':')?;
    Some((hash, cancel_by.parse().ok()?))
}

// ── decisions ────────────────────────────────────────────────────────────

/// Verifies a `flagship/recovery-decision/v1` (§32.3) under a receipt key certified at its `decidedAt` and returns
/// the fields [`decision_fields`] returns: the authenticated evidence of `.com`'s decision boxes and keyd act on.
///
/// # Errors
/// `bad-encoding`, `unsupported-version` or `receipt-bad`.
pub fn verify_recovery_decision(d: &Value, keys: &[ReceiptKey]) -> Result<Value, &'static str> {
    let f = decision_fields(d)?;
    let sig = sig_shape(d.get("sig"), ROLE_DECISION).ok_or(RECEIPT_BAD)?;
    let key_id = sig.get("key").and_then(Value::as_str).unwrap_or("");
    let key = key_for(keys, key_id, n(&f, "decidedAt")).ok_or(RECEIPT_BAD)?;
    if !verifies(
        &key.public_key,
        TAG_RECOVERY_DECISION,
        &recovery_decision_bytes(&f),
        sig,
    ) {
        return Err(RECEIPT_BAD);
    }
    Ok(f)
}

/// [`verify_recovery_decision`] of a decision's wire text, read with the duplicate-member-safe parser (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member, else as [`verify_recovery_decision`].
pub fn verify_recovery_decision_text(
    text: &str,
    keys: &[ReceiptKey],
) -> Result<Value, &'static str> {
    let v = parse_json_strict(text).map_err(|_| BAD_ENCODING)?;
    verify_recovery_decision(&v, keys)
}

/// `effective_head`'s `verify_decision` over a set of certified receipt keys.
pub fn decision_verifier(
    keys: &[ReceiptKey],
) -> impl Fn(&Value) -> Result<Value, &'static str> + '_ {
    move |d| verify_recovery_decision(d, keys)
}

// ── signing (`.com`, the fixture CA and the certificate tool) ────────────

fn seeds(secret: &[u8]) -> Result<([u8; SEED_LEN], [u8; SEED_LEN]), &'static str> {
    if secret.len() != SEED_LEN.saturating_mul(2) {
        return Err("bad-secret-key");
    }
    let (a, b) = secret.split_at(SEED_LEN);
    Ok((
        <[u8; SEED_LEN]>::try_from(a).map_err(|_| "bad-secret-key")?,
        <[u8; SEED_LEN]>::try_from(b).map_err(|_| "bad-secret-key")?,
    ))
}

/// The receipt key from `HEAD_RECEIPT_KEY` (edSeed(32) ‖ mldsaSeed(32)).
///
/// # Errors
/// `bad-secret-key`.
pub fn receipt_key_from_secret(secret: &[u8]) -> Result<HybridSigningKey, &'static str> {
    let (ed, ml) = seeds(secret)?;
    HybridSigningKey::from_seeds(&ed, &ml).map_err(|e| e.code())
}

fn sign_with(
    key: &HybridSigningKey,
    purpose: &str,
    payload: &[u8],
    deterministic: bool,
) -> Result<(String, String), &'static str> {
    let sig = if deterministic {
        key.sign_deterministic(purpose, payload)
    } else {
        key.sign(purpose, payload)
    }
    .map_err(|e| e.code())?;
    let (ed, ml) = sig
        .split_at_checked(ED25519_SIG_LEN)
        .ok_or("bad-signature")?;
    Ok((hex(ed), hex(ml)))
}

fn receipt_sig(
    key: &HybridSigningKey,
    role: &str,
    purpose: &str,
    payload: &[u8],
    deterministic: bool,
) -> Result<Value, &'static str> {
    let (ed, mldsa) = sign_with(key, purpose, payload, deterministic)?;
    Ok(json!({
        "role": role,
        "key": receipt_key_id(key.verifying_key().as_bytes()),
        "ed": ed,
        "mldsa": mldsa,
    }))
}

/// Signs a head receipt with the receipt key; returns its wire form.
///
/// # Errors
/// The signer's code.
pub fn sign_head_receipt(
    fields: &HeadReceiptFields,
    key: &HybridSigningKey,
    deterministic: bool,
) -> Result<Value, &'static str> {
    let mut w = fields.to_json();
    let sig = receipt_sig(
        key,
        ROLE_RECEIPT,
        TAG_HEAD_RECEIPT,
        &head_receipt_bytes(fields),
        deterministic,
    )?;
    if let Some(o) = w.as_object_mut() {
        o.insert("v".to_owned(), Value::from(1));
        o.insert("sig".to_owned(), sig);
    }
    Ok(w)
}

/// Signs a recovery decision (its fields, without `v` and `sig`); returns its wire form.
///
/// # Errors
/// `bad-encoding` for fields [`decision_fields`] refuses, else the signer's code.
pub fn sign_recovery_decision(
    fields: &Value,
    key: &HybridSigningKey,
    deterministic: bool,
) -> Result<Value, &'static str> {
    let mut o = fields.as_object().ok_or(BAD_ENCODING)?.clone();
    o.insert("v".to_owned(), Value::from(1));
    let f = decision_fields(&Value::Object(o))?;
    let sig = receipt_sig(
        key,
        ROLE_DECISION,
        TAG_RECOVERY_DECISION,
        &recovery_decision_bytes(&f),
        deterministic,
    )?;
    let mut w = f;
    if let Some(m) = w.as_object_mut() {
        m.insert("v".to_owned(), Value::from(1));
        m.insert("sig".to_owned(), sig);
    }
    Ok(w)
}

/// The certificate statement for a receipt public key (what the certificate tool prints for the YubiKey).
///
/// # Errors
/// `receipt-bad` for a span that is empty or over 90 days, `bad-public-key` for a key of the wrong length.
pub fn receipt_key_cert_statement(
    public_key: &[u8],
    not_before: u64,
    not_after: u64,
) -> Result<ReceiptKeyCertFields, &'static str> {
    if not_after <= not_before || not_after.saturating_sub(not_before) > RECEIPT_KEY_MAX_SPAN_MS {
        return Err(RECEIPT_BAD);
    }
    let (ed, ml) = public_key
        .split_at_checked(ED25519_PK_LEN)
        .filter(|(_, ml)| ml.len() == MLDSA65_PK_LEN)
        .ok_or("bad-public-key")?;
    Ok(ReceiptKeyCertFields {
        key_id: receipt_key_id(public_key),
        ed_pub: hex(ed),
        mldsa_pub: hex(ml),
        not_before,
        not_after,
    })
}

/// Certifies with CA seeds in memory (fixtures and the gym CA only); returns the certificate's wire form.
///
/// # Errors
/// The signer's code.
pub fn sign_receipt_key_cert(
    statement: &ReceiptKeyCertFields,
    ca_ed_seed: &[u8; SEED_LEN],
    ca_mldsa_seed: &[u8; SEED_LEN],
    deterministic: bool,
) -> Result<Value, &'static str> {
    let ca = HybridSigningKey::from_seeds(ca_ed_seed, ca_mldsa_seed).map_err(|e| e.code())?;
    let (ed, mldsa) = sign_with(
        &ca,
        TAG_HEAD_RECEIPT_KEY,
        &receipt_key_cert_bytes(statement),
        deterministic,
    )?;
    let pk = ca.verifying_key().as_bytes();
    let (ca_ed, ca_ml) = pk
        .split_at_checked(ED25519_PK_LEN)
        .ok_or("bad-public-key")?;
    Ok(json!({
        "v": 1,
        "keyId": statement.key_id,
        "edPub": statement.ed_pub,
        "mldsaPub": statement.mldsa_pub,
        "notBefore": statement.not_before,
        "notAfter": statement.not_after,
        "ca": { "edPub": hex(ca_ed), "mldsaPub": hex(ca_ml), "ed": ed, "mldsa": mldsa },
    }))
}

// ── freshness (§26.7.3, §26.7.4) ─────────────────────────────────────────

/// A receipt a holder keeps, with its own measurements of when it first verified it.
#[derive(Clone, Debug)]
pub struct HeldReceipt {
    pub receipt: Value,
    /// `trustedNow` at first verification.
    pub first_verified_at: i64,
    /// The elapsed clock at first verification (TPM clock, `CLOCK_BOOTTIME` + accumulator, a monotonic process clock).
    pub first_verified_elapsed_ms: i64,
    /// `Some(false)` for a receipt verified before the holder's last restart (§26.7.4: it never counts).
    pub verified_this_boot: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct FreshnessClock<'a> {
    /// The holder's trusted wall clock, or `None` when it cannot be established (§26.7.4: then nothing is fresh).
    pub trusted_now: Option<u64>,
    /// The elapsed clock now, on the same scale as `first_verified_elapsed_ms`.
    pub elapsed_ms: i64,
    pub keys: &'a [ReceiptKey],
}

/// §26.7.3 `freshness`: verifies each held receipt (signature and certificate; `issuedAt ≤ trustedNow + SKEW`), adds
/// the holder's measurements and applies [`receipt_freshness`]. Without a trustworthy `trustedNow` the answer is
/// `auth-state-stale`.
#[must_use]
pub fn freshness(
    account_id: &str,
    version: u64,
    state_hash: &str,
    receipts: &[HeldReceipt],
    clock: &FreshnessClock<'_>,
) -> &'static str {
    let Some(now) = clock.trusted_now.filter(|t| *t <= MAX_SAFE) else {
        return "auth-state-stale";
    };
    let verified: Vec<VerifiedHeadReceipt> = receipts
        .iter()
        .filter_map(|h| {
            let r = verify_head_receipt(&h.receipt, clock.keys).ok()?;
            if r.issued_at > now.saturating_add(AUTH_SKEW_MS) {
                return None;
            }
            Some(VerifiedHeadReceipt {
                account_id: r.account_id,
                version: r.version,
                state_hash: r.state_hash,
                pending: r.pending,
                issued_at: i64::try_from(r.issued_at).ok()?,
                first_verified_at: h.first_verified_at,
                elapsed_since_verify_ms: clock
                    .elapsed_ms
                    .checked_sub(h.first_verified_elapsed_ms)?,
                verified_this_boot: h.verified_this_boot,
            })
        })
        .collect();
    receipt_freshness(account_id, version, state_hash, &verified)
}

// ── cross-check and equivocation proofs (§26.7.2) ────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquivocationReason {
    SameVersion,
    Rollback,
    Decisions,
    HiddenPending,
}

impl EquivocationReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameVersion => "same-version",
            Self::Rollback => "rollback",
            Self::Decisions => "decisions",
            Self::HiddenPending => "hidden-pending",
        }
    }
}

/// Two receipt-key statements of one account that cannot both be true, in canonical order (by canonical-JSON bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub account_id: String,
    pub reason: EquivocationReason,
    pub a: Value,
    pub b: Value,
}

impl EquivocationProof {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "v": 1,
            "accountId": self.account_id,
            "reason": self.reason.as_str(),
            "a": self.a,
            "b": self.b,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrossCheck {
    Consistent,
    /// Code `equivocation`: the proof the holder keeps, alerts on and sends to `.com`'s transparency inbox.
    Equivocation(EquivocationProof),
}

enum Verified {
    Receipt(HeadReceiptFields),
    Decision(Value),
}

impl Verified {
    fn account(&self) -> &str {
        match self {
            Self::Receipt(r) => &r.account_id,
            Self::Decision(d) => s(d, "accountId"),
        }
    }
}

fn verify_statement(x: &Value, keys: &[ReceiptKey]) -> Option<Verified> {
    if x.as_object().is_some_and(|o| o.contains_key("outcome")) {
        return verify_recovery_decision(x, keys)
            .ok()
            .map(Verified::Decision);
    }
    verify_head_receipt(x, keys).ok().map(Verified::Receipt)
}

fn conflict(x: &Verified, y: &Verified) -> Option<EquivocationReason> {
    match (x, y) {
        (Verified::Receipt(rx), Verified::Receipt(ry)) => {
            let (a, b) = if rx.issued_at <= ry.issued_at {
                (rx, ry)
            } else {
                (ry, rx)
            };
            if a.version == b.version && a.state_hash != b.state_hash {
                return Some(EquivocationReason::SameVersion);
            }
            if a.issued_at.saturating_add(AUTH_SKEW_MS) < b.issued_at && a.version > b.version {
                return Some(EquivocationReason::Rollback);
            }
            // Every decision moves the head, so at one head a waiting proposal can only stay named: one that vanishes,
            // or turns into another, without a new head was hidden from someone.
            if a.version == b.version
                && a.state_hash == b.state_hash
                && a.pending != b.pending
                && a.pending != "none"
                && b.issued_at > a.issued_at.saturating_add(AUTH_SKEW_MS)
            {
                return Some(EquivocationReason::HiddenPending);
            }
            None
        }
        (Verified::Decision(dx), Verified::Decision(dy)) => {
            (s(dx, "proposalHash") == s(dy, "proposalHash") && s(dx, "outcome") != s(dy, "outcome"))
                .then_some(EquivocationReason::Decisions)
        }
        (Verified::Receipt(r), Verified::Decision(d))
        | (Verified::Decision(d), Verified::Receipt(r)) => {
            let p = receipt_pending(&r.pending)?;
            (p.0 == s(d, "proposalHash")
                && r.issued_at > n(d, "decidedAt").saturating_add(AUTH_SKEW_MS))
            .then_some(EquivocationReason::HiddenPending)
        }
    }
}

/// Compares two statements by the receipt key (§26.7.2). Both must verify; statements of two accounts never conflict.
///
/// # Errors
/// `receipt-bad` when either statement fails to verify.
pub fn cross_check(a: &Value, b: &Value, keys: &[ReceiptKey]) -> Result<CrossCheck, &'static str> {
    let x = verify_statement(a, keys).ok_or(RECEIPT_BAD)?;
    let y = verify_statement(b, keys).ok_or(RECEIPT_BAD)?;
    if x.account() != y.account() {
        return Ok(CrossCheck::Consistent);
    }
    let Some(reason) = conflict(&x, &y) else {
        return Ok(CrossCheck::Consistent);
    };
    let ka = canonical_json(a).map_err(|_| RECEIPT_BAD)?;
    let kb = canonical_json(b).map_err(|_| RECEIPT_BAD)?;
    let (pa, pb) = if ka.as_bytes() <= kb.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    Ok(CrossCheck::Equivocation(EquivocationProof {
        account_id: x.account().to_owned(),
        reason,
        a: pa.clone(),
        b: pb.clone(),
    }))
}

/// Anyone can check a proof: both statements verify under certified receipt keys and conflict for the stated reason.
///
/// # Errors
/// `bad-encoding`, `unsupported-version` or `receipt-bad`.
pub fn verify_equivocation_proof(
    p: &Value,
    keys: &[ReceiptKey],
) -> Result<EquivocationProof, &'static str> {
    let o = p.as_object().ok_or(BAD_ENCODING)?;
    if !is_v1(o) {
        return Err(UNSUPPORTED);
    }
    if !exact_keys(o, &["v", "accountId", "reason", "a", "b"])
        || !is_lower_hex(o.get("accountId"), 16)
    {
        return Err(BAD_ENCODING);
    }
    let null = Value::Null;
    let r = cross_check(
        o.get("a").unwrap_or(&null),
        o.get("b").unwrap_or(&null),
        keys,
    )
    .map_err(|_| RECEIPT_BAD)?;
    match r {
        CrossCheck::Equivocation(proof)
            if proof.account_id == s(p, "accountId")
                && o.get("reason").and_then(Value::as_str) == Some(proof.reason.as_str()) =>
        {
            Ok(proof)
        }
        _ => Err(RECEIPT_BAD),
    }
}

/// [`verify_equivocation_proof`] of a proof's wire text, read with the duplicate-member-safe parser (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member, else as [`verify_equivocation_proof`].
pub fn verify_equivocation_proof_text(
    text: &str,
    keys: &[ReceiptKey],
) -> Result<EquivocationProof, &'static str> {
    let v = parse_json_strict(text).map_err(|_| BAD_ENCODING)?;
    verify_equivocation_proof(&v, keys)
}

/// The proof's id: `SHA-256("flagship/equivocation-proof/v1|" ‖ canonicalJson(proof))`, hex (the inbox stores each
/// proof once).
///
/// # Errors
/// `bad-encoding` when a statement holds a float or an unsafe integer (never for a verified proof).
pub fn equivocation_proof_id(p: &EquivocationProof) -> Result<String, &'static str> {
    let c = canonical_json(&p.to_json()).map_err(|r| r.code)?;
    let mut h = Sha256::new();
    h.update(TAG_EQUIVOCATION_PROOF.as_bytes());
    h.update(b"|");
    h.update(c.as_bytes());
    Ok(hex(&h.finalize()))
}
