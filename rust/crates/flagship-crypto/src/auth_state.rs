//! `flagship/auth-state/v1`, verify-only (keyd and the boot client), R2: hops in the order of
//! pq-suites.md §28.3, the per-person `recovery-replace` delta and its effect entry, the effective
//! head (§28.10), the recovery cancel (§32.6), the recovery machine (§32.3), the receipt freshness
//! hook (§26.7.3), the holder's floor rule (§28.5) and the `/boot` unlock projection keyd writes
//! from the effective head (§30.3). Port of `packages/protocol/src/authState.ts`; vectors
//! `test-vectors/auth-state/`. Clean cutover (§26.1): one version; any other is `unsupported-version`.
//!
//! Works on parsed JSON (`serde_json::Value`); canonical bytes are produced here (keys sorted by
//! UTF-16 code unit), never by serde's map order. Pure functions: no clock, no storage, no
//! receipt-key verification (P46 hands verified decision and receipt fields in).

use std::collections::{BTreeMap, BTreeSet};

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::ed25519_strict;
use crate::key_id::key_id;
use crate::seal::HybridSealPublicKey;
use crate::sig::{HybridVerifyingKey, message};
use flagship_protocol::SuiteId;

pub const TAG_AUTH_STATE: &str = "flagship/auth-state/v1";
pub const TAG_UNLOCK_AUTHORITY: &str = "flagship/unlock-authority/v1";
pub const TAG_RECOVERY_PROPOSAL: &str = "flagship/recovery-proposal/v1";
pub const TAG_RECOVERY_CANCEL: &str = "flagship/recovery-cancel/v1";
/// §28.12: purpose of both signatures of a `server-join` hop.
pub const TAG_SERVER_JOIN: &str = "flagship/server-join/v1";
/// §28.12: a join slot lives no longer than the longest recipe (24 h).
pub const JOIN_SLOT_MAX_MS: u64 = 86_400_000;
/// §26.2: every freshness rule allows 5 minutes into the future.
pub const AUTH_SKEW_MS: u64 = 300_000;
/// §26.7.3: a head receipt counts for 24 hours of the holder's elapsed time.
pub const RECEIPT_MAX_AGE_MS: u64 = 86_400_000;
/// §28.1: exactly 72 h; only a gym build accepts another value.
pub const RECOVERY_DELAY_SEC: u64 = 259_200;
const ADMIN_KINDS: [&str; 2] = ["phone", "key-surface"];
/// §26.8 caps (`bad-encoding` above them).
pub const CAP_CREDENTIALS: usize = 128;
pub const CAP_PEOPLE: usize = 64;
pub const CAP_SERVERS: usize = 64;
pub const CAP_PERMISSIONS: usize = 64;
pub const CAP_RECORDS: usize = 16;
pub const CAP_SIGS: usize = 3;
pub const CAP_SLOTS: usize = 16;
pub const CAP_BODY_BYTES: usize = 256 * 1024;
const SUITE_TAG: &str = "flagship/hybrid-sig/ed25519-mldsa65/v1";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const TRANSITIONS: [&str; 6] = [
    "genesis",
    "change",
    "recovery-replace",
    "umk-rotate",
    "recovery-retire",
    "server-join",
];
const ROLES: [&str; 7] = [
    "credential",
    "recovery-authority",
    "recovery-authority-new",
    "umk-proof",
    "umk-proof-new",
    "join-slot",
    "server",
];
const KINDS: [&str; 5] = ["phone", "watch", "browser", "key-surface", "share"];
const CUSTODY: [&str; 3] = ["software", "hardware-wrapped", "hardware"];
const PERSON_LEVELS: [&str; 2] = ["admin", "member"];

/// A refusal: a §26.5 code and, for `unsupported-version`, what was received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub got: Option<String>,
}

fn no(code: &'static str) -> Refusal {
    Refusal { code, got: None }
}
fn unsupported(v: Option<&Value>) -> Refusal {
    let got = match v {
        None => "undefined".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    Refusal {
        code: "unsupported-version",
        got: Some(got),
    }
}

/// Records keyed by recordHash (or by credId for a hop's carried records).
type RecordStore = BTreeMap<String, Value>;

/// An accepted state: its body, hash and the records its credentials name (keyed by recordHash).
#[derive(Clone, Debug)]
pub struct AuthState {
    pub body: Value,
    pub state_hash: String,
    pub records: BTreeMap<String, Value>,
}

// ── encodings ────────────────────────────────────────────────────────────

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push(char::from(*D.get(usize::from(x >> 4)).unwrap_or(&b'0')));
        s.push(char::from(*D.get(usize::from(x & 0x0f)).unwrap_or(&b'0')));
    }
    s
}

fn is_lower_hex(v: Option<&Value>, bytes: Option<usize>) -> bool {
    let Some(Value::String(s)) = v else {
        return false;
    };
    s.len() % 2 == 0
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && bytes.is_none_or(|n| s.len() == n.saturating_mul(2))
}

/// Lowercase hex digits, any length: a malformed signature half is `bad-encoding`; a wrong length `bad-signature`.
fn is_hex_digits(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s)) if s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let nib = |c: u8| {
        if c.is_ascii_digit() {
            c.wrapping_sub(b'0')
        } else {
            c.wrapping_sub(b'a').wrapping_add(10)
        }
    };
    b.chunks(2)
        .map(|p| match p {
            [h, l] => (nib(*h) << 4) | nib(*l),
            _ => 0,
        })
        .collect()
}

fn s<'a>(o: &'a Value, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or("")
}
fn n(o: &Value, k: &str) -> u64 {
    o.get(k).and_then(Value::as_u64).unwrap_or(0)
}
fn time(v: Option<&Value>) -> bool {
    v.and_then(Value::as_u64).is_some_and(|x| x <= MAX_SAFE) && v.is_some_and(|x| !x.is_f64())
}
fn pos(v: Option<&Value>) -> bool {
    time(v) && v.and_then(Value::as_u64).is_some_and(|x| x >= 1)
}
fn list<'a>(o: &'a Value, k: &str) -> &'a [Value] {
    o.get(k)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `canonicalJson` of `webEnvelope.ts` (§26.2): sorted keys, no whitespace, safe integers only.
///
/// # Errors
/// `bad-encoding` for a float or an integer outside the safe range.
pub fn canonical_json(v: &Value) -> Result<String, Refusal> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), Refusal> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(x) => {
            if let Some(u) = x.as_u64().filter(|u| *u <= MAX_SAFE) {
                out.push_str(&u.to_string());
            } else if let Some(i) = x.as_i64().filter(|i| i.unsigned_abs() <= MAX_SAFE) {
                out.push_str(&i.to_string());
            } else {
                return Err(no("bad-encoding"));
            }
        }
        Value::String(t) => json_string(t, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_string(k, out);
                out.push(':');
                write_canonical(o.get(*k).unwrap_or(&Value::Null), out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn lp_tag_hash(tag: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update([u8::try_from(tag.len()).unwrap_or(u8::MAX)]);
    h.update(tag.as_bytes());
    h.update(bytes);
    hex(&h.finalize())
}

/// `credId` of §26.2.
#[must_use]
pub fn credential_id(ed_pub: &[u8], mldsa_pub: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"flagship/credential-id/v1");
    h.update(ed_pub);
    h.update(mldsa_pub);
    hex(&h.finalize())
}

/// `recordHash` of §27.1.
///
/// # Errors
/// `bad-encoding` when the record has no canonical form.
pub fn record_hash(record: &Value) -> Result<String, Refusal> {
    Ok(lp_tag_hash(
        "flagship/credential-record/v1",
        canonical_json(record)?.as_bytes(),
    ))
}

/// `stateHash` of §28.2.
///
/// # Errors
/// `bad-encoding` when the body has no canonical form.
pub fn state_hash(body: &Value) -> Result<String, Refusal> {
    Ok(lp_tag_hash(
        TAG_AUTH_STATE,
        canonical_json(body)?.as_bytes(),
    ))
}

/// `proposalHash` of §32.2: over `{ body, records, sigs }` of the hop (never `rp3`).
///
/// # Errors
/// `bad-encoding` when the hop has no canonical form.
pub fn proposal_hash(hop: &Value) -> Result<String, Refusal> {
    let mut m = Map::new();
    for k in ["body", "records", "sigs"] {
        m.insert(k.into(), hop.get(k).cloned().unwrap_or(Value::Null));
    }
    Ok(lp_tag_hash(
        TAG_RECOVERY_PROPOSAL,
        canonical_json(&Value::Object(m))?.as_bytes(),
    ))
}

/// §27.2 steps 1, 3-5 for a credential's two keys (hex): `Ok(())` or the code.
///
/// # Errors
/// `signature-missing`, `bad-encoding`, `bad-signature`, `mixed-credential`.
pub fn verify_credential_signature(
    ed_pub: &str,
    mldsa_pub: &str,
    purpose: &str,
    payload: &[u8],
    sig: &Value,
) -> Result<(), &'static str> {
    let ed = s(sig, "ed");
    let ml = s(sig, "mldsa");
    if ed.is_empty() || ml.is_empty() {
        return Err("signature-missing");
    }
    if !is_hex_digits(sig.get("ed")) || !is_hex_digits(sig.get("mldsa")) {
        return Err("bad-encoding");
    }
    if !is_lower_hex(sig.get("ed"), Some(64)) || !is_lower_hex(sig.get("mldsa"), Some(3309)) {
        return Err("bad-signature");
    }
    let edp = unhex(ed_pub);
    let mlp = unhex(mldsa_pub);
    let mut pk = edp.clone();
    pk.extend_from_slice(&mlp);
    let m = message(&pk, purpose, payload).map_err(|_| "bad-signature")?;
    let ed_ok = <[u8; 32]>::try_from(edp.as_slice())
        .ok()
        .and_then(|a| ed25519_strict::parse_public(&a))
        .zip(<[u8; 64]>::try_from(unhex(ed).as_slice()).ok())
        .is_some_and(|(vk, sg)| ed25519_strict::verify(&vk, &m, &sg));
    let ml_ok = EncodedVerifyingKey::<MlDsa65>::try_from(mlp.as_slice())
        .ok()
        .is_some_and(|enc| {
            let vk = VerifyingKey::<MlDsa65>::decode(&enc);
            MlDsaSignature::<MlDsa65>::try_from(unhex(ml).as_slice())
                .is_ok_and(|sg| vk.verify_with_context(&m, SUITE_TAG.as_bytes(), &sg))
        });
    match (ed_ok, ml_ok) {
        (true, true) => Ok(()),
        (false, false) => Err("bad-signature"),
        _ => Err("mixed-credential"),
    }
}

/// Permission grammar (§28.4): `(name, server)`.
#[must_use]
pub fn parse_permission(p: &str) -> Option<(&str, Option<&str>)> {
    const FIXED: [&str; 12] = [
        "admin",
        "order:lifecycle",
        "order:apps",
        "order:members",
        "order:debug",
        "restore-unlock",
        "wallet",
        "use:apps",
        "use:directory",
        "use:household",
        "use:calls",
        "use:vault",
    ];
    if FIXED.contains(&p) {
        return Some((p, None));
    }
    let (name, server) = p.split_once(':')?;
    let hex64 = server.len() == 64
        && server
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    match name {
        "unlock" | "backup-open" | "restore-to" if hex64 || server == "*" => {
            Some((name, Some(server)))
        }
        "lease" if hex64 => Some((name, Some(server))),
        _ => None,
    }
}

/// §28.4 "Sensitive": an op name takes the §29.5 table's Sens. column (`members.invite` is sensitive above Member:
/// use [`crate::command::is_sensitive`] with its payload); a permission is sensitive when it is `admin`,
/// `order:lifecycle`, `order:debug` or any `restore-to`.
#[must_use]
pub fn is_sensitive(p: &str) -> bool {
    if crate::command::is_known_op(p) {
        return crate::command::is_sensitive(p, &Map::new());
    }
    matches!(
        parse_permission(p),
        Some((
            "admin" | "order:lifecycle" | "order:debug" | "restore-to",
            _
        ))
    )
}

fn active(c: &Value, now: u64) -> bool {
    c.get("expiresAt")
        .and_then(Value::as_u64)
        .is_none_or(|e| now <= e)
}

/// The credential entry `cred` of `body` if it is unexpired at `at` (§28.1 R2): the hop's `issuedAt` for
/// historical validation, `trustedNow` for anything done now.
#[must_use]
pub fn credential_in<'a>(body: &'a Value, cred: &str, at: u64) -> Option<&'a Value> {
    list(body, "credentials")
        .iter()
        .find(|c| s(c, "id") == cred && active(c, at))
}

/// The person entry `person` of `body`, if any.
#[must_use]
pub fn person_in<'a>(body: &'a Value, person: &str) -> Option<&'a Value> {
    list(body, "people").iter().find(|p| s(p, "id") == person)
}

/// Every admin person's recovery authority, sorted by person (the projection's `recoveryAuthorities`, §30.3).
#[must_use]
pub fn recovery_authorities(body: &Value) -> Vec<Value> {
    list(body, "people")
        .iter()
        .filter(|p| s(p, "level") == "admin")
        .filter_map(|p| {
            let r = p.get("recovery")?;
            Some(serde_json::json!({
                "person": s(p, "id"), "id": s(r, "id"), "edPub": s(r, "edPub"), "mldsaPub": s(r, "mldsaPub"),
            }))
        })
        .collect()
}

fn perms(c: &Value) -> Vec<&str> {
    list(c, "permissions")
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

// ── parsing (§28.1, §28.2) ───────────────────────────────────────────────

fn obj(v: Option<&Value>) -> Result<&Map<String, Value>, Refusal> {
    v.and_then(Value::as_object)
        .ok_or_else(|| no("bad-encoding"))
}
fn exact(o: &Map<String, Value>, req: &[&str], opt: &[&str]) -> Result<(), Refusal> {
    if req.iter().any(|k| !o.contains_key(*k))
        || o.keys()
            .any(|k| !req.contains(&k.as_str()) && !opt.contains(&k.as_str()))
    {
        return Err(no("bad-encoding"));
    }
    Ok(())
}
fn sorted(keys: &[String]) -> bool {
    keys.windows(2)
        .all(|w| matches!(w, [a, b] if a.encode_utf16().cmp(b.encode_utf16()).is_lt()))
}
fn sorted_by(items: &[Value], k: &str) -> bool {
    sorted(&items.iter().map(|x| s(x, k).to_owned()).collect::<Vec<_>>())
}
fn sorted_strs(items: &[Value]) -> bool {
    sorted(
        &items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
}
fn check(ok: bool) -> Result<(), Refusal> {
    if ok { Ok(()) } else { Err(no("bad-encoding")) }
}
fn arr(v: Option<&Value>) -> Result<&Vec<Value>, Refusal> {
    v.and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))
}
fn label_ok(l: Option<&Value>) -> bool {
    l.is_none_or(|l| is_lower_hex(Some(l), None) && l.as_str().is_some_and(|x| x.len() >= 56))
}

fn parse_signer_key<'a>(
    v: Option<&'a Value>,
    extra: &[&str],
) -> Result<&'a Map<String, Value>, Refusal> {
    let o = obj(v)?;
    let mut req = vec!["id", "edPub", "mldsaPub"];
    req.extend_from_slice(extra);
    exact(o, &req, &[])?;
    check(
        is_lower_hex(o.get("id"), Some(32))
            && is_lower_hex(o.get("edPub"), Some(32))
            && is_lower_hex(o.get("mldsaPub"), Some(1952)),
    )?;
    let k = v.unwrap_or(&Value::Null);
    check(credential_id(&unhex(s(k, "edPub")), &unhex(s(k, "mldsaPub"))) == s(k, "id"))?;
    Ok(o)
}

fn parse_recovery_set(v: Option<&Value>) -> Result<(), Refusal> {
    let o = parse_signer_key(v, &["escrowKemPub", "escrowKemKeyId", "escrowDigest"])?;
    check(
        is_lower_hex(o.get("escrowKemPub"), Some(1216))
            && is_lower_hex(o.get("escrowKemKeyId"), Some(32))
            && is_lower_hex(o.get("escrowDigest"), Some(32)),
    )?;
    let k = v.unwrap_or(&Value::Null);
    check(
        hex(&key_id(SuiteId::HybridSealV1, &unhex(s(k, "escrowKemPub")))) == s(k, "escrowKemKeyId"),
    )
}

fn parse_people(x: Option<&Value>) -> Result<(), Refusal> {
    let people = arr(x)?;
    check(people.len() <= CAP_PEOPLE)?;
    for p in people {
        let e = obj(Some(p))?;
        exact(e, &["id", "level"], &["label", "recovery"])?;
        check(is_lower_hex(e.get("id"), Some(16)) && PERSON_LEVELS.contains(&s(p, "level")))?;
        check(label_ok(e.get("label")))?;
        if e.contains_key("recovery") {
            parse_recovery_set(e.get("recovery"))?;
        }
    }
    check(sorted_by(people, "id"))
}

fn parse_credential_entries(x: Option<&Value>, cap: usize) -> Result<&Vec<Value>, Refusal> {
    let creds = arr(x)?;
    check(creds.len() <= cap)?;
    for e in creds {
        let m = obj(Some(e))?;
        if !KINDS.contains(&s(e, "kind")) {
            return Err(unsupported(m.get("kind")));
        }
        let share = s(e, "kind") == "share";
        let tail = if share { "servers" } else { "person" };
        exact(
            m,
            &["id", "kind", "recordHash", "custody", "permissions", tail],
            &["label", "expiresAt"],
        )?;
        if share {
            let sv = arr(m.get("servers"))?;
            check(
                !sv.is_empty()
                    && sv.iter().all(|x| is_lower_hex(Some(x), Some(32)))
                    && sorted_strs(sv),
            )?;
        } else {
            check(is_lower_hex(m.get("person"), Some(16)))?;
        }
        check(
            is_lower_hex(m.get("id"), Some(32))
                && is_lower_hex(m.get("recordHash"), Some(32))
                && CUSTODY.contains(&s(e, "custody")),
        )?;
        let ps = arr(m.get("permissions"))?;
        check(!ps.is_empty() && ps.len() <= CAP_PERMISSIONS)?;
        check(
            ps.iter()
                .all(|p| p.as_str().and_then(parse_permission).is_some()),
        )?;
        check(sorted_strs(ps))?;
        check(label_ok(m.get("label")))?;
        if let Some(x) = m.get("expiresAt") {
            check(time(Some(x)))?;
        }
    }
    check(sorted_by(creds, "id"))?;
    Ok(creds)
}

fn is_dns_name(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    !d.is_empty()
        && d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// §28.12 reserved join slots, sorted by domain.
fn parse_slots(x: Option<&Value>) -> Result<(), Refusal> {
    let slots = arr(x)?;
    check(!slots.is_empty() && slots.len() <= CAP_SLOTS)?;
    for e in slots {
        let m = obj(Some(e))?;
        exact(
            m,
            &["domain", "enrolKey", "expiresAt", "unlockMode", "by"],
            &["replaces"],
        )?;
        check(
            m.get("domain")
                .and_then(Value::as_str)
                .is_some_and(is_dns_name)
                && time(m.get("expiresAt"))
                && ["approve", "lease"].contains(&s(e, "unlockMode"))
                && is_lower_hex(m.get("by"), Some(32))
                && m.get("replaces")
                    .is_none_or(|r| is_lower_hex(Some(r), Some(32))),
        )?;
        parse_signer_key(m.get("enrolKey"), &[])?;
    }
    check(sorted_by(slots, "domain"))
}

fn parse_body(b: Option<&Value>, gym: bool) -> Result<&Value, Refusal> {
    let o = obj(b)?;
    let b = b.unwrap_or(&Value::Null);
    if o.get("v") != Some(&Value::from(1)) {
        return Err(unsupported(o.get("v")));
    }
    if !TRANSITIONS.contains(&s(b, "transition")) {
        return Err(unsupported(o.get("transition")));
    }
    exact(
        o,
        &[
            "v",
            "accountId",
            "version",
            "prevHash",
            "transition",
            "issuedAt",
            "umkEpoch",
            "umkProofKey",
            "accountBackupRecipient",
            "people",
            "recoveryDelaySec",
            "servers",
            "credentials",
        ],
        &["policy", "slots"],
    )?;
    check(
        is_lower_hex(o.get("accountId"), Some(16))
            && pos(o.get("version"))
            && is_lower_hex(o.get("prevHash"), Some(32))
            && time(o.get("issuedAt"))
            && pos(o.get("umkEpoch")),
    )?;
    parse_signer_key(o.get("umkProofKey"), &[])?;
    let r = obj(o.get("accountBackupRecipient"))?;
    exact(r, &["keyId", "xwingPub"], &[])?;
    check(is_lower_hex(r.get("keyId"), Some(32)) && is_lower_hex(r.get("xwingPub"), Some(1216)))?;
    let rv = o.get("accountBackupRecipient").unwrap_or(&Value::Null);
    check(hex(&key_id(SuiteId::HybridSealV1, &unhex(s(rv, "xwingPub")))) == s(rv, "keyId"))?;
    let delay = o.get("recoveryDelaySec");
    check(if gym {
        pos(delay)
    } else {
        delay.and_then(Value::as_u64) == Some(RECOVERY_DELAY_SEC) && time(delay)
    })?;
    parse_people(o.get("people"))?;
    let servers = arr(o.get("servers"))?;
    check(servers.len() <= CAP_SERVERS)?;
    let mut domains = BTreeSet::new();
    for e in servers {
        let m = obj(Some(e))?;
        exact(
            m,
            &[
                "serverId",
                "domain",
                "stkEd",
                "stkMldsa",
                "bootKeyId",
                "boxKemId",
                "custody",
                "unlockMode",
            ],
            &[],
        )?;
        check(
            is_lower_hex(m.get("serverId"), Some(32))
                && is_lower_hex(m.get("stkEd"), Some(32))
                && is_lower_hex(m.get("stkMldsa"), Some(1952))
                && is_lower_hex(m.get("bootKeyId"), Some(32))
                && is_lower_hex(m.get("boxKemId"), Some(32))
                && m.get("domain")
                    .and_then(Value::as_str)
                    .is_some_and(is_dns_name)
                && ["tpm", "software"].contains(&s(e, "custody"))
                && ["approve", "lease"].contains(&s(e, "unlockMode")),
        )?;
        let mut stk = unhex(s(e, "stkEd"));
        stk.extend_from_slice(&unhex(s(e, "stkMldsa")));
        check(hex(&key_id(SuiteId::HybridSigEd25519MlDsa65V1, &stk)) == s(e, "serverId"))?;
        check(domains.insert(s(e, "domain").to_owned()))?;
    }
    check(sorted_by(servers, "serverId"))?;
    parse_credential_entries(o.get("credentials"), CAP_CREDENTIALS)?;
    if o.contains_key("slots") {
        parse_slots(o.get("slots"))?;
    }
    check(canonical_json(b)?.len() <= CAP_BODY_BYTES)?;
    if let Some(p) = o.get("policy") {
        let pm = obj(Some(p))?;
        exact(pm, &["minCustody"], &[])?;
        let mc = obj(pm.get("minCustody"))?;
        for (k, v) in mc {
            check(
                parse_permission(k).is_some() && v.as_str().is_some_and(|x| CUSTODY.contains(&x)),
            )?;
        }
    }
    Ok(b)
}

fn parse_delta(b: Option<&Value>) -> Result<&Value, Refusal> {
    let o = obj(b)?;
    let b = b.unwrap_or(&Value::Null);
    if o.get("v") != Some(&Value::from(1)) {
        return Err(unsupported(o.get("v")));
    }
    if s(b, "transition") != "recovery-replace" {
        return Err(unsupported(o.get("transition")));
    }
    exact(
        o,
        &[
            "v",
            "accountId",
            "transition",
            "issuedAt",
            "baseVersion",
            "baseHash",
            "person",
            "add",
            "remove",
        ],
        &["recovery"],
    )?;
    check(
        is_lower_hex(o.get("accountId"), Some(16))
            && time(o.get("issuedAt"))
            && pos(o.get("baseVersion"))
            && is_lower_hex(o.get("baseHash"), Some(32))
            && is_lower_hex(o.get("person"), Some(16)),
    )?;
    let add = parse_credential_entries(o.get("add"), CAP_RECORDS)?;
    for a in add {
        check(s(a, "kind") != "share" && a.get("person") == o.get("person"))?;
    }
    let remove = arr(o.get("remove"))?;
    check(
        remove.len() <= CAP_CREDENTIALS
            && remove.iter().all(|r| is_lower_hex(Some(r), Some(32)))
            && sorted_strs(remove),
    )?;
    if o.contains_key("recovery") {
        parse_recovery_set(o.get("recovery"))?;
    }
    check(!(add.is_empty() && remove.is_empty() && !o.contains_key("recovery")))?;
    check(canonical_json(b)?.len() <= CAP_BODY_BYTES)?;
    Ok(b)
}

fn parse_sig(v: &Value) -> Result<(), Refusal> {
    let o = obj(Some(v))?;
    let role = s(v, "role");
    check(ROLES.contains(&role))?;
    match role {
        "credential" => {
            exact(o, &["role", "cred"], &["ed", "mldsa"])?;
            check(is_lower_hex(o.get("cred"), Some(32)))?;
        }
        "recovery-authority" | "recovery-authority-new" => {
            exact(o, &["role", "person"], &["ed", "mldsa"])?;
            check(is_lower_hex(o.get("person"), Some(16)))?;
        }
        _ => exact(o, &["role"], &["ed", "mldsa"])?,
    }
    for k in ["ed", "mldsa"] {
        if let Some(x) = o.get(k) {
            check(is_hex_digits(Some(x)))?;
        }
    }
    Ok(())
}

fn sig_sort_key(x: &Value) -> String {
    let who = x
        .get("cred")
        .or_else(|| x.get("person"))
        .and_then(Value::as_str)
        .unwrap_or("");
    format!("{}\u{0}{who}", s(x, "role"))
}

/// The record's encoding through [`crate::credential::parse_record`] (§27.1); key validity is checked later, for
/// the records a hop introduces.
fn parse_record(r: &Value) -> Result<(), Refusal> {
    match crate::credential::parse_record(r) {
        Ok(_) | Err(crate::credential::Refusal::BadPublicKey) => Ok(()),
        Err(crate::credential::Refusal::UnsupportedVersion(got)) => Err(Refusal {
            code: "unsupported-version",
            got: Some(got),
        }),
        Err(e) => Err(no(e.code())),
    }
}

fn record_id(r: &Value) -> String {
    credential_id(&unhex(s(r, "edPub")), &unhex(s(r, "mldsaPub")))
}

fn parse_sigs_and_records(h: &Map<String, Value>) -> Result<(), Refusal> {
    let sigs = arr(h.get("sigs"))?;
    let records = arr(h.get("records"))?;
    check(sigs.len() <= CAP_SIGS && records.len() <= CAP_RECORDS)?;
    for x in sigs {
        parse_sig(x)?;
    }
    check(sorted(&sigs.iter().map(sig_sort_key).collect::<Vec<_>>()))?;
    for r in records {
        parse_record(r)?;
    }
    check(sorted(&records.iter().map(record_id).collect::<Vec<_>>()))
}

fn rp3_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|t| {
        t.strip_prefix("rp3.").is_some_and(|rest| {
            (1..=256).contains(&rest.len())
                && rest
                    .bytes()
                    .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'.')
        })
    })
}

/// Parses a full-state hop (§28.2): versions first, then every encoding rule. A `recovery-replace`
/// delta is never a chain hop (`auth-state-chain`, §28.10): see [`parse_proposal`].
///
/// # Errors
/// `unsupported-version`, `bad-encoding` or `auth-state-chain`.
pub fn parse_hop(h: &Value, gym: bool) -> Result<(), Refusal> {
    let o = obj(Some(h))?;
    if let Some(b) = o.get("body").and_then(Value::as_object)
        && b.get("v") == Some(&Value::from(1))
        && b.get("transition").and_then(Value::as_str) == Some("recovery-replace")
    {
        return Err(no("auth-state-chain"));
    }
    let body = parse_body(o.get("body"), gym)?;
    exact(o, &["body", "sigs", "records"], &["rp3"])?;
    if let Some(rp3) = o.get("rp3") {
        check(s(body, "transition") == "recovery-retire" && rp3_ok(rp3))?;
    }
    parse_sigs_and_records(o)
}

/// Parses a `recovery-replace` hop (§28.3 R2 delta).
///
/// # Errors
/// `unsupported-version` or `bad-encoding`.
pub fn parse_proposal(h: &Value) -> Result<(), Refusal> {
    let o = obj(Some(h))?;
    parse_delta(o.get("body"))?;
    exact(o, &["body", "sigs", "records"], &["rp3"])?;
    if let Some(rp3) = o.get("rp3") {
        check(rp3_ok(rp3))?;
    }
    parse_sigs_and_records(o)
}

// ── verifying a hop (§28.3) ──────────────────────────────────────────────

fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    canonical_json(a.unwrap_or(&Value::Null)).ok() == canonical_json(b.unwrap_or(&Value::Null)).ok()
}

/// §28.3 self-removal: `next` is `prev` with exactly `cred_id` removed and nothing else changed (beyond version,
/// prevHash, transition and issuedAt).
pub fn is_self_removal(prev: &Value, next: &Value, cred_id: &str) -> bool {
    let creds = list(prev, "credentials");
    if !creds.iter().any(|c| s(c, "id") == cred_id) {
        return false;
    }
    let mut expect = prev.clone();
    let mut got = next.clone();
    if let Some(o) = expect.as_object_mut() {
        o.insert(
            "credentials".into(),
            Value::Array(
                creds
                    .iter()
                    .filter(|c| s(c, "id") != cred_id)
                    .cloned()
                    .collect(),
            ),
        );
    }
    for x in [&mut expect, &mut got] {
        if let Some(o) = x.as_object_mut() {
            for k in ["version", "prevHash", "transition", "issuedAt"] {
                o.remove(k);
            }
        }
    }
    same(Some(&expect), Some(&got))
}

fn verify_sig(keys: &Value, purpose: &str, payload: &[u8], sig: &Value) -> Result<(), Refusal> {
    verify_credential_signature(s(keys, "edPub"), s(keys, "mldsaPub"), purpose, payload, sig)
        .map_err(no)
}

fn require_halves(x: &Value) -> Result<(), Refusal> {
    if s(x, "ed").is_empty() || s(x, "mldsa").is_empty() {
        return Err(no("signature-missing"));
    }
    Ok(())
}

fn sig_key_ok(ed: &str, ml: &str) -> bool {
    let mut pk = unhex(ed);
    pk.extend_from_slice(&unhex(ml));
    HybridVerifyingKey::from_bytes(&pk).is_ok()
}

/// The records a hop must carry and the merged store (§26.8 deterministic delivery): exactly the records the
/// entries name that no entry of `prev_creds` names, whatever the verifier already holds.
fn resolve_records(
    entries: &[Value],
    prev_creds: &[Value],
    carried: &[Value],
    store: &BTreeMap<String, Value>,
) -> Result<(RecordStore, RecordStore), Refusal> {
    let fresh: BTreeMap<String, Value> =
        carried.iter().map(|r| (record_id(r), r.clone())).collect();
    let known: BTreeSet<&str> = prev_creds.iter().map(|c| s(c, "recordHash")).collect();
    let mut used = BTreeSet::new();
    let mut merged = BTreeMap::new();
    for c in entries {
        let rh = s(c, "recordHash");
        let rec = if known.contains(rh) {
            let r = store.get(rh).ok_or_else(|| no("bad-encoding"))?;
            check(record_id(r) == s(c, "id"))?;
            r
        } else {
            let r = fresh.get(s(c, "id")).ok_or_else(|| no("bad-encoding"))?;
            check(record_hash(r)? == rh)?;
            used.insert(s(c, "id").to_owned());
            r
        };
        check(s(rec, "kind") == s(c, "kind") && s(rec, "custody") == s(c, "custody"))?;
        merged.insert(rh.to_owned(), rec.clone());
    }
    check(used.len() == fresh.len())?;
    Ok((merged, fresh))
}

fn recovery_keys_ok(r: &Value) -> bool {
    sig_key_ok(s(r, "edPub"), s(r, "mldsaPub"))
        && HybridSealPublicKey::from_bytes(&unhex(s(r, "escrowKemPub"))).is_ok()
}

fn check_keys(body: &Value, fresh: &BTreeMap<String, Value>) -> Result<(), Refusal> {
    let bad = || no("bad-public-key");
    let umk = body.get("umkProofKey").unwrap_or(&Value::Null);
    if !sig_key_ok(s(umk, "edPub"), s(umk, "mldsaPub")) {
        return Err(bad());
    }
    for p in list(body, "people") {
        if let Some(r) = p.get("recovery")
            && !recovery_keys_ok(r)
        {
            return Err(bad());
        }
    }
    for sv in list(body, "servers") {
        if !sig_key_ok(s(sv, "stkEd"), s(sv, "stkMldsa")) {
            return Err(bad());
        }
    }
    for slot in list(body, "slots") {
        let k = slot.get("enrolKey").unwrap_or(&Value::Null);
        if !sig_key_ok(s(k, "edPub"), s(k, "mldsaPub")) {
            return Err(bad());
        }
    }
    let abr = body.get("accountBackupRecipient").unwrap_or(&Value::Null);
    HybridSealPublicKey::from_bytes(&unhex(s(abr, "xwingPub"))).map_err(|_| bad())?;
    for r in fresh.values() {
        crate::credential::parse_record(r).map_err(|_| bad())?;
    }
    Ok(())
}

/// Verifies `hop` after `prev` (None for a genesis) in the order of §28.3; the first failure is the
/// code. `records` is the verifier's record store (`prev.records` when None). Credential expiry is
/// judged at the hop's own `issuedAt` (§28.11); `now` bounds `issuedAt` from above only.
///
/// # Errors
/// The first failing check's [`Refusal`].
pub fn verify_hop(
    prev: Option<&AuthState>,
    hop: &Value,
    records: Option<&BTreeMap<String, Value>>,
    now: u64,
    gym: bool,
) -> Result<AuthState, Refusal> {
    // 1. versions, encoding, records, keys.
    parse_hop(hop, gym)?;
    let empty = BTreeMap::new();
    let store = records.or(prev.map(|p| &p.records)).unwrap_or(&empty);
    let body = hop.get("body").unwrap_or(&Value::Null);
    let prev_creds = prev.map_or(&[][..], |p| list(&p.body, "credentials"));
    let (merged, fresh) = resolve_records(
        list(body, "credentials"),
        prev_creds,
        list(hop, "records"),
        store,
    )?;
    check_keys(body, &fresh)?;
    // 2. chain.
    let transition = s(body, "transition");
    match prev {
        None => {
            if transition != "genesis"
                || n(body, "version") != 1
                || s(body, "prevHash") != "0".repeat(64)
            {
                return Err(no("auth-state-chain"));
            }
        }
        Some(p) => {
            if transition == "genesis"
                || s(body, "accountId") != s(&p.body, "accountId")
                || Some(n(body, "version")) != n(&p.body, "version").checked_add(1)
                || s(body, "prevHash") != p.state_hash
                || n(body, "issuedAt") <= n(&p.body, "issuedAt")
            {
                return Err(no("auth-state-chain"));
            }
        }
    }
    // 3. time.
    if n(body, "issuedAt") > now.saturating_add(AUTH_SKEW_MS) {
        return Err(no("not-yet-valid"));
    }
    let sigs = list(hop, "sigs");
    if let Some(p) = prev
        && transition == "server-join"
    {
        check_server_join(p, body, sigs)?;
        check_kinds_and_people(body)?;
        check_state_invariants(body)?;
        return Ok(AuthState {
            body: body.clone(),
            state_hash: state_hash(body)?,
            records: merged,
        });
    }
    // 4. signatures; 5. scope, an admin left, custody policy.
    check_signers(prev, body, sigs, &merged)?;
    check_scope(prev.map(|p| &p.body), body, sigs)?;
    check_state_invariants(body)?;
    Ok(AuthState {
        body: body.clone(),
        state_hash: state_hash(body)?,
        records: merged,
    })
}

/// [`verify_hop`] of a hop's wire text, read with the duplicate-member-safe parser (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member, else as [`verify_hop`].
pub fn verify_hop_text(
    prev: Option<&AuthState>,
    text: &str,
    records: Option<&BTreeMap<String, Value>>,
    now: u64,
    gym: bool,
) -> Result<AuthState, Refusal> {
    let v = crate::credential::parse_json_strict(text).map_err(|_| no("bad-encoding"))?;
    verify_hop(prev, &v, records, now, gym)
}

/// The recovery set of the person `cred` belongs to, in `body` (for a change: `cred`'s person from `prev_body`).
fn recovery_set_of_signer(
    body: &Value,
    cred: &str,
    at: u64,
    prev_body: Option<&Value>,
) -> Option<Value> {
    let e = credential_in(prev_body.unwrap_or(body), cred, at)?;
    let person = e.get("person")?.as_str()?;
    person_in(body, person)?.get("recovery").cloned()
}

/// The exact signature set of each full-state transition (§28.3 R2), checked and verified.
fn check_signers(
    prev: Option<&AuthState>,
    body: &Value,
    sigs: &[Value],
    merged: &BTreeMap<String, Value>,
) -> Result<(), Refusal> {
    let signers = || no("auth-state-signers");
    let payload = canonical_json(body)?;
    let transition = s(body, "transition");
    let issued = n(body, "issuedAt");
    let genesis = transition == "genesis";
    let prev_body = prev.map_or(&Value::Null, |p| &p.body);
    let key_state = if genesis { body } else { prev_body };
    let key_records = if genesis {
        merged
    } else {
        prev.map_or(merged, |p| &p.records)
    };
    let mut roles: Vec<&str> = sigs.iter().map(|x| s(x, "role")).collect();
    roles.sort_unstable();
    let only = |want: &[&str]| {
        let mut w = want.to_vec();
        w.sort_unstable();
        w == roles
    };
    let cred_sig = sigs.iter().find(|x| s(x, "role") == "credential");
    let ok = match transition {
        // The founder's person may start without recovery factors [P48]: then only its credential signs.
        "genesis" => {
            let set = cred_sig
                .and_then(|c| recovery_set_of_signer(body, s(c, "cred"), issued, None));
            if set.is_some() {
                only(&["credential", "recovery-authority"])
            } else {
                only(&["credential"])
            }
        }
        "change" => {
            let prev_set = cred_sig
                .and_then(|c| recovery_set_of_signer(prev_body, s(c, "cred"), issued, None));
            let new_set = cred_sig
                .and_then(|c| recovery_set_of_signer(body, s(c, "cred"), issued, Some(prev_body)));
            let setting = new_set.is_some() && !same(prev_set.as_ref(), new_set.as_ref());
            if setting {
                only(&["credential", "recovery-authority-new"])
            } else {
                only(&["credential"])
            }
        }
        "umk-rotate" => only(&["credential", "umk-proof", "umk-proof-new"]),
        "recovery-retire" => only(&["recovery-authority", "umk-proof"]),
        _ => return Err(no("auth-state-chain")),
    };
    if !ok {
        return Err(signers());
    }
    let mut signer_entry: Option<&Value> = None;
    for x in sigs {
        require_halves(x)?;
        let keys: &Value = match s(x, "role") {
            "credential" => {
                // §28.11 historical validation: unexpired at the hop's own issuedAt.
                let e = credential_in(key_state, s(x, "cred"), issued)
                    .ok_or_else(|| no("signer-unknown"))?;
                signer_entry = Some(e);
                key_records
                    .get(s(e, "recordHash"))
                    .ok_or_else(|| no("signer-unknown"))?
            }
            "recovery-authority" => {
                let p = person_in(key_state, s(x, "person"))
                    .filter(|p| s(p, "level") == "admin")
                    .ok_or_else(signers)?;
                p.get("recovery").ok_or_else(|| {
                    if transition == "recovery-retire" {
                        no("recovery-retired")
                    } else {
                        signers()
                    }
                })?
            }
            "recovery-authority-new" => person_in(body, s(x, "person"))
                .and_then(|p| p.get("recovery"))
                .ok_or_else(signers)?,
            "umk-proof" => prev_body.get("umkProofKey").unwrap_or(&Value::Null),
            _ => body.get("umkProofKey").unwrap_or(&Value::Null),
        };
        verify_sig(keys, TAG_AUTH_STATE, payload.as_bytes(), x)?;
    }
    // §28.3 self-removal: a credential without `admin` may sign only the change that removes itself.
    if signer_entry.is_some_and(|e| {
        !perms(e).contains(&"admin")
            && !(transition == "change" && is_self_removal(prev_body, body, s(e, "id")))
    }) {
        return Err(signers());
    }
    // The person rules: a factor-setting genesis or change binds the authority to the credential signer's person.
    let ra = sigs.iter().find(|x| {
        matches!(
            s(x, "role"),
            "recovery-authority" | "recovery-authority-new"
        )
    });
    if ra.is_some() && (genesis || transition == "change") {
        let bound = signer_entry.is_some_and(|e| {
            e.get("person")
                .and_then(Value::as_str)
                .is_some_and(|p| ra.is_some_and(|r| s(r, "person") == p))
        });
        if !bound {
            return Err(signers());
        }
    }
    Ok(())
}

/// The bytes a `server-join` signer signs (§28.12): `role` is `slot` or `server`.
#[must_use]
pub fn server_join_message(role: &str, account_id: &str, join_state_hash: &str) -> Vec<u8> {
    format!("{TAG_SERVER_JOIN}|{role}|{account_id}|{join_state_hash}").into_bytes()
}

/// §28.12: the state a `server-join` makes from `prev`, computed the same by every verifier.
///
/// # Errors
/// `slot-unavailable` when `prev` reserves nothing for the entry's domain.
pub fn apply_server_join(prev: &Value, entry: &Value, issued_at: u64) -> Result<Value, Refusal> {
    let domain = s(entry, "domain");
    let slot = list(prev, "slots")
        .iter()
        .find(|x| s(x, "domain") == domain)
        .ok_or_else(|| no("slot-unavailable"))?;
    let gone = slot.get("replaces").and_then(Value::as_str);
    let mut servers: Vec<Value> = list(prev, "servers")
        .iter()
        .filter(|x| s(x, "domain") != domain && Some(s(x, "serverId")) != gone)
        .cloned()
        .collect();
    servers.push(entry.clone());
    servers.sort_by(|a, b| s(a, "serverId").cmp(s(b, "serverId")));
    let lease = (s(entry, "unlockMode") == "lease").then(|| format!("lease:{}", s(entry, "serverId")));
    let mut credentials = Vec::new();
    for c in list(prev, "credentials") {
        let mut permissions: Vec<String> = perms(c)
            .into_iter()
            .filter(|p| gone.is_none_or(|g| parse_permission(p).and_then(|(_, sv)| sv) != Some(g)))
            .map(str::to_owned)
            .collect();
        if let Some(l) = &lease
            && s(c, "id") == s(slot, "by")
            && !permissions.contains(l)
        {
            permissions.push(l.clone());
            permissions.sort();
        }
        let shared: Option<Vec<Value>> = c.get("servers").map(|_| {
            list(c, "servers")
                .iter()
                .filter(|x| x.as_str() != gone || gone.is_none())
                .cloned()
                .collect()
        });
        if permissions.is_empty() || shared.as_ref().is_some_and(Vec::is_empty) {
            continue;
        }
        let mut next = c.clone();
        if let Some(o) = next.as_object_mut() {
            o.insert(
                "permissions".into(),
                Value::Array(permissions.into_iter().map(Value::from).collect()),
            );
            if let Some(sv) = shared {
                o.insert("servers".into(), Value::Array(sv));
            }
        }
        credentials.push(next);
    }
    let slots: Vec<Value> = list(prev, "slots")
        .iter()
        .filter(|x| s(x, "domain") != domain)
        .cloned()
        .collect();
    let mut body = prev.clone();
    let hash = state_hash(prev)?;
    if let Some(o) = body.as_object_mut() {
        o.insert(
            "version".into(),
            Value::from(n(prev, "version").saturating_add(1)),
        );
        o.insert("prevHash".into(), Value::from(hash));
        o.insert("transition".into(), Value::from("server-join"));
        o.insert("issuedAt".into(), Value::from(issued_at));
        o.insert("servers".into(), Value::Array(servers));
        o.insert("credentials".into(), Value::Array(credentials));
        if slots.is_empty() {
            o.remove("slots");
        } else {
            o.insert("slots".into(), Value::Array(slots));
        }
    }
    Ok(body)
}

/// §28.12: exactly one slot filled, unexpired, its reserver still `admin`; signed by the slot key and by the new
/// entry's own STK; the body is exactly [`apply_server_join`].
fn check_server_join(prev: &AuthState, body: &Value, sigs: &[Value]) -> Result<(), Refusal> {
    let scope = || no("auth-state-scope");
    let left: BTreeSet<&str> = list(body, "slots").iter().map(|x| s(x, "domain")).collect();
    let filled: Vec<&Value> = list(&prev.body, "slots")
        .iter()
        .filter(|x| !left.contains(s(x, "domain")))
        .collect();
    let [slot] = filled.as_slice() else {
        return Err(no("slot-unavailable"));
    };
    let issued = n(body, "issuedAt");
    if issued > n(slot, "expiresAt") {
        return Err(no("expired"));
    }
    if !credential_in(&prev.body, s(slot, "by"), issued).is_some_and(|c| perms(c).contains(&"admin"))
    {
        return Err(no("permission-denied"));
    }
    let domain = s(slot, "domain");
    let entry = list(body, "servers")
        .iter()
        .find(|x| s(x, "domain") == domain)
        .ok_or_else(scope)?;
    let held = list(&prev.body, "servers")
        .iter()
        .find(|x| s(x, "domain") == domain);
    let roles: Vec<&str> = sigs.iter().map(|x| s(x, "role")).collect();
    if roles.len() != 2 || !roles.contains(&"join-slot") || !roles.contains(&"server") {
        return Err(no("auth-state-signers"));
    }
    let hash = state_hash(body)?;
    let stk = serde_json::json!({ "edPub": s(entry, "stkEd"), "mldsaPub": s(entry, "stkMldsa") });
    for x in sigs {
        require_halves(x)?;
        let server = s(x, "role") == "server";
        let keys = if server {
            &stk
        } else {
            slot.get("enrolKey").unwrap_or(&Value::Null)
        };
        let msg = server_join_message(
            if server { "server" } else { "slot" },
            s(body, "accountId"),
            &hash,
        );
        verify_sig(keys, TAG_SERVER_JOIN, &msg, x)?;
    }
    if held.map(|h| s(h, "serverId")) != slot.get("replaces").and_then(Value::as_str)
        || s(entry, "unlockMode") != s(slot, "unlockMode")
        || list(&prev.body, "servers")
            .iter()
            .any(|x| s(x, "serverId") == s(entry, "serverId") && s(x, "domain") != domain)
    {
        return Err(scope());
    }
    let expect = apply_server_join(&prev.body, entry, issued)?;
    if !same(Some(&expect), Some(body)) {
        return Err(scope());
    }
    Ok(())
}

/// §28.13 (P29c): what a `change` may do to the server list: add none, alter no key, drop a server, or switch a
/// server's `unlockMode` (to `approve`: no credential keeps `lease:<serverId>`; to `lease`: only the signer's own
/// credential gains it).
fn check_servers_change(prev: &Value, next: &Value, signer: &str) -> Result<(), Refusal> {
    let lease_holders = |body: &Value, server_id: &str| -> Vec<String> {
        let want = format!("lease:{server_id}");
        list(body, "credentials")
            .iter()
            .filter(|c| {
                c.get("permissions")
                    .and_then(Value::as_array)
                    .is_some_and(|ps| ps.iter().any(|p| p.as_str() == Some(want.as_str())))
            })
            .map(|c| s(c, "id").to_string())
            .collect()
    };
    for entry in list(next, "servers") {
        let server_id = s(entry, "serverId");
        let Some(old) = list(prev, "servers").iter().find(|x| s(x, "serverId") == server_id) else {
            return Err(no("auth-state-scope"));
        };
        let strip = |v: &Value| {
            let mut v = v.clone();
            if let Some(o) = v.as_object_mut() {
                o.remove("unlockMode");
            }
            v
        };
        if strip(old) != strip(entry) {
            return Err(no("auth-state-scope"));
        }
        if s(old, "unlockMode") == s(entry, "unlockMode") {
            continue;
        }
        let now_holders = lease_holders(next, server_id);
        if s(entry, "unlockMode") == "approve" {
            if !now_holders.is_empty() {
                return Err(no("auth-state-scope"));
            }
        } else {
            let before = lease_holders(prev, server_id);
            if now_holders.iter().any(|id| id != signer && !before.contains(id)) {
                return Err(no("auth-state-scope"));
            }
        }
    }
    Ok(())
}

/// §28.12: the slots a `change` adds or alters.
fn check_new_slots(prev: &Value, next: &Value, signer: &str) -> Result<(), Refusal> {
    let issued = n(next, "issuedAt");
    for slot in list(next, "slots") {
        let domain = s(slot, "domain");
        let before = list(prev, "slots").iter().find(|x| s(x, "domain") == domain);
        if before.is_some() && same(before, Some(slot)) {
            continue;
        }
        let held = list(next, "servers")
            .iter()
            .find(|x| s(x, "domain") == domain)
            .map(|x| s(x, "serverId"));
        if s(slot, "by") != signer
            || held != slot.get("replaces").and_then(Value::as_str)
            || n(slot, "expiresAt") <= issued
            || n(slot, "expiresAt") > issued.saturating_add(JOIN_SLOT_MAX_MS + AUTH_SKEW_MS)
        {
            return Err(no("auth-state-scope"));
        }
    }
    Ok(())
}

/// §28.4 kind limits, the people rules of §28.1 and `servers` references; shared by every full state.
fn check_kinds_and_people(b: &Value) -> Result<(), Refusal> {
    let scope = || no("auth-state-scope");
    let ids: BTreeSet<&str> = list(b, "servers")
        .iter()
        .map(|x| s(x, "serverId"))
        .collect();
    let people: BTreeMap<&str, &Value> =
        list(b, "people").iter().map(|p| (s(p, "id"), p)).collect();
    for p in list(b, "people") {
        if p.get("recovery").is_some() && s(p, "level") != "admin" {
            return Err(scope());
        }
    }
    for c in list(b, "credentials") {
        let kind = s(c, "kind");
        let person = c.get("person").and_then(Value::as_str);
        if kind != "share" && !person.is_some_and(|p| people.contains_key(p)) {
            return Err(scope());
        }
        let share_servers: Vec<&str> = list(c, "servers")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for p in perms(c) {
            let Some((name, server)) = parse_permission(p) else {
                return Err(no("bad-encoding"));
            };
            if server.is_some_and(|x| x != "*" && !ids.contains(x)) {
                return Err(scope());
            }
            let bad = match kind {
                "browser" => ["admin", "restore-unlock"].contains(&name),
                "watch" => name != "unlock",
                "share" => {
                    !(name == "unlock"
                        && server.is_some_and(|x| x != "*" && share_servers.contains(&x)))
                        && !["order:apps", "order:members", "order:lifecycle"].contains(&name)
                }
                _ => false,
            };
            let admin_person = person
                .and_then(|p| people.get(p))
                .is_some_and(|p| s(p, "level") == "admin");
            if bad
                || (name == "admin" && (!ADMIN_KINDS.contains(&kind) || !admin_person))
                || ((name == "wallet" || name.starts_with("use:"))
                    && (kind == "watch" || kind == "share"))
            {
                return Err(scope());
            }
        }
        if share_servers.iter().any(|x| !ids.contains(x)) {
            return Err(scope());
        }
    }
    Ok(())
}

fn check_state_invariants(body: &Value) -> Result<(), Refusal> {
    let creds = list(body, "credentials");
    if !creds
        .iter()
        .any(|c| active(c, n(body, "issuedAt")) && perms(c).contains(&"admin"))
    {
        return Err(no("no-admin-left"));
    }
    if let Some(min) = body
        .get("policy")
        .and_then(|p| p.get("minCustody"))
        .and_then(Value::as_object)
    {
        for c in creds {
            let have = CUSTODY
                .iter()
                .position(|x| *x == s(c, "custody"))
                .unwrap_or(0);
            for p in perms(c) {
                if let Some(need) = min.get(p).and_then(Value::as_str)
                    && have < CUSTODY.iter().position(|x| *x == need).unwrap_or(0)
                {
                    return Err(no("custody-below-policy"));
                }
            }
        }
    }
    Ok(())
}

fn without_recovery(people: &[Value], id: &str) -> Vec<Value> {
    people
        .iter()
        .map(|p| {
            let mut p = p.clone();
            if s(&p, "id") == id
                && let Some(o) = p.as_object_mut()
            {
                o.remove("recovery");
            }
            p
        })
        .collect()
}

fn check_scope(prev: Option<&Value>, b: &Value, sigs: &[Value]) -> Result<(), Refusal> {
    let scope = || no("auth-state-scope");
    check_kinds_and_people(b)?;
    let cred = sigs
        .iter()
        .find(|x| s(x, "role") == "credential")
        .map(|x| s(x, "cred"));
    let Some(p) = prev else {
        if n(b, "umkEpoch") != 1 || b.get("slots").is_some() {
            return Err(scope());
        }
        // Only the founder's own person may carry a factor set at genesis.
        let founder = cred.and_then(|c| {
            list(b, "credentials")
                .iter()
                .find(|x| s(x, "id") == c)
                .and_then(|x| x.get("person"))
                .and_then(Value::as_str)
        });
        for q in list(b, "people") {
            if q.get("recovery").is_some() && Some(s(q, "id")) != founder {
                return Err(scope());
            }
        }
        return Ok(());
    };
    let keep = |fields: &[&str]| fields.iter().all(|f| same(p.get(*f), b.get(*f)));
    let id = |v: &Value, k: &str, f: &str| v.get(k).map(|x| s(x, f).to_owned()).unwrap_or_default();
    match s(b, "transition") {
        "change" => {
            if !keep(&[
                "umkEpoch",
                "umkProofKey",
                "accountBackupRecipient",
                "recoveryDelaySec",
            ]) {
                return Err(scope());
            }
            // Only the signer's own person's factors may change; a person added has none; a person removed takes
            // its factor set with it (§28.3 R2).
            let signer_person = cred
                .and_then(|c| credential_in(p, c, n(b, "issuedAt")))
                .and_then(|e| e.get("person"))
                .and_then(Value::as_str);
            for q in list(b, "people") {
                if Some(s(q, "id")) == signer_person {
                    continue;
                }
                let old = person_in(p, s(q, "id")).and_then(|o| o.get("recovery"));
                if !same(old, q.get("recovery")) {
                    return Err(scope());
                }
            }
            check_new_slots(p, b, cred.unwrap_or_default())?;
            check_servers_change(p, b, cred.unwrap_or_default())
        }
        "umk-rotate" => {
            let ok = keep(&["servers", "slots", "policy", "recoveryDelaySec", "people"])
                && Some(n(b, "umkEpoch")) == n(p, "umkEpoch").checked_add(1)
                && id(b, "umkProofKey", "id") != id(p, "umkProofKey", "id")
                && id(b, "accountBackupRecipient", "keyId")
                    != id(p, "accountBackupRecipient", "keyId");
            if ok { Ok(()) } else { Err(scope()) }
        }
        "recovery-retire" => {
            // Exactly one person's recovery set removed (§32.6).
            let removed: Vec<&Value> = list(p, "people")
                .iter()
                .filter(|q| {
                    q.get("recovery").is_some()
                        && person_in(b, s(q, "id")).is_none_or(|x| x.get("recovery").is_none())
                })
                .collect();
            let [r] = removed.as_slice() else {
                return Err(scope());
            };
            let mut expect = p.clone();
            let mut got = b.clone();
            if let Some(o) = expect.as_object_mut() {
                o.insert(
                    "people".into(),
                    Value::Array(without_recovery(list(p, "people"), s(r, "id"))),
                );
            }
            for x in [&mut expect, &mut got] {
                if let Some(o) = x.as_object_mut() {
                    for k in ["version", "prevHash", "transition", "issuedAt"] {
                        o.remove(k);
                    }
                }
            }
            if same(Some(&expect), Some(&got)) {
                Ok(())
            } else {
                Err(scope())
            }
        }
        _ => Err(no("auth-state-chain")),
    }
}

/// Verifies a chain of full-state hops from its genesis (no effect entries); the result is the head.
///
/// # Errors
/// The failing hop's refusal and its index.
pub fn verify_chain(hops: &[Value], now: u64, gym: bool) -> Result<AuthState, (Refusal, usize)> {
    let mut state: Option<AuthState> = None;
    for (i, h) in hops.iter().enumerate() {
        state = Some(verify_hop(state.as_ref(), h, None, now, gym).map_err(|r| (r, i))?);
    }
    state.ok_or((no("bad-encoding"), 0))
}

fn creds_of<'a>(b: &'a Value, person: &str) -> Vec<&'a Value> {
    list(b, "credentials")
        .iter()
        .filter(|c| c.get("person").and_then(Value::as_str) == Some(person))
        .collect()
}

/// True when the hop from `prev` to `body` touches person `person`: its entry, its factor set or any of its
/// credentials changes (§32.3: refused with `recovery-pending` while that person's recovery is pending).
#[must_use]
pub fn hop_touches_person(prev: &Value, body: &Value, person: &str) -> bool {
    if !same(person_in(prev, person), person_in(body, person)) {
        return true;
    }
    let a = Value::Array(creds_of(prev, person).into_iter().cloned().collect());
    let b = Value::Array(creds_of(body, person).into_iter().cloned().collect());
    !same(Some(&a), Some(&b))
}

// ── recovery-replace: the per-person delta and its effect (§28.3, §28.10, §32.3) ─

/// A `recovery-replace` hop verified against its base state: signature-valid, never usable before its effect.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryProposal {
    pub hop: Value,
    pub proposal_hash: String,
    pub person: String,
    pub base_version: u64,
    pub base_hash: String,
    /// `delta.issuedAt + recoveryDelaySec·1000` (§32.3).
    pub cancel_by: u64,
}

/// Verifies a `recovery-replace` delta against its base state (§28.3 R2).
///
/// # Errors
/// As `verifyProposal` in authState.ts.
pub fn verify_proposal(
    base: &AuthState,
    hop: &Value,
    now: u64,
) -> Result<RecoveryProposal, Refusal> {
    parse_proposal(hop)?;
    let d = hop.get("body").unwrap_or(&Value::Null);
    let (_, fresh) = resolve_records(
        list(d, "add"),
        list(&base.body, "credentials"),
        list(hop, "records"),
        &base.records,
    )?;
    for r in fresh.values() {
        crate::credential::parse_record(r).map_err(|_| no("bad-public-key"))?;
    }
    if let Some(r) = d.get("recovery")
        && !recovery_keys_ok(r)
    {
        return Err(no("bad-public-key"));
    }
    if s(d, "accountId") != s(&base.body, "accountId")
        || n(d, "baseVersion") != n(&base.body, "version")
        || s(d, "baseHash") != base.state_hash
        || n(d, "issuedAt") <= n(&base.body, "issuedAt")
    {
        return Err(no("auth-state-chain"));
    }
    if n(d, "issuedAt") > now.saturating_add(AUTH_SKEW_MS) {
        return Err(no("not-yet-valid"));
    }
    check_delta_person(&base.body, s(d, "person"))?;
    verify_delta_sigs(&base.body, hop)?;
    apply_delta(base, base, hop, n(d, "issuedAt"))?;
    Ok(RecoveryProposal {
        hop: hop.clone(),
        proposal_hash: proposal_hash(hop)?,
        person: s(d, "person").to_owned(),
        base_version: n(d, "baseVersion"),
        base_hash: s(d, "baseHash").to_owned(),
        cancel_by: n(d, "issuedAt")
            .saturating_add(n(&base.body, "recoveryDelaySec").saturating_mul(1000)),
    })
}

fn check_delta_person(base: &Value, person: &str) -> Result<(), Refusal> {
    let p = person_in(base, person)
        .filter(|p| s(p, "level") == "admin")
        .ok_or_else(|| no("auth-state-scope"))?;
    if p.get("recovery").is_none() {
        return Err(no("recovery-retired"));
    }
    Ok(())
}

fn verify_delta_sigs(base: &Value, hop: &Value) -> Result<(), Refusal> {
    let sigs = list(hop, "sigs");
    let roles: Vec<&str> = sigs.iter().map(|x| s(x, "role")).collect();
    if roles.len() != 2 || !roles.contains(&"recovery-authority") || !roles.contains(&"umk-proof") {
        return Err(no("auth-state-signers"));
    }
    let body = hop.get("body").unwrap_or(&Value::Null);
    let payload = canonical_json(body)?;
    for x in sigs {
        require_halves(x)?;
        let keys = if s(x, "role") == "recovery-authority" {
            if s(x, "person") != s(body, "person") {
                return Err(no("auth-state-signers"));
            }
            person_in(base, s(x, "person"))
                .and_then(|p| p.get("recovery"))
                .unwrap_or(&Value::Null)
        } else {
            base.get("umkProofKey").unwrap_or(&Value::Null)
        };
        verify_sig(keys, TAG_AUTH_STATE, payload.as_bytes(), x)?;
    }
    Ok(())
}

fn person_view(b: &Value, id: &str) -> Value {
    serde_json::json!({
        "person": person_in(b, id).cloned().unwrap_or(Value::Null),
        "creds": creds_of(b, id).into_iter().cloned().collect::<Vec<_>>(),
    })
}

fn apply_delta(
    head: &AuthState,
    base: &AuthState,
    hop: &Value,
    issued_at: u64,
) -> Result<AuthState, Refusal> {
    let scope = || no("auth-state-scope");
    let d = hop.get("body").unwrap_or(&Value::Null);
    let pid = s(d, "person");
    // §32.3: nothing touching P was accepted while the delta waited.
    if !same(
        Some(&person_view(&head.body, pid)),
        Some(&person_view(&base.body, pid)),
    ) {
        return Err(scope());
    }
    if issued_at <= n(&head.body, "issuedAt") {
        return Err(no("auth-state-chain"));
    }
    let of_p: BTreeSet<&str> = creds_of(&base.body, pid)
        .iter()
        .map(|c| s(c, "id"))
        .collect();
    let remove: BTreeSet<&str> = list(d, "remove").iter().filter_map(Value::as_str).collect();
    if remove.iter().any(|id| !of_p.contains(id)) {
        return Err(scope());
    }
    let kept: Vec<Value> = list(&head.body, "credentials")
        .iter()
        .filter(|c| !remove.contains(s(c, "id")))
        .cloned()
        .collect();
    for a in list(d, "add") {
        if kept.iter().any(|c| s(c, "id") == s(a, "id")) {
            return Err(scope());
        }
    }
    let mut credentials = kept;
    credentials.extend(list(d, "add").iter().cloned());
    credentials.sort_by(|a, b| s(a, "id").cmp(s(b, "id")));
    check(credentials.len() <= CAP_CREDENTIALS)?;
    let people: Vec<Value> = list(&head.body, "people")
        .iter()
        .map(|p| match d.get("recovery") {
            Some(r) if s(p, "id") == pid => {
                let mut p = p.clone();
                if let Some(o) = p.as_object_mut() {
                    o.insert("recovery".into(), r.clone());
                }
                p
            }
            _ => p.clone(),
        })
        .collect();
    let mut records = head.records.clone();
    for r in list(hop, "records") {
        records.insert(record_hash(r)?, r.clone());
    }
    let mut merged = BTreeMap::new();
    for c in &credentials {
        let rh = s(c, "recordHash");
        let r = records.get(rh).ok_or_else(|| no("bad-encoding"))?;
        merged.insert(rh.to_owned(), r.clone());
    }
    let mut body = head.body.clone();
    if let Some(o) = body.as_object_mut() {
        o.insert(
            "version".into(),
            Value::from(n(&head.body, "version").saturating_add(1)),
        );
        o.insert("prevHash".into(), Value::from(head.state_hash.clone()));
        o.insert("transition".into(), Value::from("recovery-replace"));
        o.insert("issuedAt".into(), Value::from(issued_at));
        o.insert("people".into(), Value::Array(people));
        o.insert("credentials".into(), Value::Array(credentials));
    }
    check_kinds_and_people(&body)?;
    check_state_invariants(&body)?;
    Ok(AuthState {
        state_hash: state_hash(&body)?,
        body,
        records: merged,
    })
}

/// §28.3 R2 "the delta": `S' = apply(H, delta)` at effect. `head` is the effective head then, `base` the
/// delta's base state. `S'.issuedAt = cancelBy`.
///
/// # Errors
/// As `applyRecoveryDelta` in authState.ts.
pub fn apply_recovery_delta(
    head: &AuthState,
    base: &AuthState,
    hop: &Value,
) -> Result<AuthState, Refusal> {
    parse_proposal(hop)?;
    let d = hop.get("body").unwrap_or(&Value::Null);
    if s(d, "accountId") != s(&base.body, "accountId")
        || n(d, "baseVersion") != n(&base.body, "version")
        || s(d, "baseHash") != base.state_hash
    {
        return Err(no("auth-state-chain"));
    }
    check_delta_person(&base.body, s(d, "person"))?;
    verify_delta_sigs(&base.body, hop)?;
    apply_delta(
        head,
        base,
        hop,
        n(d, "issuedAt").saturating_add(n(&base.body, "recoveryDelaySec").saturating_mul(1000)),
    )
}

/// The fields of a `flagship/recovery-decision/v1` (§32.3) with their encoding checked and nothing else (the stub
/// verifier; P46 adds the receipt-key signature). Returns the fields without `v` and `sig`.
///
/// # Errors
/// `bad-encoding` or `unsupported-version`.
pub fn decision_fields(x: &Value) -> Result<Value, &'static str> {
    let Some(o) = x.as_object() else {
        return Err("bad-encoding");
    };
    if o.get("v") != Some(&Value::from(1)) {
        return Err("unsupported-version");
    }
    exact(
        o,
        &[
            "v",
            "accountId",
            "proposalHash",
            "outcome",
            "baseVersion",
            "baseHash",
            "cancelBy",
            "decidedAt",
            "cancelDigest",
        ],
        &["sig"],
    )
    .map_err(|_| "bad-encoding")?;
    let outcome = s(x, "outcome");
    let ok = is_lower_hex(o.get("accountId"), Some(16))
        && is_lower_hex(o.get("proposalHash"), Some(32))
        && (outcome == "cancelled" || outcome == "effective")
        && pos(o.get("baseVersion"))
        && is_lower_hex(o.get("baseHash"), Some(32))
        && time(o.get("cancelBy"))
        && time(o.get("decidedAt"))
        && if outcome == "effective" {
            o.get("cancelDigest").and_then(Value::as_str) == Some("none")
        } else {
            is_lower_hex(o.get("cancelDigest"), Some(32))
        };
    if !ok {
        return Err("bad-encoding");
    }
    let mut fields = o.clone();
    fields.remove("v");
    fields.remove("sig");
    Ok(Value::Object(fields))
}

/// The decision fields agree with the proposal they decide (§32.3).
#[must_use]
pub fn decision_matches(
    d: &Value,
    proposal_hash: &str,
    base_version: u64,
    base_hash: &str,
    cancel_by: u64,
    account_id: &str,
) -> bool {
    s(d, "accountId") == account_id
        && s(d, "proposalHash") == proposal_hash
        && d.get("baseVersion").and_then(Value::as_u64) == Some(base_version)
        && s(d, "baseHash") == base_hash
        && d.get("cancelBy").and_then(Value::as_u64) == Some(cancel_by)
}

// ── the effective head (§28.10) ──────────────────────────────────────────

/// Who walks the chain: a box also waits its own delay before an effect (§32.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainHolder {
    Client,
    Com,
    Box,
}

/// P46's hook: verifies a decision and returns its fields, or a refusal code.
pub type DecisionVerifier<'a> = &'a dyn Fn(&Value) -> Result<Value, &'static str>;

pub struct EffectiveHeadContext<'a> {
    pub now: u64,
    pub holder: ChainHolder,
    /// Gym builds only: accept a recoveryDelaySec other than 259200.
    pub gym: bool,
    /// Without it an effect entry is never effective (it stays pending).
    pub verify_decision: Option<DecisionVerifier<'a>>,
    /// Box only: the box's own wait for the proposal hash has passed.
    pub wait_passed: Option<&'a dyn Fn(&str) -> bool>,
    /// The highest version a verified head receipt names (§28.5 adoption).
    pub receipt_version: Option<u64>,
    /// Called with every effective state in order.
    pub on_state: Option<&'a mut dyn FnMut(&AuthState)>,
}

impl std::fmt::Debug for EffectiveHeadContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectiveHeadContext")
            .field("now", &self.now)
            .field("holder", &self.holder)
            .field("gym", &self.gym)
            .field("verify_decision", &self.verify_decision.is_some())
            .field("wait_passed", &self.wait_passed.is_some())
            .field("receipt_version", &self.receipt_version)
            .field("on_state", &self.on_state.is_some())
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct EffectiveHead {
    /// The last effective state: the only usable authority.
    pub head: AuthState,
    /// Index of the entry that produced `head` (-1 when none did).
    pub at: i64,
    /// Entries after `at` that were not taken.
    pub pending: usize,
    /// `decision-missing`, `wait` or `receipt` when the walk stopped early.
    pub stop: Option<&'static str>,
}

/// An entry of a chain response is a full-state hop or an effect entry (§28.3 R2).
#[must_use]
pub fn is_effect_entry(x: &Value) -> bool {
    x.as_object()
        .is_some_and(|o| o.contains_key("effect") && o.contains_key("delta"))
}

fn idx(i: usize) -> i64 {
    i64::try_from(i).unwrap_or(i64::MAX)
}

/// §28.10 `effectiveHead`: walks a chain from genesis; stops (without refusing) at the first entry that is not
/// yet effective; refuses an entry that does not verify (with its index).
///
/// # Errors
/// The failing entry's refusal and its index.
pub fn effective_head(
    entries: &[Value],
    ctx: &mut EffectiveHeadContext<'_>,
) -> Result<EffectiveHead, (Refusal, usize)> {
    let mut state: Option<AuthState> = None;
    let mut at: i64 = -1;
    let mut states: BTreeMap<u64, AuthState> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        let next = if is_effect_entry(e) {
            let Some(head) = state.as_ref() else {
                return Err((no("auth-state-chain"), i));
            };
            match verify_effect(head, &states, e, ctx).map_err(|r| (r, i))? {
                Effect::Stop(stop) => {
                    return Ok(EffectiveHead {
                        head: head.clone(),
                        at,
                        pending: entries.len().saturating_sub(i),
                        stop: Some(stop),
                    });
                }
                Effect::State(st) => st,
            }
        } else {
            verify_hop(state.as_ref(), e, None, ctx.now, ctx.gym).map_err(|r| (r, i))?
        };
        if ctx
            .receipt_version
            .is_some_and(|rv| n(&next.body, "version") > rv)
        {
            return Ok(EffectiveHead {
                head: state.unwrap_or(next),
                at,
                pending: entries.len().saturating_sub(i),
                stop: Some("receipt"),
            });
        }
        states.insert(n(&next.body, "version"), next.clone());
        if let Some(f) = ctx.on_state.as_mut() {
            f(&next);
        }
        state = Some(next);
        at = idx(i);
    }
    let head = state.ok_or((no("bad-encoding"), 0))?;
    Ok(EffectiveHead {
        head,
        at,
        pending: 0,
        stop: None,
    })
}

enum Effect {
    State(AuthState),
    Stop(&'static str),
}

fn verify_effect(
    head: &AuthState,
    states: &BTreeMap<u64, AuthState>,
    entry: &Value,
    ctx: &EffectiveHeadContext<'_>,
) -> Result<Effect, Refusal> {
    let e = obj(Some(entry))?;
    exact(e, &["effect", "delta", "decision"], &[])?;
    check(is_lower_hex(e.get("effect"), Some(32)))?;
    let delta = e.get("delta").unwrap_or(&Value::Null);
    parse_proposal(delta)?;
    check(delta.get("rp3").is_none())?;
    let d = delta.get("body").unwrap_or(&Value::Null);
    let base = states
        .get(&n(d, "baseVersion"))
        .filter(|b| b.state_hash == s(d, "baseHash"))
        .ok_or_else(|| no("auth-state-chain"))?;
    let ph = proposal_hash(delta)?;
    let cancel_by =
        n(d, "issuedAt").saturating_add(n(&base.body, "recoveryDelaySec").saturating_mul(1000));
    let Some(verify) = ctx.verify_decision else {
        return Ok(Effect::Stop("decision-missing"));
    };
    let dec = verify(e.get("decision").unwrap_or(&Value::Null)).map_err(no)?;
    if !decision_matches(
        &dec,
        &ph,
        n(d, "baseVersion"),
        s(d, "baseHash"),
        cancel_by,
        s(&head.body, "accountId"),
    ) {
        return Err(no("auth-state-chain"));
    }
    if s(&dec, "outcome") != "effective" {
        return Err(no("equivocation"));
    }
    if ctx.holder == ChainHolder::Box && !ctx.wait_passed.is_some_and(|f| f(&ph)) {
        return Ok(Effect::Stop("wait"));
    }
    let st = apply_recovery_delta(head, base, delta)?;
    if st.state_hash != s(entry, "effect") {
        return Err(no("auth-state-chain"));
    }
    Ok(Effect::State(st))
}

/// A consumer's check that the state it is about to use is the effective head (§28.10).
#[must_use]
pub fn require_effective(effective: (u64, &str), used: (u64, &str)) -> &'static str {
    if used.0 > effective.0 {
        "authority-pending"
    } else if used.0 < effective.0 {
        "auth-state-stale"
    } else if used.1 == effective.1 {
        "ok"
    } else {
        "auth-state-fork"
    }
}

// ── freshness: the receipt hook (§26.7.3) ────────────────────────────────

/// A head receipt P46 verified, with the holder's own measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHeadReceipt {
    pub account_id: String,
    pub version: u64,
    pub state_hash: String,
    pub pending: String,
    pub issued_at: i64,
    pub first_verified_at: i64,
    pub elapsed_since_verify_ms: i64,
    /// §26.7.4 reboot rule: `Some(false)` for a receipt verified before the holder's last restart.
    pub verified_this_boot: Option<bool>,
}

/// §26.7.3 rule 1: age = elapsed time since first verification + max(0, firstVerifiedAt − issuedAt).
#[must_use]
pub fn receipt_age_ms(r: &VerifiedHeadReceipt) -> i128 {
    i128::from(r.elapsed_since_verify_ms).saturating_add(
        (i128::from(r.first_verified_at).saturating_sub(i128::from(r.issued_at))).max(0),
    )
}

/// §26.7.3 `freshness` over verified receipts: `fresh`, `needs-fetch` or `auth-state-stale`.
#[must_use]
pub fn receipt_freshness(
    account_id: &str,
    version: u64,
    state_hash: &str,
    receipts: &[VerifiedHeadReceipt],
) -> &'static str {
    let valid: Vec<&VerifiedHeadReceipt> = receipts
        .iter()
        .filter(|r| {
            r.account_id == account_id
                && r.verified_this_boot != Some(false)
                && i128::from(r.issued_at)
                    <= i128::from(r.first_verified_at).saturating_add(i128::from(AUTH_SKEW_MS))
                && r.elapsed_since_verify_ms >= 0
                && receipt_age_ms(r) <= i128::from(RECEIPT_MAX_AGE_MS)
        })
        .collect();
    if valid.iter().any(|r| r.version > version) {
        "needs-fetch"
    } else if valid
        .iter()
        .any(|r| r.version == version && r.state_hash == state_hash)
    {
        "fresh"
    } else {
        "auth-state-stale"
    }
}

// ── holder floor (§28.5) ─────────────────────────────────────────────────

/// `Ok("advance" | "same")` or `auth-state-fork` / `auth-state-rollback`.
///
/// # Errors
/// The refusal code.
pub fn holder_check(
    floor: Option<(u64, &str)>,
    offered: (u64, &str),
    accepted: &BTreeMap<u64, String>,
) -> Result<&'static str, &'static str> {
    let Some((fv, fh)) = floor.filter(|(fv, _)| offered.0 <= *fv) else {
        return Ok("advance");
    };
    if offered.0 == fv {
        return if offered.1 == fh {
            Ok("same")
        } else {
            Err("auth-state-fork")
        };
    }
    match accepted.get(&offered.0) {
        Some(k) if k != offered.1 => Err("auth-state-fork"),
        _ => Err("auth-state-rollback"),
    }
}

// ── the recovery cancel (§32.6) ──────────────────────────────────────────

/// `flagship/recovery-cancel/v1|<accountId>|<proposalHash>|<canceller>|<baseHash>|<issuedAt>` (§32.6).
#[must_use]
pub fn recovery_cancel_bytes(c: &Value) -> Vec<u8> {
    format!(
        "{TAG_RECOVERY_CANCEL}|{}|{}|{}|{}|{}",
        s(c, "accountId"),
        s(c, "proposalHash"),
        s(c, "canceller"),
        s(c, "baseHash"),
        n(c, "issuedAt")
    )
    .into_bytes()
}

/// Verifies a cancel (§32.6) against the proposal it names and the proposal's base state; with `head`, the retire
/// hop must verify after it and remove the recovered person's factor set. `gym` is passed to the retire hop's
/// parse and verify. Returns the cancel and the retired state.
///
/// # Errors
/// As `verifyRecoveryCancel` in authState.ts.
pub fn verify_recovery_cancel(
    base: &AuthState,
    proposal: &RecoveryProposal,
    cancel: &Value,
    head: Option<&AuthState>,
    now: u64,
    gym: bool,
) -> Result<(Value, Option<AuthState>), Refusal> {
    let signers = || no("auth-state-signers");
    let c = obj(Some(cancel))?;
    if c.get("v") != Some(&Value::from(1)) {
        return Err(unsupported(c.get("v")));
    }
    exact(
        c,
        &[
            "v",
            "accountId",
            "proposalHash",
            "canceller",
            "baseHash",
            "issuedAt",
            "sigs",
            "retireHop",
        ],
        &["rp3"],
    )?;
    check(
        is_lower_hex(c.get("accountId"), Some(16))
            && is_lower_hex(c.get("proposalHash"), Some(32))
            && is_lower_hex(c.get("canceller"), Some(16))
            && is_lower_hex(c.get("baseHash"), Some(32))
            && time(c.get("issuedAt"))
            && c.get("sigs")
                .and_then(Value::as_array)
                .is_some_and(|a| a.len() == 2),
    )?;
    if let Some(rp3) = c.get("rp3") {
        check(rp3_ok(rp3))?;
    }
    let sigs = list(cancel, "sigs");
    for x in sigs {
        parse_sig(x)?;
    }
    check(sorted(&sigs.iter().map(sig_sort_key).collect::<Vec<_>>()))?;
    let canceller = s(cancel, "canceller");
    if s(cancel, "accountId") != s(&base.body, "accountId")
        || s(cancel, "baseHash") != base.state_hash
        || s(cancel, "baseHash") != proposal.base_hash
    {
        return Err(no("auth-state-chain"));
    }
    if s(cancel, "proposalHash") != proposal.proposal_hash {
        return Err(no("recovery-not-pending"));
    }
    let q = person_in(&base.body, canceller)
        .filter(|q| s(q, "level") == "admin")
        .and_then(|q| q.get("recovery"))
        .ok_or_else(signers)?;
    let mut roles: Vec<&str> = sigs.iter().map(|x| s(x, "role")).collect();
    roles.sort_unstable();
    if roles != ["recovery-authority", "umk-proof"] {
        return Err(signers());
    }
    let bytes = recovery_cancel_bytes(cancel);
    for x in sigs {
        require_halves(x)?;
        let keys = if s(x, "role") == "recovery-authority" {
            if s(x, "person") != canceller {
                return Err(signers());
            }
            q
        } else {
            base.body.get("umkProofKey").unwrap_or(&Value::Null)
        };
        verify_sig(keys, TAG_RECOVERY_CANCEL, &bytes, x)?;
    }
    let retire_hop = c.get("retireHop").unwrap_or(&Value::Null);
    parse_hop(retire_hop, gym)?;
    check(
        retire_hop
            .get("body")
            .is_some_and(|b| s(b, "transition") == "recovery-retire"),
    )?;
    let rs = list(retire_hop, "sigs")
        .iter()
        .find(|x| s(x, "role") == "recovery-authority");
    if !rs.is_some_and(|x| s(x, "person") == canceller) {
        return Err(signers());
    }
    let retired = match head {
        None => None,
        Some(h) => {
            let r = verify_hop(Some(h), retire_hop, None, now, gym)?;
            let had =
                person_in(&h.body, &proposal.person).is_some_and(|p| p.get("recovery").is_some());
            let has =
                person_in(&r.body, &proposal.person).is_some_and(|p| p.get("recovery").is_some());
            if !had || has {
                return Err(no("auth-state-scope"));
            }
            Some(r)
        }
    };
    Ok((cancel.clone(), retired))
}

// ── recovery: pending, deadline, cancel, effect (§32.3 R2) ──────────────

#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryRecord {
    pub proposal_hash: String,
    pub person: String,
    pub base_version: u64,
    pub base_hash: String,
    pub hop: Value,
    /// `delta.issuedAt + recoveryDelaySec·1000`: one deadline from signed data at every holder.
    pub cancel_by: u64,
    /// When this holder first saw the proposal, on `trustedNow`.
    pub first_seen_at: u64,
    /// Box: the elapsed clock (§26.7.4) at first sight.
    pub first_seen_elapsed: Option<u64>,
    /// `pending`, `cancelled` or `effective`.
    pub state: String,
    /// The verified decision fields (see [`decision_fields`]).
    pub decision: Option<Value>,
}

/// Whose rule applies (§32.3): `.com` judges cancels by receipt time; a box follows `.com`'s verified decisions
/// and keeps its own wait on both clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryHolder {
    Com,
    Box,
}

#[derive(Clone, Debug)]
pub enum RecoveryEvent {
    /// A proposal verified with [`verify_proposal`]. `.com`: `grant` = P's factor grant checked; box: its elapsed clock.
    Proposal {
        proposal: RecoveryProposal,
        grant: bool,
        elapsed: Option<u64>,
    },
    /// A cancel verified with [`verify_recovery_cancel`]. `.com`: `grant`; box: the verified `cancelled` decision.
    Cancel {
        proposal_hash: String,
        issued_at: u64,
        grant: bool,
        decision: Option<Value>,
    },
    /// Any other hop from the head; `touches` = [`hop_touches_person`].
    Hop { touches: bool },
    /// Time passed. Box: its elapsed clock, the verified decision and whether receipts cover the effect.
    Tick {
        elapsed: Option<u64>,
        decision: Option<Value>,
        receipt_covers: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryStepResult {
    pub record: Option<RecoveryRecord>,
    /// The delta takes effect now.
    pub effect: bool,
    /// The cancel committed: the holder adopts the retire hop.
    pub retire: bool,
}

fn step(record: Option<RecoveryRecord>) -> RecoveryStepResult {
    RecoveryStepResult {
        record,
        effect: false,
        retire: false,
    }
}

/// §32.3 as a pure function (see `recoveryStep` in authState.ts).
///
/// # Errors
/// `recovery-pending`, `recovery-not-pending`, `recovery-effective`, `recovery-retired`, `recovery-late`,
/// `factors-required`, `auth-state-scope`, `auth-state-chain`, `not-yet-valid`, `expired`, `equivocation`.
pub fn recovery_step(
    record: Option<&RecoveryRecord>,
    head: &AuthState,
    event: &RecoveryEvent,
    now: u64,
    holder: RecoveryHolder,
) -> Result<RecoveryStepResult, &'static str> {
    let pending = record.filter(|r| r.state == "pending");
    let delay = n(&head.body, "recoveryDelaySec").saturating_mul(1000);
    let conflict = |d: Option<&Value>| match (d, record) {
        (Some(d), Some(r)) => r
            .decision
            .as_ref()
            .is_some_and(|rd| s(d, "proposalHash") == r.proposal_hash && !same(Some(d), Some(rd))),
        _ => false,
    };
    match event {
        RecoveryEvent::Proposal {
            proposal: p,
            grant,
            elapsed,
        } => {
            if let Some(r) = pending {
                return if r.proposal_hash == p.proposal_hash {
                    Ok(step(Some(r.clone())))
                } else {
                    Err("recovery-pending")
                };
            }
            let person = person_in(&head.body, &p.person)
                .filter(|x| s(x, "level") == "admin")
                .ok_or("auth-state-scope")?;
            if person.get("recovery").is_none() {
                return Err("recovery-retired");
            }
            if holder == RecoveryHolder::Com {
                if p.base_version != n(&head.body, "version") || p.base_hash != head.state_hash {
                    return Err("auth-state-chain");
                }
                let t = p.hop.get("body").map_or(0, |b| n(b, "issuedAt"));
                if t > now.saturating_add(AUTH_SKEW_MS) {
                    return Err("not-yet-valid");
                }
                if now.saturating_sub(t) > AUTH_SKEW_MS {
                    return Err("expired");
                }
                if !grant {
                    return Err("factors-required");
                }
            } else if p.base_version > n(&head.body, "version") {
                return Err("auth-state-chain");
            }
            Ok(step(Some(RecoveryRecord {
                proposal_hash: p.proposal_hash.clone(),
                person: p.person.clone(),
                base_version: p.base_version,
                base_hash: p.base_hash.clone(),
                hop: p.hop.clone(),
                cancel_by: p.cancel_by,
                first_seen_at: now,
                first_seen_elapsed: if holder == RecoveryHolder::Box {
                    *elapsed
                } else {
                    None
                },
                state: "pending".to_owned(),
                decision: None,
            })))
        }
        RecoveryEvent::Cancel {
            proposal_hash,
            issued_at,
            grant,
            decision,
        } => {
            if conflict(decision.as_ref()) {
                return Err("equivocation");
            }
            let r = match record {
                Some(r) if r.proposal_hash == *proposal_hash && r.state != "cancelled" => r,
                _ => return Err("recovery-not-pending"),
            };
            if r.state == "effective" {
                return Err("recovery-effective");
            }
            if holder == RecoveryHolder::Com {
                if now > r.cancel_by {
                    return Err("recovery-late");
                }
                if *issued_at >= r.cancel_by {
                    return Err("recovery-effective");
                }
                if !grant {
                    return Err("factors-required");
                }
                return Ok(RecoveryStepResult {
                    record: Some(RecoveryRecord {
                        state: "cancelled".to_owned(),
                        ..r.clone()
                    }),
                    effect: false,
                    retire: true,
                });
            }
            if *issued_at >= r.cancel_by {
                return Err("recovery-effective");
            }
            match decision {
                Some(d)
                    if s(d, "proposalHash") == r.proposal_hash
                        && s(d, "outcome") == "cancelled" =>
                {
                    Ok(RecoveryStepResult {
                        record: Some(RecoveryRecord {
                            state: "cancelled".to_owned(),
                            decision: Some(d.clone()),
                            ..r.clone()
                        }),
                        effect: false,
                        retire: true,
                    })
                }
                _ => Ok(step(Some(r.clone()))),
            }
        }
        RecoveryEvent::Hop { touches } => {
            if pending.is_some() && *touches {
                return Err("recovery-pending");
            }
            Ok(step(record.cloned()))
        }
        RecoveryEvent::Tick {
            elapsed,
            decision,
            receipt_covers,
        } => {
            if conflict(decision.as_ref()) {
                return Err("equivocation");
            }
            let Some(p) = pending else {
                return Ok(step(record.cloned()));
            };
            if holder == RecoveryHolder::Com {
                return Ok(if now > p.cancel_by {
                    RecoveryStepResult {
                        record: Some(RecoveryRecord {
                            state: "effective".to_owned(),
                            ..p.clone()
                        }),
                        effect: true,
                        retire: false,
                    }
                } else {
                    step(record.cloned())
                });
            }
            let Some(d) = decision.as_ref().filter(|d| {
                s(d, "proposalHash") == p.proposal_hash && s(d, "outcome") == "effective"
            }) else {
                return Ok(step(record.cloned()));
            };
            let waited = now >= p.first_seen_at.saturating_add(delay)
                && matches!((p.first_seen_elapsed, elapsed), (Some(f), Some(e)) if *e >= f.saturating_add(delay));
            let with_decision = RecoveryRecord {
                decision: Some(d.clone()),
                ..p.clone()
            };
            if !waited || !receipt_covers {
                return Ok(step(Some(with_decision)));
            }
            Ok(RecoveryStepResult {
                record: Some(RecoveryRecord {
                    state: "effective".to_owned(),
                    ..with_decision
                }),
                effect: true,
                retire: false,
            })
        }
    }
}

// ── /boot unlock projection (§30.3) ──────────────────────────────────────

/// The projection body keyd writes for `server_id` from the effective head (§30.3 R2): one row per credential and
/// unlock-capable permission with the credential's `expiresAt`, sorted by (id, perm); the server's `unlockMode`;
/// every admin person's recovery authority. Credentials expired at `issued_at` are left out.
///
/// # Errors
/// `wrong-server` when the server is not in the head.
pub fn unlock_projection(
    head: &AuthState,
    server_id: &str,
    share_gen: u64,
    share_id: &str,
    issued_at: u64,
) -> Result<Value, &'static str> {
    let server = list(&head.body, "servers")
        .iter()
        .find(|x| s(x, "serverId") == server_id)
        .ok_or("wrong-server")?;
    let unlock_this = format!("unlock:{server_id}");
    let lease_this = format!("lease:{server_id}");
    let mut rows: Vec<(String, &'static str, Value)> = Vec::new();
    for c in list(&head.body, "credentials") {
        if !active(c, issued_at) {
            continue;
        }
        let Some(rec) = head.records.get(s(c, "recordHash")) else {
            continue;
        };
        let mut kinds = BTreeSet::new();
        for p in perms(c) {
            if p == "unlock:*" || p == unlock_this {
                kinds.insert("unlock");
            } else if p == "restore-unlock" {
                kinds.insert("restore-unlock");
            } else if p == lease_this {
                kinds.insert("lease");
            }
        }
        for perm in kinds {
            let mut row = serde_json::json!({ "id": s(c, "id"), "edPub": s(rec, "edPub"), "mldsaPub": s(rec, "mldsaPub"), "perm": perm });
            if let Some(e) = c.get("expiresAt")
                && let Some(o) = row.as_object_mut()
            {
                o.insert("expiresAt".into(), e.clone());
            }
            rows.push((s(c, "id").to_owned(), perm, row));
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(b.1)));
    Ok(serde_json::json!({
        "v": 1,
        "accountId": s(&head.body, "accountId"),
        "serverId": server_id,
        "version": n(&head.body, "version"),
        "stateHash": head.state_hash,
        "shareGen": share_gen,
        "shareId": share_id,
        "issuedAt": issued_at,
        "unlockMode": s(server, "unlockMode"),
        "unlockers": rows.into_iter().map(|r| r.2).collect::<Vec<_>>(),
        "recoveryAuthorities": recovery_authorities(&head.body),
    }))
}

/// §30.3 R2 "Expiry at boot": the rows still usable at `boot_now` (a row with `expiresAt ≤ boot_now` is absent).
#[must_use]
pub fn active_unlockers(body: &Value, boot_now: u64) -> Vec<Value> {
    list(body, "unlockers")
        .iter()
        .filter(|u| {
            u.get("expiresAt")
                .and_then(Value::as_u64)
                .is_none_or(|e| e > boot_now)
        })
        .cloned()
        .collect()
}

/// The premount's check of `/boot/flagship-unlock-authority`: version, encoding, the STK hybrid
/// signature, then the floor. Expiry at boot is [`active_unlockers`].
///
/// # Errors
/// `unsupported-version`, `bad-encoding`, `bad-signature`, `unlock-below-floor`.
pub fn verify_unlock_projection(
    file: &Value,
    stk_pub: &[u8],
    floor: u64,
) -> Result<Value, Refusal> {
    let f = obj(Some(file))?;
    let bo = obj(f.get("body"))?;
    let b = f.get("body").unwrap_or(&Value::Null);
    if bo.get("v") != Some(&Value::from(1)) {
        return Err(unsupported(bo.get("v")));
    }
    exact(f, &["body", "sig"], &[])?;
    exact(
        bo,
        &[
            "v",
            "accountId",
            "serverId",
            "version",
            "stateHash",
            "shareGen",
            "shareId",
            "issuedAt",
            "unlockMode",
            "unlockers",
            "recoveryAuthorities",
        ],
        &[],
    )?;
    check(
        is_lower_hex(bo.get("accountId"), Some(16))
            && is_lower_hex(bo.get("serverId"), Some(32))
            && pos(bo.get("version"))
            && is_lower_hex(bo.get("stateHash"), Some(32))
            && pos(bo.get("shareGen"))
            && is_lower_hex(bo.get("shareId"), Some(16))
            && time(bo.get("issuedAt"))
            && bo.get("unlockers").is_some_and(Value::is_array)
            && ["approve", "lease"].contains(&s(b, "unlockMode"))
            && bo.get("recoveryAuthorities").is_some_and(Value::is_array),
    )?;
    let mut persons = Vec::new();
    for a in list(b, "recoveryAuthorities") {
        let o = parse_signer_key(Some(a), &["person"])?;
        check(is_lower_hex(o.get("person"), Some(16)))?;
        persons.push(s(a, "person").to_owned());
    }
    check(sorted(&persons))?;
    let mut keys = Vec::new();
    for r in list(b, "unlockers") {
        let ro = obj(Some(r))?;
        exact(ro, &["id", "edPub", "mldsaPub", "perm"], &["expiresAt"])?;
        check(
            is_lower_hex(ro.get("id"), Some(32))
                && is_lower_hex(ro.get("edPub"), Some(32))
                && is_lower_hex(ro.get("mldsaPub"), Some(1952))
                && ["lease", "restore-unlock", "unlock"].contains(&s(r, "perm"))
                && ro.get("expiresAt").is_none_or(|e| time(Some(e))),
        )?;
        check(record_id(r) == s(r, "id"))?;
        keys.push(format!("{}\u{0}{}", s(r, "id"), s(r, "perm")));
    }
    check(sorted(&keys))?;
    if !is_lower_hex(f.get("sig"), Some(3373)) {
        return Err(no("bad-signature"));
    }
    let vk = HybridVerifyingKey::from_bytes(stk_pub).map_err(|_| no("bad-signature"))?;
    vk.verify(
        TAG_UNLOCK_AUTHORITY,
        canonical_json(b)?.as_bytes(),
        &unhex(s(file, "sig")),
    )
    .map_err(|_| no("bad-signature"))?;
    if n(b, "version") < floor {
        return Err(no("unlock-below-floor"));
    }
    Ok(b.clone())
}
