//! `flagship/auth-state/v1`, verify-only (keyd and the boot client): hops in the
//! order of pq-suites.md §28.3, checkpoints and the 24-hour rule (§28.7), the
//! holder's floor rule (§28.5), the recovery-replace machine (§32.3) and the
//! `/boot` unlock projection keyd writes from the head (§30.3). Port of
//! `packages/protocol/src/authState.ts`; vectors `test-vectors/auth-state/`.
//! Clean cutover (§26.1): one version; any other is `unsupported-version`.
//!
//! Works on parsed JSON (`serde_json::Value`); canonical bytes are produced
//! here (keys sorted by UTF-16 code unit), never by serde's map order.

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
pub const TAG_AUTH_CHECKPOINT: &str = "flagship/auth-checkpoint/v1";
pub const TAG_UNLOCK_AUTHORITY: &str = "flagship/unlock-authority/v1";
pub const AUTH_SKEW_MS: u64 = 300_000;
pub const CHECKPOINT_MAX_AGE_MS: u64 = 86_400_000;
pub const RECOVERY_DELAY_SEC: u64 = 259_200;
/// §32.3 (O-12): a retry within 30 days of a cancel waits 7 days and cannot be cancelled.
pub const RECOVERY_RETRY_DELAY_MS: u64 = 604_800_000;
pub const RECOVERY_RETRY_WINDOW_MS: u64 = 2_592_000_000;
const COMMAND_WINDOW_R: u64 = 600_000;
const ADMIN_KINDS: [&str; 2] = ["phone", "key-surface"];
/// §26.8 caps (`bad-encoding` above them).
pub const CAP_CREDENTIALS: usize = 128;
pub const CAP_SERVERS: usize = 64;
pub const CAP_PERMISSIONS: usize = 64;
pub const CAP_RECORDS: usize = 16;
pub const CAP_SIGS: usize = 3;
pub const CAP_BODY_BYTES: usize = 256 * 1024;
const SUITE_TAG: &str = "flagship/hybrid-sig/ed25519-mldsa65/v1";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const TRANSITIONS: [&str; 4] = ["genesis", "change", "recovery-replace", "umk-rotate"];
const ROLES: [&str; 4] = [
    "credential",
    "recovery-authority",
    "umk-proof",
    "umk-proof-new",
];
const KINDS: [&str; 5] = ["phone", "watch", "browser", "key-surface", "share"];
const CUSTODY: [&str; 3] = ["software", "hardware-wrapped", "hardware"];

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

/// An accepted state: its body, hash and the records its credentials name.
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

/// §27.2 steps 1, 3-5 for a credential's two keys (hex): `Ok(())` or the code.
///
/// # Errors
/// `signature-missing`, `bad-signature`, `mixed-credential`.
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
    const FIXED: [&str; 7] = [
        "admin",
        "order:lifecycle",
        "order:apps",
        "order:members",
        "order:debug",
        "restore-unlock",
        "wallet",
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

/// The unexpired credential entry `cred` of `body`.
#[must_use]
pub fn credential_in<'a>(body: &'a Value, cred: &str, now: u64) -> Option<&'a Value> {
    body.get("credentials")?
        .as_array()?
        .iter()
        .find(|c| s(c, "id") == cred && active(c, now))
}

fn perms(c: &Value) -> Vec<&str> {
    c.get("permissions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

// ── parsing ──────────────────────────────────────────────────────────────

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
fn check(ok: bool) -> Result<(), Refusal> {
    if ok { Ok(()) } else { Err(no("bad-encoding")) }
}

fn parse_signer_key(v: Option<&Value>) -> Result<(), Refusal> {
    let o = obj(v)?;
    exact(o, &["id", "edPub", "mldsaPub"], &[])?;
    check(
        is_lower_hex(o.get("id"), Some(32))
            && is_lower_hex(o.get("edPub"), Some(32))
            && is_lower_hex(o.get("mldsaPub"), Some(1952)),
    )?;
    let k = v.unwrap_or(&Value::Null);
    check(credential_id(&unhex(s(k, "edPub")), &unhex(s(k, "mldsaPub"))) == s(k, "id"))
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

fn parse_body(b: &Value, gym: bool) -> Result<(), Refusal> {
    let o = obj(Some(b))?;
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
            "recoveryAuthority",
            "recoveryDelaySec",
            "servers",
            "credentials",
        ],
        &["policy"],
    )?;
    check(
        is_lower_hex(o.get("accountId"), Some(16))
            && pos(o.get("version"))
            && is_lower_hex(o.get("prevHash"), Some(32))
            && time(o.get("issuedAt"))
            && pos(o.get("umkEpoch")),
    )?;
    parse_signer_key(o.get("umkProofKey"))?;
    parse_signer_key(o.get("recoveryAuthority"))?;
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
    let servers = o
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))?;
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
    check(sorted(
        &servers
            .iter()
            .map(|x| s(x, "serverId").to_owned())
            .collect::<Vec<_>>(),
    ))?;
    let creds = o
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))?;
    check(creds.len() <= CAP_CREDENTIALS)?;
    for e in creds {
        let m = obj(Some(e))?;
        if !KINDS.contains(&s(e, "kind")) {
            return Err(unsupported(m.get("kind")));
        }
        let share = s(e, "kind") == "share";
        let req: &[&str] = if share {
            &[
                "id",
                "kind",
                "recordHash",
                "custody",
                "permissions",
                "servers",
            ]
        } else {
            &["id", "kind", "recordHash", "custody", "permissions"]
        };
        exact(m, req, &["label", "expiresAt"])?;
        if share {
            let sv = m
                .get("servers")
                .and_then(Value::as_array)
                .ok_or_else(|| no("bad-encoding"))?;
            check(
                !sv.is_empty()
                    && sv.iter().all(|x| is_lower_hex(Some(x), Some(32)))
                    && sorted(
                        &sv.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>(),
                    ),
            )?;
        }
        check(
            is_lower_hex(m.get("id"), Some(32))
                && is_lower_hex(m.get("recordHash"), Some(32))
                && CUSTODY.contains(&s(e, "custody")),
        )?;
        let ps = m
            .get("permissions")
            .and_then(Value::as_array)
            .ok_or_else(|| no("bad-encoding"))?;
        check(
            !ps.is_empty()
                && ps.len() <= CAP_PERMISSIONS
                && ps
                    .iter()
                    .all(|p| p.as_str().and_then(parse_permission).is_some()),
        )?;
        check(sorted(
            &ps.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ))?;
        if let Some(l) = m.get("label") {
            check(is_lower_hex(Some(l), None) && l.as_str().is_some_and(|x| x.len() >= 56))?;
        }
        if let Some(x) = m.get("expiresAt") {
            check(time(Some(x)))?;
        }
    }
    check(sorted(
        &creds
            .iter()
            .map(|x| s(x, "id").to_owned())
            .collect::<Vec<_>>(),
    ))?;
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
    Ok(())
}

fn parse_sig(v: &Value) -> Result<(), Refusal> {
    let o = obj(Some(v))?;
    let role = s(v, "role");
    check(ROLES.contains(&role))?;
    if role == "credential" {
        exact(o, &["role", "cred"], &["ed", "mldsa"])?;
        check(is_lower_hex(o.get("cred"), Some(32)))?;
    } else {
        exact(o, &["role"], &["ed", "mldsa"])?;
    }
    for k in ["ed", "mldsa"] {
        if let Some(x) = o.get(k) {
            check(is_hex_digits(Some(x)))?;
        }
    }
    Ok(())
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

fn sig_key_ok(ed: &str, ml: &str) -> bool {
    let mut pk = unhex(ed);
    pk.extend_from_slice(&unhex(ml));
    HybridVerifyingKey::from_bytes(&pk).is_ok()
}

/// Parses a hop (§28.2): versions first, then every encoding rule.
///
/// # Errors
/// `unsupported-version` or `bad-encoding`.
pub fn parse_hop(h: &Value, gym: bool) -> Result<(), Refusal> {
    let o = obj(Some(h))?;
    let body = o.get("body").ok_or_else(|| no("bad-encoding"))?;
    parse_body(body, gym)?;
    exact(o, &["body", "sigs", "records"], &["rp3"])?;
    if let Some(rp3) = o.get("rp3") {
        let ok = s(body, "transition") == "recovery-replace"
            && rp3.as_str().is_some_and(|t| {
                let parts: Vec<&str> = t.split('.').collect();
                matches!(parts.as_slice(), ["rp3", e, m] if !e.is_empty() && e.len() <= 16 && e.bytes().all(|c| c.is_ascii_digit()) && m.len() == 64 && m.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
            });
        check(ok)?;
    }
    let sigs = o
        .get("sigs")
        .and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))?;
    let records = o
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))?;
    check(sigs.len() <= CAP_SIGS && records.len() <= CAP_RECORDS)?;
    for x in sigs {
        parse_sig(x)?;
    }
    check(sorted(
        &sigs
            .iter()
            .map(|x| format!("{}\u{0}{}", s(x, "role"), s(x, "cred")))
            .collect::<Vec<_>>(),
    ))?;
    for r in records {
        parse_record(r)?;
    }
    check(sorted(&records.iter().map(record_id).collect::<Vec<_>>()))
}

fn required_roles(t: &str) -> Vec<&'static str> {
    match t {
        "genesis" => vec!["credential", "recovery-authority"],
        "change" => vec!["credential"],
        "recovery-replace" => vec!["recovery-authority", "umk-proof"],
        _ => vec!["credential", "umk-proof", "umk-proof-new"],
    }
}

fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    canonical_json(a.unwrap_or(&Value::Null)).ok() == canonical_json(b.unwrap_or(&Value::Null)).ok()
}

/// Verifies `hop` after `prev` (None for a genesis) in the order of §28.3.
/// `records` is the verifier's record store (`prev.records` when None).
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
    parse_hop(hop, gym)?;
    let empty = BTreeMap::new();
    let store = records.or(prev.map(|p| &p.records)).unwrap_or(&empty);
    let body = hop.get("body").unwrap_or(&Value::Null);
    let hop_records: BTreeMap<String, &Value> = hop
        .get("records")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|r| (record_id(r), r)).collect())
        .unwrap_or_default();
    let creds = body
        .get("credentials")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // §26.8 deterministic delivery: exactly the records the body names that no entry of S_prev names.
    let carried: BTreeSet<&str> = prev
        .and_then(|p| p.body.get("credentials"))
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|c| s(c, "recordHash")).collect())
        .unwrap_or_default();
    let mut used = BTreeSet::new();
    let mut merged: BTreeMap<String, Value> = BTreeMap::new();
    for c in &creds {
        let rh = s(c, "recordHash");
        let rec = if carried.contains(rh) {
            let r = store.get(rh).ok_or_else(|| no("bad-encoding"))?;
            check(record_id(r) == s(c, "id"))?;
            r.clone()
        } else {
            let r = hop_records
                .get(s(c, "id"))
                .ok_or_else(|| no("bad-encoding"))?;
            check(record_hash(r)? == rh)?;
            used.insert(s(c, "id").to_owned());
            (*r).clone()
        };
        check(s(&rec, "kind") == s(c, "kind") && s(&rec, "custody") == s(c, "custody"))?;
        merged.insert(rh.to_owned(), rec);
    }
    check(used.len() == hop_records.len())?;
    let bad_key = || no("bad-public-key");
    for k in ["umkProofKey", "recoveryAuthority"] {
        let kv = body.get(k).unwrap_or(&Value::Null);
        if !sig_key_ok(s(kv, "edPub"), s(kv, "mldsaPub")) {
            return Err(bad_key());
        }
    }
    for sv in body
        .get("servers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        if !sig_key_ok(s(sv, "stkEd"), s(sv, "stkMldsa")) {
            return Err(bad_key());
        }
    }
    let abr = body.get("accountBackupRecipient").unwrap_or(&Value::Null);
    HybridSealPublicKey::from_bytes(&unhex(s(abr, "xwingPub"))).map_err(|_| bad_key())?;
    for id in &used {
        let r = hop_records
            .get(id.as_str())
            .copied()
            .unwrap_or(&Value::Null);
        if !sig_key_ok(s(r, "edPub"), s(r, "mldsaPub")) {
            return Err(bad_key());
        }
        HybridSealPublicKey::from_bytes(&unhex(s(r, "kemUnlockPub"))).map_err(|_| bad_key())?;
        if r.get("kemBackupPub").is_some() {
            HybridSealPublicKey::from_bytes(&unhex(s(r, "kemBackupPub"))).map_err(|_| bad_key())?;
        }
        crate::credential::parse_record(r).map_err(|_| bad_key())?;
    }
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
    if n(body, "issuedAt") > now.saturating_add(AUTH_SKEW_MS) {
        return Err(no("not-yet-valid"));
    }
    let sigs = hop
        .get("sigs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut want = required_roles(transition);
    want.sort_unstable();
    let mut got: Vec<&str> = sigs.iter().map(|x| s(x, "role")).collect();
    got.sort_unstable();
    if want != got {
        return Err(no("auth-state-signers"));
    }
    let payload = canonical_json(body)?;
    let genesis = transition == "genesis";
    let key_state = if genesis {
        body
    } else {
        prev.map_or(body, |p| &p.body)
    };
    let key_records = if genesis {
        &merged
    } else {
        prev.map_or(&merged, |p| &p.records)
    };
    for x in &sigs {
        if s(x, "ed").is_empty() || s(x, "mldsa").is_empty() {
            return Err(no("signature-missing"));
        }
        let role = s(x, "role");
        let (keys, entry): (&Value, Option<&Value>) = match role {
            "credential" => {
                // §28.11 historical validation: unexpired at the hop's own issuedAt.
                let e = credential_in(key_state, s(x, "cred"), n(body, "issuedAt"))
                    .ok_or_else(|| no("signer-unknown"))?;
                let r = key_records
                    .get(s(e, "recordHash"))
                    .ok_or_else(|| no("signer-unknown"))?;
                (r, Some(e))
            }
            "recovery-authority" => (
                key_state.get("recoveryAuthority").unwrap_or(&Value::Null),
                None,
            ),
            "umk-proof" => (
                prev.map_or(&Value::Null, |p| {
                    p.body.get("umkProofKey").unwrap_or(&Value::Null)
                }),
                None,
            ),
            _ => (body.get("umkProofKey").unwrap_or(&Value::Null), None),
        };
        verify_credential_signature(
            s(keys, "edPub"),
            s(keys, "mldsaPub"),
            TAG_AUTH_STATE,
            payload.as_bytes(),
            x,
        )
        .map_err(no)?;
        if entry.is_some_and(|e| !perms(e).contains(&"admin")) {
            return Err(no("auth-state-signers"));
        }
    }
    check_scope(prev.map(|p| &p.body), body)?;
    if !creds
        .iter()
        .any(|c| active(c, n(body, "issuedAt")) && perms(c).contains(&"admin"))
    {
        return Err(no("no-admin-left"));
    }
    let min = body
        .get("policy")
        .and_then(|p| p.get("minCustody"))
        .and_then(Value::as_object);
    if let Some(min) = min {
        for c in &creds {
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

fn check_scope(prev: Option<&Value>, b: &Value) -> Result<(), Refusal> {
    let scope = || no("auth-state-scope");
    let ids: BTreeSet<&str> = b
        .get("servers")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|x| s(x, "serverId")).collect())
        .unwrap_or_default();
    for c in b
        .get("credentials")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        let kind = s(c, "kind");
        let share_servers: Vec<&str> = c
            .get("servers")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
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
            if bad
                || (name == "admin" && !ADMIN_KINDS.contains(&kind))
                || (name == "wallet" && (kind == "watch" || kind == "share"))
            {
                return Err(scope());
            }
        }
        if share_servers.iter().any(|x| !ids.contains(x)) {
            return Err(scope());
        }
    }
    let Some(p) = prev else {
        return if n(b, "umkEpoch") == 1 {
            Ok(())
        } else {
            Err(scope())
        };
    };
    let keep = |fields: &[&str]| fields.iter().all(|f| same(p.get(*f), b.get(*f)));
    let id = |v: &Value, k: &str, f: &str| v.get(k).map(|x| s(x, f).to_owned()).unwrap_or_default();
    let ok = match s(b, "transition") {
        "change" => keep(&[
            "umkEpoch",
            "umkProofKey",
            "accountBackupRecipient",
            "recoveryDelaySec",
        ]),
        "recovery-replace" => {
            keep(&[
                "umkEpoch",
                "umkProofKey",
                "accountBackupRecipient",
                "servers",
                "policy",
                "recoveryDelaySec",
            ]) && id(b, "recoveryAuthority", "id") != id(p, "recoveryAuthority", "id")
        }
        _ => {
            keep(&["servers", "policy", "recoveryDelaySec"])
                && Some(n(b, "umkEpoch")) == n(p, "umkEpoch").checked_add(1)
                && id(b, "umkProofKey", "id") != id(p, "umkProofKey", "id")
                && id(b, "accountBackupRecipient", "keyId")
                    != id(p, "accountBackupRecipient", "keyId")
                && id(b, "recoveryAuthority", "id") != id(p, "recoveryAuthority", "id")
        }
    };
    if ok { Ok(()) } else { Err(scope()) }
}

// ── checkpoints (§28.7): interim until P02R/P46 (R2 deletes them), signed by an admin credential's own pair ──

/// One checkpoint against the head: "ok", "needs-fetch" or a refusal code
/// (order as `verifyCheckpoint` in authState.ts).
#[must_use]
pub fn verify_checkpoint(head: &AuthState, c: &Value, now: u64) -> &'static str {
    let Some(o) = c.as_object() else {
        return "bad-encoding";
    };
    if o.get("v") != Some(&Value::from(1)) {
        return "unsupported-version";
    }
    let shape = exact(
        o,
        &["v", "accountId", "version", "stateHash", "issuedAt", "sig"],
        &[],
    )
    .and_then(|()| {
        check(
            is_lower_hex(o.get("accountId"), Some(16))
                && pos(o.get("version"))
                && is_lower_hex(o.get("stateHash"), Some(32))
                && time(o.get("issuedAt")),
        )?;
        let sg = obj(o.get("sig"))?;
        check(sg.get("role").and_then(Value::as_str) == Some("credential"))?;
        exact(sg, &["role", "cred"], &["ed", "mldsa"])?;
        check(is_lower_hex(sg.get("cred"), Some(32)))?;
        for k in ["ed", "mldsa"] {
            if let Some(x) = sg.get(k) {
                check(is_hex_digits(Some(x)))?;
            }
        }
        Ok(())
    });
    if let Err(r) = shape {
        return r.code;
    }
    let issued = n(c, "issuedAt");
    let version = n(c, "version");
    let head_version = n(&head.body, "version");
    if s(c, "accountId") != s(&head.body, "accountId") {
        return "bad-encoding";
    }
    if issued > now.saturating_add(AUTH_SKEW_MS) {
        return "not-yet-valid";
    }
    if now.saturating_sub(issued) > CHECKPOINT_MAX_AGE_MS || version < head_version {
        return "auth-state-stale";
    }
    if version > head_version {
        return "needs-fetch";
    }
    if s(c, "stateHash") != head.state_hash {
        return "auth-state-fork";
    }
    let sg = c.get("sig").unwrap_or(&Value::Null);
    if s(sg, "ed").is_empty() || s(sg, "mldsa").is_empty() {
        return "signature-missing";
    }
    let Some(entry) = credential_in(&head.body, s(sg, "cred"), now) else {
        return "signer-unknown";
    };
    let Some(rec) = head.records.get(s(entry, "recordHash")) else {
        return "signer-unknown";
    };
    let bytes = format!(
        "{TAG_AUTH_CHECKPOINT}|{}|{version}|{}|{issued}",
        s(c, "accountId"),
        s(c, "stateHash")
    );
    if let Err(code) = verify_credential_signature(
        s(rec, "edPub"),
        s(rec, "mldsaPub"),
        TAG_AUTH_CHECKPOINT,
        bytes.as_bytes(),
        sg,
    ) {
        return code;
    }
    if perms(entry).contains(&"admin") {
        "ok"
    } else {
        "permission-denied"
    }
}

/// `freshnessDetail`: "fresh", "needs-fetch", or the first checkpoint's refusal
/// (`auth-state-stale` when none was offered). `command` = an already verified
/// command's `(signer, issuedAt)`.
#[must_use]
pub fn freshness_detail(
    head: &AuthState,
    checkpoints: &[Value],
    now: u64,
    command: Option<(&str, u64)>,
) -> &'static str {
    let results: Vec<&'static str> = checkpoints
        .iter()
        .map(|c| verify_checkpoint(head, c, now))
        .collect();
    if results.contains(&"needs-fetch") {
        return "needs-fetch";
    }
    if results.contains(&"ok") {
        return "fresh";
    }
    if let Some((signer, issued)) = command
        && credential_in(&head.body, signer, now).is_some_and(|e| perms(e).contains(&"admin"))
        && issued <= now.saturating_add(AUTH_SKEW_MS)
        && now.saturating_sub(issued) <= CHECKPOINT_MAX_AGE_MS
    {
        return "fresh";
    }
    results.first().copied().unwrap_or("auth-state-stale")
}

/// §28.7's three-valued rule.
#[must_use]
pub fn freshness(
    head: &AuthState,
    checkpoints: &[Value],
    now: u64,
    command: Option<(&str, u64)>,
) -> &'static str {
    match freshness_detail(head, checkpoints, now, command) {
        d @ ("fresh" | "needs-fetch") => d,
        _ => "auth-state-stale",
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

// ── recovery (§32.3) ─────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecord {
    pub proposal_hash: String,
    pub base_version: u64,
    pub base_hash: String,
    pub hop: Value,
    pub first_seen_at: u64,
    /// `hop.body.issuedAt + delay`: a cancel must be signed before it (the same at every holder).
    pub cancel_by: u64,
    pub effect_at: u64,
    /// A retry within 30 days of a cancel: 7-day delay, cannot be cancelled, freezes the state (O-12).
    pub retry: bool,
    pub state: String,
    /// The accepted cancel command's `issuedAt`.
    pub cancelled_at: Option<u64>,
}

/// Whose rule applies (§32.3): `.com` decides cancels; a box also waits its own full delay and for `.com`'s head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryHolder {
    Com,
    Box,
}

#[derive(Clone, Debug)]
pub enum RecoveryEvent {
    /// A `recovery-replace` hop the caller verified against the head.
    Proposal(Value),
    /// A `recovery.cancel` command verified by `.com`'s gate; `qualified` = [`can_cancel_recovery_in`].
    Cancel {
        proposal_hash: String,
        issued_at: u64,
        qualified: bool,
    },
    /// A `change` / `umk-rotate` hop from the head; `qualified` = its signer passes [`can_cancel_recovery_in`].
    Hop { qualified: bool },
    /// Time passed. Box: `com_head` = `.com` serves the proposal as its head.
    Tick { com_head: bool },
}

/// Interim until P02R (R2 deletes `uv` and makes cancels factor-proved): the entry holds `admin` and its custody is
/// `hardware-wrapped` or `hardware`. `_record` is kept so callers keep their shape.
#[must_use]
pub fn can_cancel_recovery(entry: &Value, _record: Option<&Value>) -> bool {
    perms(entry).contains(&"admin")
        && ["hardware-wrapped", "hardware"].contains(&s(entry, "custody"))
}

/// [`can_cancel_recovery`] for the unexpired credential `cred` of `head`.
#[must_use]
pub fn can_cancel_recovery_in(head: &AuthState, cred: &str, now: u64) -> bool {
    credential_in(&head.body, cred, now)
        .is_some_and(|e| can_cancel_recovery(e, head.records.get(s(e, "recordHash"))))
}

/// §32.3 as a pure function: the new record and whether the proposal takes effect now.
///
/// # Errors
/// `recovery-pending`, `recovery-not-pending`, `recovery-effective`, `recovery-not-cancellable`,
/// `permission-denied`, `auth-state-chain`, `not-yet-valid`, `expired`, `bad-encoding`.
pub fn recovery_step(
    record: Option<&RecoveryRecord>,
    head: &AuthState,
    event: &RecoveryEvent,
    now: u64,
    holder: RecoveryHolder,
) -> Result<(Option<RecoveryRecord>, bool), &'static str> {
    let pending = record.filter(|r| r.state == "pending");
    match event {
        RecoveryEvent::Proposal(hop) => {
            let body = hop.get("body").unwrap_or(&Value::Null);
            if s(body, "transition") != "recovery-replace" {
                return Err("bad-encoding");
            }
            let ph = state_hash(body).map_err(|r| r.code)?;
            if let Some(p) = pending {
                return if p.proposal_hash == ph {
                    Ok((Some(p.clone()), false))
                } else {
                    Err("recovery-pending")
                };
            }
            let hv = n(&head.body, "version");
            if Some(n(body, "version")) != hv.checked_add(1)
                || s(body, "prevHash") != head.state_hash
            {
                return Err("auth-state-chain");
            }
            let issued = n(body, "issuedAt");
            if holder == RecoveryHolder::Com {
                if issued > now.saturating_add(AUTH_SKEW_MS) {
                    return Err("not-yet-valid");
                }
                if now.saturating_sub(issued) > AUTH_SKEW_MS {
                    return Err("expired");
                }
            }
            let retry = record.is_some_and(|r| {
                r.state == "cancelled"
                    && r.cancelled_at
                        .is_some_and(|c| issued < c.saturating_add(RECOVERY_RETRY_WINDOW_MS))
            });
            let delay = if retry {
                RECOVERY_RETRY_DELAY_MS
            } else {
                n(&head.body, "recoveryDelaySec").saturating_mul(1000)
            };
            let cancel_by = issued.saturating_add(delay);
            let com_effect = cancel_by
                .saturating_add(COMMAND_WINDOW_R)
                .saturating_add(AUTH_SKEW_MS);
            let effect_at = if holder == RecoveryHolder::Com {
                com_effect
            } else {
                now.saturating_add(delay).max(com_effect)
            };
            Ok((
                Some(RecoveryRecord {
                    proposal_hash: ph,
                    base_version: hv,
                    base_hash: head.state_hash.clone(),
                    hop: hop.clone(),
                    first_seen_at: now,
                    cancel_by,
                    effect_at,
                    retry,
                    state: "pending".to_owned(),
                    cancelled_at: None,
                }),
                false,
            ))
        }
        RecoveryEvent::Cancel {
            proposal_hash,
            issued_at,
            qualified,
        } => {
            if !qualified {
                return Err("permission-denied");
            }
            let r = match record {
                Some(r) if r.proposal_hash == *proposal_hash => r,
                _ => return Err("recovery-not-pending"),
            };
            if r.state == "effective" {
                return Err("recovery-effective");
            }
            if r.state != "pending" {
                return Err("recovery-not-pending");
            }
            if *issued_at >= r.cancel_by {
                return Err("recovery-effective");
            }
            if r.retry {
                return Err("recovery-not-cancellable");
            }
            Ok((
                Some(RecoveryRecord {
                    state: "cancelled".to_owned(),
                    cancelled_at: Some(*issued_at),
                    ..r.clone()
                }),
                false,
            ))
        }
        RecoveryEvent::Hop { qualified } => match pending {
            None => Ok((record.cloned(), false)),
            Some(p) if p.retry || !qualified => Err("recovery-pending"),
            Some(p) => Ok((
                Some(RecoveryRecord {
                    state: "void".to_owned(),
                    ..p.clone()
                }),
                false,
            )),
        },
        RecoveryEvent::Tick { com_head } => match pending {
            Some(p) if now >= p.effect_at && (holder == RecoveryHolder::Com || *com_head) => Ok((
                Some(RecoveryRecord {
                    state: "effective".to_owned(),
                    ..p.clone()
                }),
                true,
            )),
            _ => Ok((record.cloned(), false)),
        },
    }
}

// ── /boot unlock projection (§30.3) ──────────────────────────────────────

/// The projection body keyd writes for `server_id` from the head.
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
    let servers = head
        .body
        .get("servers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if !servers.iter().any(|x| s(x, "serverId") == server_id) {
        return Err("wrong-server");
    }
    let unlock_this = format!("unlock:{server_id}");
    let lease_this = format!("lease:{server_id}");
    let mut rows: Vec<(String, &'static str, Value)> = Vec::new();
    for c in head
        .body
        .get("credentials")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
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
            let row = serde_json::json!({ "id": s(c, "id"), "edPub": s(rec, "edPub"), "mldsaPub": s(rec, "mldsaPub"), "perm": perm });
            rows.push((s(c, "id").to_owned(), perm, row));
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(b.1)));
    let ra = head.body.get("recoveryAuthority").unwrap_or(&Value::Null);
    Ok(serde_json::json!({
        "v": 1,
        "accountId": s(&head.body, "accountId"),
        "serverId": server_id,
        "version": n(&head.body, "version"),
        "stateHash": head.state_hash,
        "shareGen": share_gen,
        "shareId": share_id,
        "issuedAt": issued_at,
        "unlockers": rows.into_iter().map(|r| r.2).collect::<Vec<_>>(),
        "recoveryAuthority": { "id": s(ra, "id"), "edPub": s(ra, "edPub"), "mldsaPub": s(ra, "mldsaPub") },
    }))
}

/// The premount's check of `/boot/flagship-unlock-authority`: version,
/// encoding, the STK hybrid signature, then the floor.
///
/// # Errors
/// `unsupported-version`, `bad-encoding`, `bad-signature`, `unlock-below-floor`.
pub fn verify_unlock_projection(
    file: &Value,
    stk_pub: &[u8],
    floor: u64,
) -> Result<Value, Refusal> {
    let f = obj(Some(file))?;
    let b = f.get("body").ok_or_else(|| no("bad-encoding"))?;
    let bo = obj(Some(b))?;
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
            "unlockers",
            "recoveryAuthority",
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
            && time(bo.get("issuedAt")),
    )?;
    parse_signer_key(bo.get("recoveryAuthority"))?;
    let rows = bo
        .get("unlockers")
        .and_then(Value::as_array)
        .ok_or_else(|| no("bad-encoding"))?;
    let mut keys = Vec::new();
    for r in rows {
        let ro = obj(Some(r))?;
        exact(ro, &["id", "edPub", "mldsaPub", "perm"], &[])?;
        check(
            is_lower_hex(ro.get("id"), Some(32))
                && is_lower_hex(ro.get("edPub"), Some(32))
                && is_lower_hex(ro.get("mldsaPub"), Some(1952))
                && ["lease", "restore-unlock", "unlock"].contains(&s(r, "perm"))
                && record_id(r) == s(r, "id"),
        )?;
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
