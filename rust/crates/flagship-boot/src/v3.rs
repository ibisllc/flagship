//! Unlock v3 on the box (`docs/architecture-v2/pq-suites.md` §30.3-§30.9), the twin of the Go helper's
//! `internal/bootv3` and of `packages/protocol/src/bootUnlockV3.ts`: the request the premount signs with the boot
//! hybrid key, the interactive reply checked in §30.5's order and the lease opened only through §30.9's verifier, both
//! by exact agreement with the verified `/boot` projection read at bootNow. Vectors:
//! `packages/protocol/test-vectors/boot-unlock-v3/vectors.json`.

use crate::goerr::{link_error, path_error};
use crate::gohex;
use flagship_crypto::auth_state::{active_unlockers, verify_unlock_projection};
use flagship_crypto::credential::{self, parse_json_strict};
use flagship_crypto::seal::{self as hseal, HybridSealSecretKey};
use flagship_crypto::{HybridSigningKey, key_id};
use flagship_protocol::{EnvelopeHeader, SuiteId};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// §30.4 keeps the §19.2 tag.
pub const TAG_SECRET_REQUEST: &str = "flagship/secret-request/v2";
pub const TAG_BOOT_REPLY_V3: &str = "flagship/boot-reply/v3";
pub const TAG_AUTO_UNLOCK_LEASE_V4: &str = "flagship/auto-unlock-lease/v4";
/// §30.8: a request lives 6 hours.
pub const REQUEST_LIFETIME_MS: u64 = 6 * 3_600_000;
/// §30.9 step 7.
pub const LEASE_MAX_USES: u64 = 16;
pub const BOOT_SECRET_LEN: usize = 64;
/// `AUTH_SKEW_MS` in authState.ts.
pub const AUTH_SKEW_MS: u64 = 300_000;
const KEM_PK_LEN: usize = 1216;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const RA_PREFIX: &str = "recovery-authority:";

/// A refusal: the vectors' `expect`, or an I/O failure of the live request or the use store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V3Error {
    /// A §30 refusal code.
    Refused(&'static str),
    /// The custody files could not be read or written (fails closed).
    Io(String),
}

impl V3Error {
    /// The refusal code, or `io` for a custody failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Refused(c) => c,
            Self::Io(_) => "io",
        }
    }
}

impl core::fmt::Display for V3Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(c) => write!(f, "boot-unlock-v3: {c}"),
            Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for V3Error {}

const fn no(code: &'static str) -> V3Error {
    V3Error::Refused(code)
}

fn io(op: &str, path: &Path, e: &std::io::Error) -> V3Error {
    V3Error::Io(path_error(op, path, e))
}

/// The X-Wing key id (suite 0x0001) the statements name.
#[must_use]
pub fn kem_key_id(pk: &[u8]) -> String {
    gohex::encode(&key_id(SuiteId::HybridSealV1, pk))
}

/// The hybrid signature key id (suite 0x0002): `bootKeyId` of a boot key, `serverId` of an STK.
#[must_use]
pub fn sig_key_id(pk: &[u8]) -> String {
    gohex::encode(&key_id(SuiteId::HybridSigEd25519MlDsa65V1, pk))
}

/// §30.3 R2: max(RTC, the `/boot` floor, a CA-signed time the box checked); 0 for an absent input.
#[must_use]
pub fn boot_now(rtc_ms: u64, floor_ms: u64, ca_time_ms: u64) -> u64 {
    rtc_ms.max(floor_ms).max(ca_time_ms)
}

fn lower_hex(s: &str, bytes: Option<usize>) -> bool {
    s.len().is_multiple_of(2)
        && bytes.is_none_or(|n| n.checked_mul(2) == Some(s.len()))
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn unhex(s: &str) -> Vec<u8> {
    gohex::decode(s.as_bytes()).unwrap_or_default()
}

fn sha256_hex(b: &[u8]) -> String {
    gohex::encode(&Sha256::digest(b))
}

fn str_of<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    o.get(k).and_then(Value::as_str)
}

fn hex_of<'a>(o: &'a Map<String, Value>, k: &str, n: Option<usize>) -> Option<&'a str> {
    str_of(o, k).filter(|s| lower_hex(s, n))
}

fn int_of(o: &Map<String, Value>, k: &str, min: u64) -> Option<u64> {
    o.get(k)
        .and_then(Value::as_u64)
        .filter(|n| *n >= min && *n <= MAX_SAFE)
}

fn exact(o: &Map<String, Value>, keys: &[&str]) -> bool {
    o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k))
}

fn wire_obj(text: &[u8], want_v: u64) -> Result<Map<String, Value>, V3Error> {
    let t = core::str::from_utf8(text).map_err(|_| no("bad-encoding"))?;
    let v = parse_json_strict(t).map_err(|_| no("bad-encoding"))?;
    let Value::Object(o) = v else {
        return Err(no("bad-encoding"));
    };
    if o.get("v") != Some(&Value::from(want_v)) {
        return Err(no("unsupported-version"));
    }
    Ok(o)
}

// ── the request (§30.4) ─────────────────────────────────────────────────────

/// The request the box posts (field names as on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub server_domain: String,
    pub boot_pub_hex: String,
    pub boot_key_id: String,
    pub nonce: String,
    pub reply_kem_pub: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub proj_version: u64,
    pub proj_hash: String,
    pub share_gen: u64,
}

fn domain_ok(d: &str) -> bool {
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

fn check_request(r: &Request) -> Result<(), V3Error> {
    let shape = domain_ok(&r.server_domain)
        && lower_hex(&r.boot_pub_hex, Some(32))
        && lower_hex(&r.boot_key_id, Some(32))
        && lower_hex(&r.nonce, Some(32))
        && lower_hex(&r.reply_kem_pub, Some(KEM_PK_LEN))
        && lower_hex(&r.proj_hash, Some(32))
        && (1..=MAX_SAFE).contains(&r.proj_version)
        && (1..=MAX_SAFE).contains(&r.share_gen)
        && r.issued_at <= MAX_SAFE
        && r.issued_at.checked_add(REQUEST_LIFETIME_MS) == Some(r.expires_at);
    if shape {
        Ok(())
    } else {
        Err(no("bad-encoding"))
    }
}

/// `flagship/secret-request/v2|<domain>|<bootPubHex>|unlock-key|<nonce>|<replyKemKeyId>|<issuedAt>|<expiresAt>|
/// <projVersion>|<projHash>|<shareGen>`.
///
/// # Errors
/// `bad-encoding` for a request outside §30.4's shape.
pub fn canonical_request(r: &Request) -> Result<String, V3Error> {
    check_request(r)?;
    Ok([
        TAG_SECRET_REQUEST,
        &r.server_domain,
        &r.boot_pub_hex,
        "unlock-key",
        &r.nonce,
        &kem_key_id(&unhex(&r.reply_kem_pub)),
        &r.issued_at.to_string(),
        &r.expires_at.to_string(),
        &r.proj_version.to_string(),
        &r.proj_hash,
        &r.share_gen.to_string(),
    ]
    .join("|"))
}

/// The request body, in the TS wire's field order (the Go helper's `json.Marshal` of the same struct).
#[must_use]
pub fn request_wire(r: &Request, sig_hex: &str) -> String {
    let q = |s: &str| Value::from(s).to_string();
    format!(
        "{{\"v\":3,\"purpose\":\"unlock-key\",\"serverDomain\":{},\"bootPubHex\":{},\"bootKeyId\":{},\"nonce\":{},\"replyKemPub\":{},\"issuedAt\":{},\"expiresAt\":{},\"projVersion\":{},\"projHash\":{},\"shareGen\":{},\"sig\":{}}}",
        q(&r.server_domain),
        q(&r.boot_pub_hex),
        q(&r.boot_key_id),
        q(&r.nonce),
        q(&r.reply_kem_pub),
        r.issued_at,
        r.expires_at,
        r.proj_version,
        q(&r.proj_hash),
        r.share_gen,
        q(sig_hex)
    )
}

/// Reads a request body back (the live request's `<nonce>.req`).
///
/// # Errors
/// `bad-encoding` or `unsupported-version`.
pub fn parse_request(text: &[u8]) -> Result<Request, V3Error> {
    let o = wire_obj(text, 3)?;
    let s = |k: &str| str_of(&o, k).map(str::to_owned).ok_or(no("bad-encoding"));
    let n = |k: &str, min: u64| int_of(&o, k, min).ok_or(no("bad-encoding"));
    let r = Request {
        server_domain: s("serverDomain")?,
        boot_pub_hex: s("bootPubHex")?,
        boot_key_id: s("bootKeyId")?,
        nonce: s("nonce")?,
        reply_kem_pub: s("replyKemPub")?,
        issued_at: n("issuedAt", 0)?,
        expires_at: n("expiresAt", 0)?,
        proj_version: n("projVersion", 1)?,
        proj_hash: s("projHash")?,
        share_gen: n("shareGen", 1)?,
    };
    check_request(&r)?;
    Ok(r)
}

/// Signs `r` with the boot key's two seeds; `deterministic` is for the vectors only. Returns the wire body.
///
/// # Errors
/// `bad-encoding`, or `wrong-server` when the seeds are not the request's boot key.
pub fn sign_request(
    r: &Request,
    boot_ed_seed: &[u8; 32],
    boot_mldsa_seed: &[u8; 32],
    deterministic: bool,
) -> Result<String, V3Error> {
    let stmt = canonical_request(r)?;
    let key = HybridSigningKey::from_seeds(boot_ed_seed, boot_mldsa_seed)
        .map_err(|_| no("bad-encoding"))?;
    let pk = key.verifying_key().as_bytes();
    if pk.get(..32).map(gohex::encode).as_deref() != Some(r.boot_pub_hex.as_str())
        || sig_key_id(pk) != r.boot_key_id
    {
        return Err(no("wrong-server"));
    }
    let sig = if deterministic {
        key.sign_deterministic(TAG_SECRET_REQUEST, stmt.as_bytes())
    } else {
        key.sign(TAG_SECRET_REQUEST, stmt.as_bytes())
    }
    .map_err(|_| no("bad-encoding"))?;
    Ok(request_wire(r, &gohex::encode(&sig)))
}

// ── the signer of a reply or lease ──────────────────────────────────────────

struct Keys {
    ed: String,
    ml: String,
}

/// §27.2 against `k`; a recovery authority (`ra`) signs with `{role, person, ed, mldsa}`.
fn verify_boot_sig(
    k: &Keys,
    purpose: &str,
    payload: &[u8],
    sig: Option<&Value>,
    ra: Option<&str>,
) -> Result<(), V3Error> {
    let Some(o) = sig.and_then(Value::as_object) else {
        return Err(no("signature-missing"));
    };
    let ed = unhex(&k.ed);
    let ml = unhex(&k.ml);
    let rebuilt;
    let s = if let Some(person) = ra {
        if str_of(o, "role") != Some("recovery-authority")
            || str_of(o, "person") != Some(person)
            || o.contains_key("cred")
        {
            return Err(no("bad-encoding"));
        }
        let mut m = Map::new();
        m.insert(
            "cred".into(),
            Value::from(gohex::encode(&credential::credential_id(&ed, &ml))),
        );
        for h in ["ed", "mldsa"] {
            if let Some(v) = o.get(h) {
                m.insert(h.into(), v.clone());
            }
        }
        rebuilt = Value::Object(m);
        &rebuilt
    } else {
        if o.contains_key("role") {
            return Err(no("bad-encoding"));
        }
        sig.unwrap_or(&Value::Null)
    };
    credential::verify_signature(&ed, &ml, purpose, payload, Some(s)).map_err(|e| match e.code() {
        "pop-bad-signature" | "kem-confirm-failed" => no("bad-signature"),
        c => no(c),
    })
}

/// §30.5 step 4 / §30.9 step 4 over the rows unexpired at `boot_now`.
fn signer_row(p: &Value, signer: &str, perm: &str, boot_now: u64) -> Result<Keys, V3Error> {
    let rows = active_unlockers(p, boot_now);
    let mine: Vec<&Value> = rows
        .iter()
        .filter(|u| u.get("id").and_then(Value::as_str) == Some(signer))
        .collect();
    if mine.is_empty() {
        return Err(no("signer-unknown"));
    }
    let row = mine
        .into_iter()
        .find(|u| u.get("perm").and_then(Value::as_str) == Some(perm))
        .ok_or(no("permission-denied"))?;
    let f = |k: &str| {
        row.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(Keys {
        ed: f("edPub"),
        ml: f("mldsaPub"),
    })
}

/// A verified projection body, with the fields the checks read.
#[derive(Debug, Clone)]
pub struct Projection {
    pub body: Value,
    pub version: u64,
    pub state_hash: String,
    pub share_gen: u64,
    pub unlock_mode: String,
}

/// §30.3: the projection file under the STK, not below the floor (the caller folds the TPM counter into it).
///
/// # Errors
/// `unsupported-version`, `bad-encoding`, `bad-signature`, `unlock-below-floor`.
pub fn verify_projection(file: &[u8], stk_pub: &[u8], floor: u64) -> Result<Projection, V3Error> {
    let t = core::str::from_utf8(file).map_err(|_| no("bad-encoding"))?;
    let v = parse_json_strict(t).map_err(|_| no("bad-encoding"))?;
    let body = verify_unlock_projection(&v, stk_pub, floor).map_err(|r| no(r.code))?;
    let n = |k: &str| body.get(k).and_then(Value::as_u64).unwrap_or_default();
    let s = |k: &str| {
        body.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(Projection {
        version: n("version"),
        state_hash: s("stateHash"),
        share_gen: n("shareGen"),
        unlock_mode: s("unlockMode"),
        body,
    })
}

fn claimed_account(file: &[u8]) -> String {
    serde_json::from_slice::<Value>(file)
        .ok()
        .and_then(|v| v.get("body")?.get("accountId")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn xor(share: &[u8], k_boot: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if share.len() != BOOT_SECRET_LEN || k_boot.len() != BOOT_SECRET_LEN {
        return None;
    }
    Some(Zeroizing::new(
        share.iter().zip(k_boot).map(|(a, b)| a ^ b).collect(),
    ))
}

fn header(sealed: &[u8]) -> Option<EnvelopeHeader> {
    EnvelopeHeader::decode_envelope(sealed)
        .ok()
        .map(|(h, _, _)| h)
}

// ── the reply (§30.5) ──────────────────────────────────────────────────────

/// A parsed reply.
#[derive(Debug, Clone)]
pub struct Reply {
    pub kind: String,
    pub account_id: String,
    pub server_id: String,
    pub signer: String,
    pub auth_version: u64,
    pub share_gen: u64,
    pub issued_at: u64,
    pub sealed: Vec<u8>,
    pub sig: Value,
}

fn is_signer(s: &str, kind: &str) -> bool {
    if lower_hex(s, Some(32)) {
        return true;
    }
    kind == "restore"
        && s.strip_prefix(RA_PREFIX)
            .is_some_and(|p| lower_hex(p, Some(16)))
}

/// §30.5 step 1.
///
/// # Errors
/// `unsupported-version`, `bad-encoding`.
pub fn parse_reply(text: &[u8]) -> Result<Reply, V3Error> {
    let o = wire_obj(text, 3)?;
    let kind = str_of(&o, "kind").unwrap_or_default();
    if kind != "unlock" && kind != "restore" {
        return Err(no("unsupported-version"));
    }
    if !exact(
        &o,
        &[
            "v",
            "kind",
            "accountId",
            "serverId",
            "signer",
            "authVersion",
            "shareGen",
            "issuedAt",
            "sealed",
            "sig",
        ],
    ) {
        return Err(no("bad-encoding"));
    }
    let bad = || no("bad-encoding");
    let sealed = hex_of(&o, "sealed", None)
        .filter(|s| !s.is_empty())
        .ok_or_else(bad)?;
    let signer = str_of(&o, "signer")
        .filter(|s| is_signer(s, kind))
        .ok_or_else(bad)?;
    Ok(Reply {
        kind: kind.to_owned(),
        account_id: hex_of(&o, "accountId", Some(16))
            .ok_or_else(bad)?
            .to_owned(),
        server_id: hex_of(&o, "serverId", Some(32)).ok_or_else(bad)?.to_owned(),
        signer: signer.to_owned(),
        auth_version: int_of(&o, "authVersion", 1).ok_or_else(bad)?,
        share_gen: int_of(&o, "shareGen", 1).ok_or_else(bad)?,
        issued_at: int_of(&o, "issuedAt", 0).ok_or_else(bad)?,
        sealed: unhex(sealed),
        sig: o.get("sig").cloned().unwrap_or(Value::Null),
    })
}

/// The §30.5 statement.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn canonical_reply(
    w: &Reply,
    boot_key_id: &str,
    nonce: &str,
    reply_kem_key_id: &str,
    proj_hash: &str,
) -> String {
    [
        TAG_BOOT_REPLY_V3,
        &w.kind,
        &w.account_id,
        &w.server_id,
        boot_key_id,
        nonce,
        reply_kem_key_id,
        &w.signer,
        &w.auth_version.to_string(),
        proj_hash,
        &w.share_gen.to_string(),
        &sha256_hex(&w.sealed),
        &w.issued_at.to_string(),
    ]
    .join("|")
}

/// §30.5 steps 1-8's input: the live request's public reply key, not its seed, so a reply that fails them never
/// touches (or claims) the key.
#[derive(Debug, Clone, Copy)]
pub struct ReplyCheck<'a> {
    pub reply: &'a [u8],
    pub projection: &'a [u8],
    pub stk_pub: &'a [u8],
    pub floor: u64,
    pub boot_now: u64,
    pub nonce: &'a str,
    pub boot_key_id: &'a str,
    pub reply_kem_pub: &'a [u8],
}

/// A reply that passed §30.5 steps 1-8.
#[derive(Debug, Clone)]
pub struct CheckedReply {
    pub reply: Reply,
    nonce: String,
    reply_kem_id: String,
}

/// §30.5 steps 1-8.
///
/// # Errors
/// The first failing step's code.
pub fn check_reply(c: &ReplyCheck<'_>) -> Result<CheckedReply, V3Error> {
    // 1. version, kind, encoding
    let w = parse_reply(c.reply)?;
    // 2. this box
    if w.server_id != sig_key_id(c.stk_pub) || w.account_id != claimed_account(c.projection) {
        return Err(no("wrong-server"));
    }
    // 3. projection
    let p = verify_projection(c.projection, c.stk_pub, c.floor)?;
    // 4. signer and permission
    let ra = w.signer.strip_prefix(RA_PREFIX);
    let keys = if let Some(person) = ra {
        p.body
            .get("recoveryAuthorities")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .find(|r| r.get("person").and_then(Value::as_str) == Some(person))
            })
            .map(|r| {
                let f = |k: &str| {
                    r.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                Keys {
                    ed: f("edPub"),
                    ml: f("mldsaPub"),
                }
            })
            .ok_or(no("signer-unknown"))?
    } else {
        let perm = if w.kind == "unlock" {
            "unlock"
        } else {
            "restore-unlock"
        };
        signer_row(&p.body, &w.signer, perm, c.boot_now)?
    };
    // 5. exact agreement
    if w.auth_version != p.version || (w.kind == "unlock" && w.share_gen != p.share_gen) {
        return Err(no("projection-mismatch"));
    }
    // 6. signature (the box supplies projHash, bootKeyId, nonce and its reply key id)
    let reply_kem_id = kem_key_id(c.reply_kem_pub);
    let stmt = canonical_reply(&w, c.boot_key_id, c.nonce, &reply_kem_id, &p.state_hash);
    verify_boot_sig(&keys, TAG_BOOT_REPLY_V3, stmt.as_bytes(), Some(&w.sig), ra)?;
    // 7. generation
    if w.kind == "unlock" && w.share_gen != p.share_gen {
        return Err(no("share-gen-mismatch"));
    }
    // 8. the request's nonce and reply key, from the envelope header
    let h = header(&w.sealed).ok_or(no("decrypt-failed"))?;
    if h.session_nonce.map(|n| gohex::encode(&n)).as_deref() != Some(c.nonce) {
        return Err(no("nonce-mismatch"));
    }
    if h.recipient_key_id.map(|k| gohex::encode(&k)).as_deref() != Some(reply_kem_id.as_str()) {
        return Err(no("reply-key-mismatch"));
    }
    Ok(CheckedReply {
        reply: w,
        nonce: c.nonce.to_owned(),
        reply_kem_id,
    })
}

fn u64be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

impl CheckedReply {
    /// §30.5 step 9: open with the claimed reply key and combine with `K_boot` (unlock), or return P (restore).
    ///
    /// # Errors
    /// `reply-key-mismatch` for another key, `decrypt-failed`.
    pub fn open(
        &self,
        reply_kem_seed: &[u8; 32],
        k_boot: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, V3Error> {
        let w = &self.reply;
        let sk =
            HybridSealSecretKey::from_seed(reply_kem_seed).map_err(|_| no("reply-key-mismatch"))?;
        if kem_key_id(sk.public_key().as_bytes()) != self.reply_kem_id {
            return Err(no("reply-key-mismatch"));
        }
        let a = unhex(&w.account_id);
        let s = unhex(&w.server_id);
        let n = unhex(&self.nonce);
        let g = u64be(w.share_gen);
        let ctx: [&[u8]; 5] = [&a, &s, w.kind.as_bytes(), &n, &g];
        let opened = hseal::open(&sk, TAG_BOOT_REPLY_V3, &ctx, &w.sealed)
            .map_err(|_| no("decrypt-failed"))?;
        if opened.plaintext.len() != BOOT_SECRET_LEN {
            return Err(no("decrypt-failed"));
        }
        if w.kind == "restore" {
            return Ok(opened.plaintext);
        }
        k_boot
            .and_then(|k| xor(&opened.plaintext, k))
            .ok_or(no("decrypt-failed"))
    }
}

/// §30.5 steps 1-9 with the reply key's seed (step 10, erasing it before `luksOpen`, is the caller's).
///
/// # Errors
/// The first failing step's code.
pub fn open_reply(
    c: &ReplyCheck<'_>,
    reply_kem_seed: &[u8; 32],
    k_boot: Option<&[u8]>,
) -> Result<(Zeroizing<Vec<u8>>, Reply), V3Error> {
    let sk = HybridSealSecretKey::from_seed(reply_kem_seed).map_err(|_| no("decrypt-failed"))?;
    let pk = sk.public_key().as_bytes().to_vec();
    let checked = check_reply(&ReplyCheck {
        reply_kem_pub: &pk,
        ..*c
    })?;
    let p = checked.open(reply_kem_seed, k_boot)?;
    Ok((p, checked.reply))
}

// ── the lease (§30.7, §30.9) ───────────────────────────────────────────────

/// A parsed lease.
#[derive(Debug, Clone)]
pub struct Lease {
    pub account_id: String,
    pub server_id: String,
    pub lease_id: String,
    pub cred_id: String,
    pub share_gen: u64,
    pub auth_version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_uses: u64,
    pub sealed: Vec<u8>,
    pub sig: Value,
}

/// §30.9 step 1's encoding check.
///
/// # Errors
/// `unsupported-version`, `bad-encoding`.
pub fn parse_lease(text: &[u8]) -> Result<Lease, V3Error> {
    let o = wire_obj(text, 4)?;
    if !exact(
        &o,
        &[
            "v",
            "accountId",
            "serverId",
            "leaseId",
            "shareGen",
            "credId",
            "authVersion",
            "issuedAt",
            "expiresAt",
            "maxUses",
            "sealed",
            "sig",
        ],
    ) {
        return Err(no("bad-encoding"));
    }
    let bad = || no("bad-encoding");
    let l = Lease {
        account_id: hex_of(&o, "accountId", Some(16))
            .ok_or_else(bad)?
            .to_owned(),
        server_id: hex_of(&o, "serverId", Some(32)).ok_or_else(bad)?.to_owned(),
        lease_id: hex_of(&o, "leaseId", Some(16)).ok_or_else(bad)?.to_owned(),
        cred_id: hex_of(&o, "credId", Some(32)).ok_or_else(bad)?.to_owned(),
        share_gen: int_of(&o, "shareGen", 1).ok_or_else(bad)?,
        auth_version: int_of(&o, "authVersion", 1).ok_or_else(bad)?,
        issued_at: int_of(&o, "issuedAt", 0).ok_or_else(bad)?,
        expires_at: int_of(&o, "expiresAt", 0).ok_or_else(bad)?,
        max_uses: int_of(&o, "maxUses", 1).ok_or_else(bad)?,
        sealed: unhex(
            hex_of(&o, "sealed", None)
                .filter(|s| !s.is_empty())
                .ok_or_else(bad)?,
        ),
        sig: o.get("sig").cloned().unwrap_or(Value::Null),
    };
    if l.expires_at <= l.issued_at || l.max_uses > LEASE_MAX_USES {
        return Err(bad());
    }
    Ok(l)
}

/// The §30.7 statement.
#[must_use]
pub fn canonical_lease(l: &Lease, lease_kem_key_id: &str, proj_hash: &str) -> String {
    [
        TAG_AUTO_UNLOCK_LEASE_V4,
        &l.account_id,
        &l.server_id,
        lease_kem_key_id,
        &l.lease_id,
        &l.share_gen.to_string(),
        &l.cred_id,
        &l.auth_version.to_string(),
        proj_hash,
        &sha256_hex(&l.sealed),
        &l.issued_at.to_string(),
        &l.expires_at.to_string(),
        &l.max_uses.to_string(),
    ]
    .join("|")
}

/// The custody backend's monotonic per-lease use count (§30.9 step 8): `consume` is durable when it returns.
/// `expires_at` is the lease's own, so a backend with a few slots can tell when one is free again.
pub trait UseStore {
    /// # Errors
    /// An unreadable count (fails closed).
    fn uses(&mut self, lease_id: &str, expires_at: u64) -> Result<u64, V3Error>;
    /// # Errors
    /// The count could not be written durably.
    fn consume(&mut self, lease_id: &str, expires_at: u64) -> Result<(), V3Error>;
}

/// Everything §30.9 checks a lease against.
#[derive(Debug, Clone, Copy)]
pub struct LeaseInput<'a> {
    pub lease: &'a [u8],
    pub projection: &'a [u8],
    pub stk_pub: &'a [u8],
    pub floor: u64,
    pub boot_now: u64,
    pub lease_kem_seed: &'a [u8; 32],
    pub k_boot: &'a [u8],
}

/// §30.9 in order. Returns P = S xor `K_boot`; the use is spent, durably, before the seal is opened.
///
/// # Errors
/// The first failing step's code, or the store's failure.
pub fn open_lease(
    x: &LeaseInput<'_>,
    store: &mut dyn UseStore,
) -> Result<(Zeroizing<Vec<u8>>, Lease), V3Error> {
    // 1. encoding, this box
    let l = parse_lease(x.lease)?;
    if l.server_id != sig_key_id(x.stk_pub) || l.account_id != claimed_account(x.projection) {
        return Err(no("wrong-server"));
    }
    // 2. projection, unattended consent
    let p = verify_projection(x.projection, x.stk_pub, x.floor)?;
    if p.unlock_mode != "lease" {
        return Err(no("permission-denied"));
    }
    // 3. recipient: this box's lease key
    let sk = HybridSealSecretKey::from_seed(x.lease_kem_seed).map_err(|_| no("wrong-server"))?;
    let lease_kem_id = kem_key_id(sk.public_key().as_bytes());
    let h = header(&l.sealed).ok_or(no("bad-encoding"))?;
    if h.recipient_key_id.map(|k| gohex::encode(&k)).as_deref() != Some(lease_kem_id.as_str()) {
        return Err(no("wrong-server"));
    }
    // 4. issuer
    let keys = signer_row(&p.body, &l.cred_id, "lease", x.boot_now)?;
    // 5. exact agreement
    if l.auth_version != p.version || l.share_gen != p.share_gen {
        return Err(no("projection-mismatch"));
    }
    // 6. signature
    let stmt = canonical_lease(&l, &lease_kem_id, &p.state_hash);
    verify_boot_sig(
        &keys,
        TAG_AUTO_UNLOCK_LEASE_V4,
        stmt.as_bytes(),
        Some(&l.sig),
        None,
    )?;
    // 7. validity
    if l.issued_at > x.boot_now.saturating_add(AUTH_SKEW_MS) {
        return Err(no("not-yet-valid"));
    }
    if x.boot_now >= l.expires_at {
        return Err(no("expired"));
    }
    // 8. durable consume before release
    if store.uses(&l.lease_id, l.expires_at)? >= l.max_uses {
        return Err(no("lease-exhausted"));
    }
    store.consume(&l.lease_id, l.expires_at)?;
    let a = unhex(&l.account_id);
    let s = unhex(&l.server_id);
    let id = unhex(&l.lease_id);
    let g = u64be(l.share_gen);
    let ctx: [&[u8]; 4] = [&a, &s, &id, &g];
    let opened = hseal::open(&sk, TAG_AUTO_UNLOCK_LEASE_V4, &ctx, &l.sealed)
        .map_err(|_| no("decrypt-failed"))?;
    let p = xor(&opened.plaintext, x.k_boot).ok_or(no("decrypt-failed"))?;
    Ok((p, l))
}

// ── custody on /boot and the live request on tmpfs (§30.8) ─────────────────

fn create_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn write_exclusive(path: &Path, bytes: &[u8]) -> Result<(), V3Error> {
    create_new(path, bytes).map_err(|e| io("open", path, &e))
}

fn sync_dir(dir: &Path) -> Result<(), V3Error> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("sync", dir, &e))
}

/// Overwrites `path` with zeros, syncs and unlinks it (best effort).
fn erase(path: &Path) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(path)
        && let Ok(m) = f.metadata()
    {
        let zeros = vec![0u8; usize::try_from(m.len()).unwrap_or(0)];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(path);
}

fn nonce_path(dir: &Path, nonce: &str, ext: &str) -> Result<PathBuf, V3Error> {
    if !lower_hex(nonce, Some(32)) {
        return Err(no("bad-encoding"));
    }
    Ok(dir.join(format!("{nonce}.{ext}")))
}

/// Stores a new live request: `<nonce>.req` (the body) and `<nonce>.key` (the reply key seed, hex), both created
/// exclusively, 0600.
///
/// # Errors
/// `bad-encoding`, or the files could not be created.
pub fn write_live(
    dir: &Path,
    request_body: &str,
    nonce: &str,
    reply_kem_seed: &[u8; 32],
) -> Result<(), V3Error> {
    let req = nonce_path(dir, nonce, "req")?;
    fs::create_dir_all(dir).map_err(|e| io("mkdir", dir, &e))?;
    write_exclusive(&req, format!("{request_body}\n").as_bytes())?;
    let mut key = Zeroizing::new(gohex::encode(reply_kem_seed));
    key.push('\n');
    write_exclusive(&nonce_path(dir, nonce, "key")?, key.as_bytes())
}

/// Reads the request the box posted for `nonce`.
///
/// # Errors
/// `bad-encoding`, or the file could not be read.
pub fn read_live_request(dir: &Path, nonce: &str) -> Result<Request, V3Error> {
    let p = nonce_path(dir, nonce, "req")?;
    let b = fs::read(&p).map_err(|e| io("open", &p, &e))?;
    let r = parse_request(&b)?;
    if r.nonce != nonce {
        return Err(no("bad-encoding"));
    }
    Ok(r)
}

fn mark_used(dir: &Path, nonce: &str) -> Result<(), V3Error> {
    match create_new(&nonce_path(dir, nonce, "used")?, b"") {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            Err(io("open", &dir.join(format!("{nonce}.used")), &e))
        }
        _ => Ok(()),
    }
}

/// Claims the live request's reply key: rename to `<nonce>.claimed.<pid>`, read, erase, mark `<nonce>.used`. A
/// helper that lost the race gets `request-claimed`; a used nonce is `replayed`.
///
/// # Errors
/// As above, or `bad-encoding` for an unreadable key.
pub fn claim(dir: &Path, nonce: &str) -> Result<Zeroizing<[u8; 32]>, V3Error> {
    let key = nonce_path(dir, nonce, "key")?;
    let claimed = dir.join(format!("{nonce}.claimed.{}", std::process::id()));
    if let Err(e) = fs::rename(&key, &claimed) {
        if e.kind() == ErrorKind::NotFound {
            return Err(if nonce_path(dir, nonce, "used")?.exists() {
                no("replayed")
            } else {
                no("request-claimed")
            });
        }
        return Err(V3Error::Io(link_error("rename", &key, &claimed, &e)));
    }
    let read = fs::read(&claimed).map(Zeroizing::new);
    erase(&claimed);
    mark_used(dir, nonce)?;
    let b = read.map_err(|e| io("open", &claimed, &e))?;
    let text = b.strip_suffix(b"\n").unwrap_or(&b);
    let mut raw = Zeroizing::new(gohex::decode(text).map_err(|_| no("bad-encoding"))?);
    let mut seed = Zeroizing::new([0u8; 32]);
    if raw.len() != 32 {
        raw.zeroize();
        return Err(no("bad-encoding"));
    }
    seed.copy_from_slice(&raw);
    Ok(seed)
}

/// §30.8's expiry: once `now >= expiresAt` the unclaimed reply key is erased and the nonce marked used, so the
/// premount makes a fresh request. Reports whether the request is (now) dead; a spent nonce stays dead.
///
/// # Errors
/// The live request could not be read.
pub fn expire(dir: &Path, nonce: &str, now: u64) -> Result<bool, V3Error> {
    let req = nonce_path(dir, nonce, "req")?;
    if !req.exists() && nonce_path(dir, nonce, "used")?.exists() {
        // Already expired or claimed: the nonce stays spent, so expiring it again is a no-op.
        erase(&nonce_path(dir, nonce, "key")?);
        return Ok(true);
    }
    let r = read_live_request(dir, nonce)?;
    if now < r.expires_at {
        return Ok(false);
    }
    erase(&nonce_path(dir, nonce, "key")?);
    let _ = fs::remove_file(nonce_path(dir, nonce, "req")?);
    mark_used(dir, nonce)?;
    Ok(true)
}

/// Lease uses in `<dir>/<leaseId>` (decimal, written whole and fsynced, the directory too): the software custody of
/// §30.9 step 8. An unreadable count fails closed.
#[derive(Debug, Clone)]
pub struct FileUseStore {
    pub dir: PathBuf,
}

impl FileUseStore {
    fn path(&self, id: &str) -> Result<PathBuf, V3Error> {
        if lower_hex(id, Some(16)) {
            Ok(self.dir.join(id))
        } else {
            Err(no("bad-encoding"))
        }
    }
}

impl UseStore for FileUseStore {
    fn uses(&mut self, id: &str, _expires_at: u64) -> Result<u64, V3Error> {
        let p = self.path(id)?;
        let b = match fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(V3Error::Io(format!(
                    "lease use count: {}",
                    path_error("open", &p, &e)
                )));
            }
        };
        let t = b.strip_suffix(b"\n").unwrap_or(&b);
        if t.is_empty() || t.len() > 16 || !t.iter().all(u8::is_ascii_digit) {
            return Err(V3Error::Io(format!("lease use count {id} is unreadable")));
        }
        core::str::from_utf8(t)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| V3Error::Io(format!("lease use count {id} is unreadable")))
    }

    fn consume(&mut self, id: &str, expires_at: u64) -> Result<(), V3Error> {
        let n = self.uses(id, expires_at)?;
        let p = self.path(id)?;
        fs::create_dir_all(&self.dir).map_err(|e| io("mkdir", &self.dir, &e))?;
        let tmp = self.dir.join(format!("{id}.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        write_exclusive(&tmp, format!("{}\n", n.saturating_add(1)).as_bytes())?;
        fs::rename(&tmp, &p).map_err(|e| V3Error::Io(link_error("rename", &tmp, &p, &e)))?;
        sync_dir(&self.dir)
    }
}

/// The TPM's lease use slots (§30.9 step 8, §35.2), as the Go helper's `TpmUseStore`: [`LEASE_USE_SLOTS`] slots, each
/// an NV counter at `LEASE_USE_NV_BASE + 2i` and a 32-byte record at `+ 2i + 1` holding
/// `leaseId(16) ‖ base(8) ‖ expiresAt(8)`. A lease counts `counter − base` of the slot naming it; a slot is free when
/// its record is zero or names a lease expired at `boot_now`. The indices are fixed; [`LEASE_USE_TPM_FILE`] on `/boot`
/// only says the TPM holds them. Every TPM failure refuses the lease.
pub const LEASE_USE_SLOTS: usize = 4;
/// The first slot's counter index.
pub const LEASE_USE_NV_BASE: u32 = 0x0100_0f52;
/// The `/boot` hint that the TPM holds the use counts.
pub const LEASE_USE_TPM_FILE: &str = "flagship-lease-uses.tpm";
const LEASE_RECORD_SIZE: usize = 32;

/// One tpm2-tools command: stdin, name, arguments; its stdout or its error line.
pub type TpmTool<'a> = dyn FnMut(Option<&[u8]>, &str, &[&str]) -> Result<Vec<u8>, String> + 'a;

/// Runs tpm2-tools from `PATH`; the error is `<name>: <its last stderr line>`, as the Go helper words it.
///
/// # Errors
/// The tool did not run or exited non-zero.
pub fn exec_tpm_tool(input: Option<&[u8]>, name: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(name)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(data).map_err(|e| format!("{name}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{name}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let line = err
            .trim()
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .to_owned();
        return Err(format!("{name}: {line}"));
    }
    Ok(out.stdout)
}

/// The TPM custody of the lease use counts.
pub struct TpmUseStore<'a> {
    pub tool: Box<TpmTool<'a>>,
    pub boot_now: u64,
}

impl std::fmt::Debug for TpmUseStore<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmUseStore")
            .field("boot_now", &self.boot_now)
            .finish_non_exhaustive()
    }
}

/// The slot naming a lease with its base, and the first free slot.
type SlotFound = (Option<(usize, u64)>, Option<usize>);

struct LeaseRecord {
    id: [u8; 16],
    base: u64,
    expires_at: u64,
}

fn slot_index(i: usize, off: u32) -> String {
    let n = u32::try_from(i)
        .ok()
        .and_then(|i| i.checked_mul(2))
        .and_then(|d| LEASE_USE_NV_BASE.checked_add(d))
        .and_then(|n| n.checked_add(off))
        .unwrap_or(u32::MAX);
    format!("0x{n:08x}")
}

fn be8(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(b.get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(a)
}

fn lease_id_bytes(id: &str) -> Result<[u8; 16], V3Error> {
    if !lower_hex(id, Some(16)) {
        return Err(no("bad-encoding"));
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&unhex(id));
    if b == [0u8; 16] {
        return Err(no("bad-encoding"));
    }
    Ok(b)
}

impl TpmUseStore<'_> {
    fn counter(&mut self, i: usize) -> Result<u64, V3Error> {
        let idx = slot_index(i, 0);
        let out = (self.tool)(None, "tpm2_nvread", &[&idx, "-C", &idx, "-s", "8"])
            .map_err(|e| V3Error::Io(format!("lease use counter {idx}: {e}")))?;
        if out.len() != 8 {
            return Err(V3Error::Io(format!("lease use counter {idx}: wrong size")));
        }
        Ok(be8(&out))
    }

    fn record(&mut self, i: usize) -> Result<LeaseRecord, V3Error> {
        let idx = slot_index(i, 1);
        let size = LEASE_RECORD_SIZE.to_string();
        let out = (self.tool)(None, "tpm2_nvread", &[&idx, "-C", "o", "-s", &size])
            .map_err(|e| V3Error::Io(format!("lease use record {idx}: {e}")))?;
        if out.len() != LEASE_RECORD_SIZE {
            return Err(V3Error::Io(format!("lease use record {idx}: wrong size")));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(out.get(..16).unwrap_or(&[0; 16]));
        Ok(LeaseRecord {
            id,
            base: be8(out.get(16..24).unwrap_or_default()),
            expires_at: be8(out.get(24..32).unwrap_or_default()),
        })
    }

    /// The slot naming `id`, else the first free slot.
    fn slot(&mut self, id: &[u8; 16]) -> Result<SlotFound, V3Error> {
        let mut free = None;
        for i in 0..LEASE_USE_SLOTS {
            let r = self.record(i)?;
            if &r.id == id {
                return Ok((Some((i, r.base)), free));
            }
            if free.is_none() && (r.id == [0u8; 16] || r.expires_at <= self.boot_now) {
                free = Some(i);
            }
        }
        Ok((None, free))
    }
}

impl UseStore for TpmUseStore<'_> {
    fn uses(&mut self, id: &str, _expires_at: u64) -> Result<u64, V3Error> {
        let b = lease_id_bytes(id)?;
        let Some((i, base)) = self.slot(&b)?.0 else {
            return Ok(0);
        };
        let c = self.counter(i)?;
        c.checked_sub(base).ok_or_else(|| {
            V3Error::Io(format!(
                "lease use counter {} is below its base",
                slot_index(i, 0)
            ))
        })
    }

    fn consume(&mut self, id: &str, expires_at: u64) -> Result<(), V3Error> {
        let b = lease_id_bytes(id)?;
        let (named, free) = self.slot(&b)?;
        let i = match named {
            Some((i, _)) => i,
            None => {
                let i = free.ok_or(no("lease-no-slot"))?;
                let c = self.counter(i)?;
                let mut rec = Vec::with_capacity(LEASE_RECORD_SIZE);
                rec.extend_from_slice(&b);
                rec.extend_from_slice(&c.to_be_bytes());
                rec.extend_from_slice(&expires_at.to_be_bytes());
                let idx = slot_index(i, 1);
                (self.tool)(Some(&rec), "tpm2_nvwrite", &[&idx, "-C", "o", "-i", "-"])
                    .map_err(|e| V3Error::Io(format!("lease use record {idx}: {e}")))?;
                i
            }
        };
        let idx = slot_index(i, 0);
        (self.tool)(None, "tpm2_nvincrement", &[&idx, "-C", "o"])
            .map_err(|e| V3Error::Io(format!("lease use counter {idx}: {e}")))?;
        Ok(())
    }
}

/// The TPM's slot counters when `boot_dir` says it holds them, else the count files there. An unreadable TPM refuses
/// the lease; it never falls back to the files.
#[must_use]
pub fn use_store(boot_dir: &Path, boot_now: u64) -> Box<dyn UseStore> {
    if boot_dir.join(LEASE_USE_TPM_FILE).exists() {
        Box::new(TpmUseStore {
            tool: Box::new(exec_tpm_tool),
            boot_now,
        })
    } else {
        Box::new(FileUseStore {
            dir: boot_dir.join("flagship-lease-uses"),
        })
    }
}

/// `K_boot` of generation `gen` from `/boot/flagship-boot-share.key` (`{v:1, shares:[{gen, key}]}`).
///
/// # Errors
/// The file is unreadable, or holds no share of `gen` (`share-gen-mismatch`).
pub fn read_boot_share(path: &Path, gen_: u64) -> Result<Zeroizing<Vec<u8>>, V3Error> {
    let b = Zeroizing::new(fs::read(path).map_err(|e| io("open", path, &e))?);
    let v: Value = serde_json::from_slice(&b)
        .map_err(|_| V3Error::Io("the boot share file is unreadable".into()))?;
    if v.get("v") != Some(&Value::from(1)) {
        return Err(V3Error::Io("the boot share file is unreadable".into()));
    }
    v.get("shares")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|s| s.get("gen").and_then(Value::as_u64) == Some(gen_))
        })
        .and_then(|s| s.get("key").and_then(Value::as_str))
        .filter(|k| lower_hex(k, Some(BOOT_SECRET_LEN)))
        .map(|k| Zeroizing::new(unhex(k)))
        .ok_or(no("share-gen-mismatch"))
}
