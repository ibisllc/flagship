//! Per-device hybrid credentials, verify side (`docs/architecture-v2/pq-suites.md` §26.2, §27): the credential id,
//! the record and its hash, signature verification in the §27.2 refusal order, and the enrolment proof of
//! possession with its KEM confirmation (§27.4). The TypeScript twin is `packages/protocol/src/credential.ts`;
//! vectors `packages/protocol/test-vectors/credential/`.
//!
//! One version only: any other `v` or `kind` is `unsupported-version`, never read. R2 (2026-12-05): 32-byte ids, no
//! `uv`, no checkpoint key, distinct unlock and backup KEM keys, a KEM confirmation over the ciphertext digests, and
//! duplicate-member-safe parsing of wire text (§26.8, [`parse_json_strict`]).

use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use flagship_protocol::parse::{encode_lower_hex, parse_lower_hex};
use hkdf::Hkdf;
use hmac::Mac;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::ed25519_strict;
use crate::seal::HybridSealPublicKey;
use crate::sig::message;

pub const TAG_CREDENTIAL_ID: &str = "flagship/credential-id/v1";
pub const TAG_CREDENTIAL_RECORD: &str = "flagship/credential-record/v1";
pub const TAG_ENROL_POP: &str = "flagship/enrol-pop/v1";
pub const TAG_ENROL_KEM_CONFIRM: &str = "flagship/enrol-kem-confirm/v1";
const SUITE_TAG: &str = "flagship/hybrid-sig/ed25519-mldsa65/v1";

pub const ED_PUB_LEN: usize = 32;
pub const MLDSA_PUB_LEN: usize = 1952;
pub const KEM_PUB_LEN: usize = 1216;
pub const ED_SIG_LEN: usize = 64;
pub const MLDSA_SIG_LEN: usize = 3309;
pub const CRED_ID_LEN: usize = 32;

pub const KINDS: [&str; 5] = ["phone", "watch", "browser", "key-surface", "share"];
/// Weakest first (§27.3).
pub const CUSTODY_ORDER: [&str; 3] = ["software", "hardware-wrapped", "hardware"];
/// The only kinds that may hold `admin` (§28.4 kind limits).
pub const ADMIN_KINDS: [&str; 2] = ["phone", "key-surface"];

/// A §26.5 refusal from this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Carries what was received.
    UnsupportedVersion(String),
    BadEncoding,
    BadPublicKey,
    SignatureMissing,
    BadSignature,
    MixedCredential,
    SignerUnknown,
    PopBadSignature,
    KemConfirmFailed,
}

impl Refusal {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion(_) => "unsupported-version",
            Self::BadEncoding => "bad-encoding",
            Self::BadPublicKey => "bad-public-key",
            Self::SignatureMissing => "signature-missing",
            Self::BadSignature => "bad-signature",
            Self::MixedCredential => "mixed-credential",
            Self::SignerUnknown => "signer-unknown",
            Self::PopBadSignature => "pop-bad-signature",
            Self::KemConfirmFailed => "kem-confirm-failed",
        }
    }
}

/// `credId` = SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub), the full 32 bytes.
#[must_use]
pub fn credential_id(ed_pub: &[u8], mldsa_pub: &[u8]) -> [u8; CRED_ID_LEN] {
    Sha256::new()
        .chain_update(TAG_CREDENTIAL_ID.as_bytes())
        .chain_update(ed_pub)
        .chain_update(mldsa_pub)
        .finalize()
        .into()
}

/// True when some object in `text` (valid JSON) names a member twice, compared after unescaping (§26.8).
#[must_use]
pub fn has_duplicate_member(text: &str) -> bool {
    let b = text.as_bytes();
    let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let mut expect_key = false;
    let mut i = 0usize;
    while i < b.len() {
        match b.get(i).copied() {
            Some(b'"') => {
                let mut j = i.saturating_add(1);
                while j < b.len() && b.get(j) != Some(&b'"') {
                    j = j.saturating_add(if b.get(j) == Some(&b'\\') { 2 } else { 1 });
                }
                if expect_key && let Some(Some(set)) = stack.last_mut() {
                    let key: String = text
                        .get(i..=j)
                        .and_then(|k| serde_json::from_str(k).ok())
                        .unwrap_or_default();
                    if !set.insert(key) {
                        return true;
                    }
                    expect_key = false;
                }
                i = j;
            }
            Some(b'{') => {
                stack.push(Some(std::collections::HashSet::new()));
                expect_key = true;
            }
            Some(b'[') => {
                stack.push(None);
                expect_key = false;
            }
            Some(b'}' | b']') => {
                stack.pop();
                expect_key = false;
            }
            Some(b',') => expect_key = matches!(stack.last(), Some(Some(_))),
            _ => {}
        }
        i = i.saturating_add(1);
    }
    false
}

/// Parses wire JSON, refusing a duplicate member name before `serde_json` keeps only one of them (§26.8).
///
/// # Errors
/// `bad-encoding` for invalid JSON or a duplicate member.
pub fn parse_json_strict(text: &str) -> Result<Value, Refusal> {
    let v: Value = serde_json::from_str(text).map_err(|_| Refusal::BadEncoding)?;
    if has_duplicate_member(text) {
        return Err(Refusal::BadEncoding);
    }
    Ok(v)
}

/// A validated credential record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    pub kind: String,
    pub ed_pub: Vec<u8>,
    pub mldsa_pub: Vec<u8>,
    pub kem_unlock_pub: Vec<u8>,
    pub kem_backup_pub: Option<Vec<u8>>,
    pub custody: String,
    pub created_at: u64,
    pub cred_id: [u8; CRED_ID_LEN],
    pub record_hash: [u8; 32],
}

impl CredentialRecord {
    /// The canonical JSON of the record (keys sorted; every value is an enum, lowercase hex, an integer or such an
    /// object, so no escaping is ever needed).
    #[must_use]
    pub fn canonical_json(&self) -> String {
        let mut s = String::from("{");
        s.push_str(&format!(
            "\"createdAt\":{},\"custody\":\"{}\",\"edPub\":\"{}\",",
            self.created_at,
            self.custody,
            encode_lower_hex(&self.ed_pub)
        ));
        if let Some(b) = &self.kem_backup_pub {
            s.push_str(&format!("\"kemBackupPub\":\"{}\",", encode_lower_hex(b)));
        }
        s.push_str(&format!(
            "\"kemUnlockPub\":\"{}\",\"kind\":\"{}\",\"mldsaPub\":\"{}\",\"v\":1}}",
            encode_lower_hex(&self.kem_unlock_pub),
            self.kind,
            encode_lower_hex(&self.mldsa_pub)
        ));
        s
    }
}

fn record_hash_of(canonical: &str) -> [u8; 32] {
    let tag = TAG_CREDENTIAL_RECORD.as_bytes();
    let mut h = Sha256::new();
    h.update([u8::try_from(tag.len()).unwrap_or(0)]);
    h.update(tag);
    h.update(canonical.as_bytes());
    h.finalize().into()
}

fn hex_field(o: &Map<String, Value>, key: &str, len: usize) -> Result<Vec<u8>, Refusal> {
    let s = o
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    parse_lower_hex(s, len, len).map_err(|_| Refusal::BadEncoding)
}

const BASE_KEYS: [&str; 7] = [
    "createdAt",
    "custody",
    "edPub",
    "kemUnlockPub",
    "kind",
    "mldsaPub",
    "v",
];

/// [`parse_record`] of wire text, read with [`parse_json_strict`].
///
/// # Errors
/// As [`parse_record`]; a duplicate member is `bad-encoding`.
pub fn parse_record_text(text: &str) -> Result<CredentialRecord, Refusal> {
    parse_record(&parse_json_strict(text)?)
}

/// Parses and validates a record (§27.1). Order: shape, `v`, `kind`, the field set, encodings, the public keys.
///
/// # Errors
/// `bad-encoding`, `unsupported-version` or `bad-public-key`.
pub fn parse_record(v: &Value) -> Result<CredentialRecord, Refusal> {
    let o = v.as_object().ok_or(Refusal::BadEncoding)?;
    let ver = o.get("v").ok_or(Refusal::BadEncoding)?;
    if ver.as_u64() != Some(1) || !ver.is_u64() {
        return Err(Refusal::UnsupportedVersion(ver.to_string()));
    }
    let kind = o
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    if !KINDS.contains(&kind) {
        return Err(Refusal::UnsupportedVersion(kind.to_owned()));
    }
    let watch = kind == "watch";
    let want = BASE_KEYS.len().saturating_add(usize::from(!watch));
    if o.len() != want
        || o.keys()
            .any(|k| !(BASE_KEYS.contains(&k.as_str()) || (!watch && k == "kemBackupPub")))
    {
        return Err(Refusal::BadEncoding);
    }
    let ed_pub = hex_field(o, "edPub", ED_PUB_LEN)?;
    let mldsa_pub = hex_field(o, "mldsaPub", MLDSA_PUB_LEN)?;
    let kem_unlock_pub = hex_field(o, "kemUnlockPub", KEM_PUB_LEN)?;
    let kem_backup_pub = if watch {
        None
    } else {
        Some(hex_field(o, "kemBackupPub", KEM_PUB_LEN)?)
    };
    let custody = o
        .get("custody")
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    if !CUSTODY_ORDER.contains(&custody) {
        return Err(Refusal::BadEncoding);
    }
    let created = o.get("createdAt").ok_or(Refusal::BadEncoding)?;
    let created_at = created
        .as_u64()
        .filter(|n| created.is_u64() && *n < (1u64 << 53))
        .ok_or(Refusal::BadEncoding)?;
    keys_of(&ed_pub, &mldsa_pub).ok_or(Refusal::BadPublicKey)?;
    HybridSealPublicKey::from_bytes(&kem_unlock_pub).map_err(|_| Refusal::BadPublicKey)?;
    if let Some(b) = &kem_backup_pub {
        HybridSealPublicKey::from_bytes(b).map_err(|_| Refusal::BadPublicKey)?;
        // §27.1 R2 (R-7): the unlock and backup keys must differ.
        if *b == kem_unlock_pub {
            return Err(Refusal::BadPublicKey);
        }
    }
    let mut r = CredentialRecord {
        kind: kind.to_owned(),
        cred_id: credential_id(&ed_pub, &mldsa_pub),
        ed_pub,
        mldsa_pub,
        kem_unlock_pub,
        kem_backup_pub,
        custody: custody.to_owned(),
        created_at,
        record_hash: [0u8; 32],
    };
    r.record_hash = record_hash_of(&r.canonical_json());
    Ok(r)
}

/// True when `label` is at least `min` (§27.3); unknown labels never meet anything.
#[must_use]
pub fn custody_meets(label: &str, min: &str) -> bool {
    match (
        CUSTODY_ORDER.iter().position(|c| *c == label),
        CUSTODY_ORDER.iter().position(|c| *c == min),
    ) {
        (Some(a), Some(b)) => a >= b,
        _ => false,
    }
}

fn keys_of(ed_pub: &[u8], mldsa_pub: &[u8]) -> Option<(EdVerifyingKey, VerifyingKey<MlDsa65>)> {
    let ed_arr = <[u8; ED_PUB_LEN]>::try_from(ed_pub).ok()?;
    let ed = ed25519_strict::parse_public(&ed_arr)?;
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa_pub).ok()?;
    Some((ed, VerifyingKey::<MlDsa65>::decode(&enc)))
}

fn is_empty_or_absent(v: Option<&Value>) -> bool {
    match v {
        None => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => false,
    }
}

/// §27.2 step 1 and the wire shape: `{ cred, ed, mldsa }`, no other field.
fn sig_shape(sig: Option<&Value>) -> Result<&Map<String, Value>, Refusal> {
    let o = sig
        .and_then(Value::as_object)
        .ok_or(Refusal::SignatureMissing)?;
    if is_empty_or_absent(o.get("ed")) || is_empty_or_absent(o.get("mldsa")) {
        return Err(Refusal::SignatureMissing);
    }
    if o.len() != 3 || !o.contains_key("cred") {
        return Err(Refusal::BadEncoding);
    }
    let cred = o
        .get("cred")
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    parse_lower_hex(cred, CRED_ID_LEN, CRED_ID_LEN).map_err(|_| Refusal::BadEncoding)?;
    // §26.2 R2: a half that is not lowercase hex is `bad-encoding` here (step 1, before the signer lookup); lowercase
    // hex of the wrong length (odd included) is `bad-signature` at step 3.
    for key in ["ed", "mldsa"] {
        let lower = o.get(key).and_then(Value::as_str).is_some_and(|s| {
            s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        });
        if !lower {
            return Err(Refusal::BadEncoding);
        }
    }
    Ok(o)
}

fn half(o: &Map<String, Value>, key: &str, len: usize) -> Result<Vec<u8>, Refusal> {
    let s = o
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    parse_lower_hex(s, len, len).map_err(|_| Refusal::BadSignature)
}

/// §27.2 steps 1 and 3-5 against one credential's keys; `sig.cred` must be these keys' id (else `signer-unknown`).
///
/// # Errors
/// The §27.2 refusal. A bad `purpose` or oversize payload (a caller error) is `bad-encoding`.
pub fn verify_signature(
    ed_pub: &[u8],
    mldsa_pub: &[u8],
    purpose: &str,
    payload: &[u8],
    sig: Option<&Value>,
) -> Result<(), Refusal> {
    let o = sig_shape(sig)?;
    let (ed, ml) = keys_of(ed_pub, mldsa_pub).ok_or(Refusal::BadPublicKey)?;
    let cred = o
        .get("cred")
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    if cred != encode_lower_hex(&credential_id(ed_pub, mldsa_pub)) {
        return Err(Refusal::SignerUnknown);
    }
    let ed_sig = half(o, "ed", ED_SIG_LEN)?;
    let ml_sig = half(o, "mldsa", MLDSA_SIG_LEN)?;
    let mut pk = Vec::with_capacity(ED_PUB_LEN.saturating_add(MLDSA_PUB_LEN));
    pk.extend_from_slice(ed_pub);
    pk.extend_from_slice(mldsa_pub);
    let m = message(&pk, purpose, payload).map_err(|_| Refusal::BadEncoding)?;
    let ed_ok = <[u8; ED_SIG_LEN]>::try_from(ed_sig.as_slice())
        .is_ok_and(|s| ed25519_strict::verify(&ed, &m, &s));
    let ml_ok = MlDsaSignature::<MlDsa65>::try_from(ml_sig.as_slice())
        .is_ok_and(|s| ml.verify_with_context(&m, SUITE_TAG.as_bytes(), &s));
    match (ed_ok, ml_ok) {
        (true, true) => Ok(()),
        (false, false) => Err(Refusal::BadSignature),
        _ => Err(Refusal::MixedCredential),
    }
}

/// §27.2 in full: `known` are the credentials of the state used for the check.
///
/// # Errors
/// As [`verify_signature`], plus `signer-unknown` when `sig.cred` is none of `known`.
pub fn verify_signature_among(
    known: &[CredentialRecord],
    purpose: &str,
    payload: &[u8],
    sig: Option<&Value>,
) -> Result<(), Refusal> {
    let o = sig_shape(sig)?;
    let cred = o
        .get("cred")
        .and_then(Value::as_str)
        .ok_or(Refusal::BadEncoding)?;
    let r = known
        .iter()
        .find(|r| encode_lower_hex(&r.cred_id) == cred)
        .ok_or(Refusal::SignerUnknown)?;
    verify_signature(&r.ed_pub, &r.mldsa_pub, purpose, payload, sig)
}

/// `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>`.
#[must_use]
pub fn pop_statement(
    account_id: &[u8; 16],
    cred_id: &[u8; CRED_ID_LEN],
    record_hash: &[u8; 32],
    challenge: &[u8; 32],
    transcript: Option<&[u8; 32]>,
) -> String {
    format!(
        "{TAG_ENROL_POP}|{}|{}|{}|{}|{}",
        encode_lower_hex(account_id),
        encode_lower_hex(cred_id),
        encode_lower_hex(record_hash),
        encode_lower_hex(challenge),
        transcript.map_or_else(|| "none".to_owned(), |t| encode_lower_hex(t))
    )
}

/// One KEM confirmation leg (§27.4): the shared secret and the ciphertext it came from.
#[derive(Clone, Copy, Debug)]
pub struct KemLeg<'a> {
    pub ss: &'a [u8; 32],
    pub ct: &'a [u8],
}

/// `kemConfirm` (§27.4 step 2, R2): HMAC over `recordHash ‖ SHA-256(ctU) ‖ SHA-256(ctB)`.
#[must_use]
pub fn kem_confirm(
    account_id: &[u8; 16],
    cred_id: &[u8; CRED_ID_LEN],
    challenge: &[u8; 32],
    record_hash: &[u8; 32],
    unlock: KemLeg<'_>,
    backup: Option<KemLeg<'_>>,
) -> [u8; 32] {
    let ss_u = unlock.ss;
    let ss_b = backup.map(|l| l.ss);
    let mut ikm = zeroize::Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss_u);
    if let Some(b) = ss_b {
        ikm.extend_from_slice(b);
    }
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(account_id);
    info.extend_from_slice(cred_id);
    info.extend_from_slice(challenge);
    let mut conf_key = zeroize::Zeroizing::new([0u8; 32]);
    let hk = Hkdf::<Sha256>::new(Some(TAG_ENROL_KEM_CONFIRM.as_bytes()), &ikm);
    if hk.expand(&info, conf_key.as_mut()).is_err() {
        return [0u8; 32];
    }
    let Ok(mut mac) = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(conf_key.as_ref())
    else {
        return [0u8; 32];
    };
    mac.update(TAG_ENROL_KEM_CONFIRM.as_bytes());
    mac.update(b"|");
    mac.update(record_hash);
    mac.update(&Sha256::digest(unlock.ct));
    if let Some(l) = backup {
        mac.update(&Sha256::digest(l.ct));
    }
    mac.finalize().into_bytes().into()
}

/// The approver's check (§27.4 step 3): the PoP under the record's own keys over this challenge, transcript and
/// record, then the KEM confirmation (over the approver's own ciphertexts) in constant time.
///
/// # Errors
/// `signature-missing` / `bad-encoding` for a malformed PoP, `pop-bad-signature`, `kem-confirm-failed`.
#[allow(clippy::too_many_arguments)]
pub fn verify_enrolment_proof(
    record: &CredentialRecord,
    account_id: &[u8; 16],
    challenge: &[u8; 32],
    transcript: Option<&[u8; 32]>,
    unlock: KemLeg<'_>,
    backup: Option<KemLeg<'_>>,
    pop: Option<&Value>,
    confirm: &[u8],
) -> Result<(), Refusal> {
    if record.kem_backup_pub.is_some() != backup.is_some() {
        return Err(Refusal::KemConfirmFailed);
    }
    let st = pop_statement(
        account_id,
        &record.cred_id,
        &record.record_hash,
        challenge,
        transcript,
    );
    match verify_signature(
        &record.ed_pub,
        &record.mldsa_pub,
        TAG_ENROL_POP,
        st.as_bytes(),
        pop,
    ) {
        Ok(()) => {}
        Err(e @ (Refusal::SignatureMissing | Refusal::BadEncoding)) => return Err(e),
        Err(_) => return Err(Refusal::PopBadSignature),
    }
    let want = kem_confirm(
        account_id,
        &record.cred_id,
        challenge,
        &record.record_hash,
        unlock,
        backup,
    );
    if confirm.len() != want.len() {
        return Err(Refusal::KemConfirmFailed);
    }
    let diff = want.iter().zip(confirm).fold(0u8, |d, (a, b)| d | (a ^ b));
    if diff == 0 {
        Ok(())
    } else {
        Err(Refusal::KemConfirmFailed)
    }
}
