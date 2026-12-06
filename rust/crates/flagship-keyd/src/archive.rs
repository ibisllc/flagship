//! Server-archive keys held by keyd (plan G6/R6; pq-suites.md §31.3-§31.4, Q01 P24), an op-by-op
//! port of `packages/keyd/src/archive.ts` with the same argument checks in the same order, codes
//! and messages. The daemon makes and opens backups through opaque handles and never holds the
//! content key `CK`: it is random per backup and leaves keyd only inside wraps for the account
//! backup recipient and the credentials the owner granted `backup-open`. Frames are sealed once
//! each, in order from 0, because the nonce is the frame index.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use flagship_crypto::{HybridSealPublicKey, HybridSealSecretKey, SealOptions, open as seal_open, seal as seal_to};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::random;
use crate::obj;
use crate::service::safe_integer;
use crate::wire::{
    Args, ErrorCode, HexBounds, KeydError, KeydResult, decode_hex, hex_arg, no_extra_args,
    str_arg, to_hex,
};

pub const ARCHIVE_MAX_HANDLES: usize = 8;
pub const ARCHIVE_HANDLE_IDLE_MS: i64 = 2 * 60 * 60_000;
pub const ARCHIVE_MAX_FRAME: usize = 1024 * 1024 + 16;
pub const ARCHIVE_MAX_BODY: usize = 256 * 1024;
pub const ARCHIVE_MAX_RECIPIENTS: usize = 65;

const PURPOSE_WRAP: &str = "flagship/server-backup-wrap/v3";
const SALT_DATA: &str = "flagship/server-backup-data/v3";
const SALT_BODY: &str = "flagship/server-backup-body/v3";
const TAG_SLOT: &str = "flagship/server-backup-slot/v3";
const ARGON_M: u32 = 65536;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 4;
const XWING_PUB_LEN: usize = 1216;

struct Handle {
    archive_id: String,
    account_id: String,
    server_id: String,
    content_key: Zeroizing<[u8; 32]>,
    data_key: Zeroizing<[u8; 32]>,
    body_key: Zeroizing<[u8; 32]>,
    next_seal: u64,
    sealed_last: bool,
    used_at: i64,
}

#[derive(Default)]
pub struct ArchiveKeys {
    handles: HashMap<String, Handle>,
}

impl std::fmt::Debug for ArchiveKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveKeys")
            .field("handles", &self.handles.len())
            .finish_non_exhaustive()
    }
}

struct Ids {
    archive_id: String,
    account_id: String,
    server_id: String,
}

fn is_hex_of(s: &str, bytes: usize) -> bool {
    s.len() == bytes.saturating_mul(2) && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn key32(b: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    if let Some(src) = b.get(..32) {
        k.copy_from_slice(src);
    }
    k
}

fn auth_failed() -> KeydError {
    KeydError::failed("authentication failed")
}

fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> KeydResult<Vec<u8>> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| auth_failed())?
        .encrypt(&Nonce::from(*nonce), Payload { msg: plain, aad })
        .map_err(|_| auth_failed())
}

fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> KeydResult<Zeroizing<Vec<u8>>> {
    if ct.len() < 16 {
        return Err(auth_failed());
    }
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| auth_failed())?
        .decrypt(&Nonce::from(*nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| auth_failed())
}

fn frame_nonce(index: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    if let Some(tail) = n.get_mut(4..) {
        tail.copy_from_slice(&index.to_be_bytes());
    }
    n
}

fn nonce12(b: &[u8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    if let Some(src) = b.get(..12) {
        n.copy_from_slice(src);
    }
    n
}

fn index_arg(a: &Args) -> KeydResult<u64> {
    safe_integer(a.get("index"))
        .ok_or_else(|| KeydError::bad_request("index must be a non-negative integer"))
}

fn last_arg(a: &Args) -> KeydResult<bool> {
    match a.get("last") {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(KeydError::bad_request("last must be true or false")),
    }
}

fn id_arg(a: &Args, name: &str, bytes: usize, what: &str) -> KeydResult<String> {
    let id = str_arg(a, name, 64)?;
    if !is_hex_of(id, bytes) {
        return Err(KeydError::bad_request(format!(
            "{name} must be {what} of lowercase hex"
        )));
    }
    Ok(id.to_owned())
}

fn ids_arg(a: &Args) -> KeydResult<Ids> {
    Ok(Ids {
        archive_id: id_arg(a, "archiveId", 16, "16 bytes")?,
        account_id: id_arg(a, "accountId", 16, "16 bytes")?,
        server_id: id_arg(a, "serverId", 32, "32 bytes")?,
    })
}

fn rng_failed() -> KeydError {
    KeydError::failed("no randomness")
}

fn bytes_of(hex: &str) -> Vec<u8> {
    decode_hex(hex).unwrap_or_default()
}

/// `HKDF-SHA256(CK, salt, info = archiveId)`.
fn derive(content_key: &[u8; 32], archive_id: &str, salt: &str) -> KeydResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt.as_bytes()), content_key)
        .expand(&bytes_of(archive_id), out.as_mut())
        .map_err(|_| KeydError::failed("key derivation failed"))?;
    Ok(out)
}

fn frame_aad(archive_id: &str, last: bool) -> Vec<u8> {
    format!("{SALT_DATA}|{archive_id}|{}", u8::from(last)).into_bytes()
}

fn body_aad(h: &Handle) -> Vec<u8> {
    format!(
        "flagship/server-backup-body/v3|{}|{}|{}",
        h.account_id, h.server_id, h.archive_id
    )
    .into_bytes()
}

fn wrap_context(ids: &Ids, role: &str, recipient_id: &str) -> [Vec<u8>; 5] {
    [
        bytes_of(&ids.account_id),
        bytes_of(&ids.server_id),
        bytes_of(&ids.archive_id),
        role.as_bytes().to_vec(),
        bytes_of(recipient_id),
    ]
}

fn refused(code: &str) -> KeydError {
    KeydError::bad_request(format!("a recipient was refused: {code}"))
}

fn passcode_kek(passcode: &str, salt: &[u8]) -> KeydResult<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(ARGON_M, ARGON_T, ARGON_P, Some(32))
        .map_err(|_| KeydError::failed("the passcode settings are damaged"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passcode.as_bytes(), salt, out.as_mut())
        .map_err(|_| KeydError::failed("the passcode could not be stretched"))?;
    Ok(out)
}

impl ArchiveKeys {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now: i64) {
        self.handles
            .retain(|_, h| now.saturating_sub(h.used_at) <= ARCHIVE_HANDLE_IDLE_MS);
    }

    fn open_handle(&mut self, content_key: Zeroizing<[u8; 32]>, ids: Ids, now: i64) -> KeydResult<String> {
        self.prune(now);
        if self.handles.len() >= ARCHIVE_MAX_HANDLES {
            return Err(KeydError::new(
                ErrorCode::RateLimited,
                "too many archive keys are open",
            ));
        }
        let data_key = derive(&content_key, &ids.archive_id, SALT_DATA)?;
        let body_key = derive(&content_key, &ids.archive_id, SALT_BODY)?;
        let h = to_hex(&random::<16>().map_err(|_| rng_failed())?);
        self.handles.insert(
            h.clone(),
            Handle {
                archive_id: ids.archive_id,
                account_id: ids.account_id,
                server_id: ids.server_id,
                content_key,
                data_key,
                body_key,
                next_seal: 0,
                sealed_last: false,
                used_at: now,
            },
        );
        Ok(h)
    }

    fn handle_mut(&mut self, a: &Args, now: i64) -> KeydResult<&mut Handle> {
        self.prune(now);
        let h = str_arg(a, "handle", 32)?;
        let v = self
            .handles
            .get_mut(h)
            .ok_or_else(|| KeydError::not_provisioned("no such archive key"))?;
        v.used_at = now;
        Ok(v)
    }

    pub fn destroy(&mut self) {
        self.handles.clear();
    }

    /// One `archive.*` operation. `kem` is the box receive key (`archive.restoreOpen` needs it).
    ///
    /// # Errors
    /// The same codes and messages as the TS service.
    pub fn handle(
        &mut self,
        op: &str,
        a: &Args,
        now: i64,
        kem: Option<&HybridSealSecretKey>,
    ) -> KeydResult<Args> {
        match op {
            "archive.create" => self.create(a, now),
            "archive.passcodeSlot" => {
                no_extra_args(a, &["handle", "passcode"])?;
                let h = self.handle_mut(a, now)?;
                let passcode = str_arg(a, "passcode", 256)?;
                // The Rust keyd stretches only plain ASCII: NFC would need Unicode tables it does not carry.
                if !passcode.is_ascii() {
                    return Err(KeydError::bad_request(
                        "this keyd takes only a plain ASCII passcode",
                    ));
                }
                let salt = random::<16>().map_err(|_| rng_failed())?;
                let nonce = random::<12>().map_err(|_| rng_failed())?;
                let kek = passcode_kek(passcode.trim(), &salt)?;
                let aad = [
                    TAG_SLOT.to_owned(),
                    "passcode".to_owned(),
                    h.archive_id.clone(),
                    "argon2id".to_owned(),
                    format!("m={ARGON_M}"),
                    format!("t={ARGON_T}"),
                    format!("p={ARGON_P}"),
                    to_hex(&salt),
                ]
                .join("|");
                let wrapped = seal(&kek, &nonce, aad.as_bytes(), h.content_key.as_ref())?;
                Ok(obj! {
                    "slot" => Value::Object(obj! {
                        "kind" => "passcode",
                        "kdf" => Value::Object(obj! {
                            "algo" => "argon2id", "m" => ARGON_M, "t" => ARGON_T, "p" => ARGON_P,
                            "saltHex" => to_hex(&salt),
                        }),
                        "nonceHex" => to_hex(&nonce),
                        "wrappedHex" => to_hex(&wrapped),
                    }),
                })
            }
            "archive.import" => {
                no_extra_args(a, &["archiveId", "accountId", "serverId", "key"])?;
                let ids = ids_arg(a)?;
                let key = key32(&Zeroizing::new(hex_arg(a, "key", HexBounds::exact(32))?));
                Ok(obj! { "handle" => self.open_handle(key, ids, now)? })
            }
            "archive.restoreOpen" => self.restore_open(a, now, kem),
            "archive.sealFrame" => {
                no_extra_args(a, &["handle", "index", "last", "plain"])?;
                let h = self.handle_mut(a, now)?;
                let index = index_arg(a)?;
                let last = last_arg(a)?;
                let plain = Zeroizing::new(hex_arg(a, "plain", HexBounds::max(ARCHIVE_MAX_FRAME))?);
                if h.sealed_last || index != h.next_seal {
                    return Err(KeydError::forbidden(
                        "frames are sealed once each, in order",
                    ));
                }
                let frame = seal(&h.data_key, &frame_nonce(index), &frame_aad(&h.archive_id, last), &plain)?;
                h.next_seal = index.saturating_add(1);
                if last {
                    h.sealed_last = true;
                }
                Ok(obj! { "frame" => to_hex(&frame) })
            }
            "archive.openFrame" => {
                no_extra_args(a, &["handle", "index", "last", "frame"])?;
                let h = self.handle_mut(a, now)?;
                let index = index_arg(a)?;
                let last = last_arg(a)?;
                let frame = hex_arg(
                    a,
                    "frame",
                    HexBounds::range(16, ARCHIVE_MAX_FRAME.saturating_add(16)),
                )?;
                let plain = open(&h.data_key, &frame_nonce(index), &frame_aad(&h.archive_id, last), &frame)?;
                Ok(obj! { "plain" => to_hex(&plain) })
            }
            "archive.sealBody" => {
                no_extra_args(a, &["handle", "body"])?;
                let h = self.handle_mut(a, now)?;
                let body = Zeroizing::new(hex_arg(a, "body", HexBounds::max(ARCHIVE_MAX_BODY))?);
                let nonce = random::<12>().map_err(|_| rng_failed())?;
                let sealed = seal(&h.body_key, &nonce, &body_aad(h), &body)?;
                Ok(obj! { "nonce" => to_hex(&nonce), "sealed" => to_hex(&sealed) })
            }
            "archive.openBody" => {
                no_extra_args(a, &["handle", "nonce", "sealed"])?;
                let h = self.handle_mut(a, now)?;
                let nonce = hex_arg(a, "nonce", HexBounds::exact(12))?;
                let sealed = hex_arg(
                    a,
                    "sealed",
                    HexBounds::range(16, ARCHIVE_MAX_BODY.saturating_add(16)),
                )?;
                let body = open(&h.body_key, &nonce12(&nonce), &body_aad(h), &sealed)?;
                Ok(obj! { "body" => to_hex(&body) })
            }
            "archive.close" => {
                no_extra_args(a, &["handle"])?;
                let h = str_arg(a, "handle", 32)?;
                Ok(obj! { "closed" => self.handles.remove(h).is_some() })
            }
            _ => Err(KeydError::new(ErrorCode::UnknownOp, "unknown operation")),
        }
    }

    fn create(&mut self, a: &Args, now: i64) -> KeydResult<Args> {
        no_extra_args(a, &["archiveId", "accountId", "serverId", "issuedAt", "recipients"])?;
        let ids = ids_arg(a)?;
        let issued_at = safe_integer(a.get("issuedAt"))
            .ok_or_else(|| KeydError::bad_request("issuedAt must be a time"))?;
        let list = match a.get("recipients") {
            Some(Value::Array(r)) if !r.is_empty() && r.len() <= ARCHIVE_MAX_RECIPIENTS => r,
            _ => {
                return Err(KeydError::bad_request(
                    "recipients must be a list of backup recipients",
                ));
            }
        };
        let content_key = Zeroizing::new(random::<32>().map_err(|_| rng_failed())?);
        let mut wraps: Vec<Value> = Vec::with_capacity(list.len());
        let mut accounts = 0usize;
        for r in list {
            let Value::Object(o) = r else {
                return Err(KeydError::bad_request(
                    "recipients must be a list of backup recipients",
                ));
            };
            no_extra_args(o, &["role", "recipientId", "pub"])?;
            let role = match o.get("role") {
                Some(Value::String(s)) if s == "account" || s == "credential" => s.as_str(),
                _ => return Err(KeydError::bad_request("role must be account or credential")),
            };
            if role == "account" {
                accounts = accounts.saturating_add(1);
            }
            let recipient_id = id_arg(o, "recipientId", 32, "32 bytes")?;
            let pub_bytes = hex_arg(o, "pub", HexBounds::range(XWING_PUB_LEN, XWING_PUB_LEN))?;
            let pk = HybridSealPublicKey::from_bytes(&pub_bytes).map_err(|_| refused("bad-public-key"))?;
            let sender: [u8; 32] = bytes_of(&ids.server_id)
                .try_into()
                .map_err(|_| refused("bad-encoding"))?;
            let opts = SealOptions {
                purpose: PURPOSE_WRAP,
                sender_key_id: sender,
                issued_at,
                expires_at: None,
                installation_id: None,
                authority_generation: None,
                session_nonce: None,
                policy_digest: None,
            };
            let ctx = wrap_context(&ids, role, &recipient_id);
            let refs: Vec<&[u8]> = ctx.iter().map(Vec::as_slice).collect();
            let sealed = seal_to(&pk, &opts, &refs, content_key.as_ref())
                .map_err(|_| KeydError::failed("the backup could not be wrapped"))?;
            let key_id = to_hex(&pk.key_id());
            wraps.push(Value::Object(if role == "account" {
                obj! { "kind" => "account", "recipientKeyId" => key_id, "sealedHex" => to_hex(&sealed) }
            } else {
                obj! { "kind" => "credential", "credId" => recipient_id, "recipientKeyId" => key_id, "sealedHex" => to_hex(&sealed) }
            }));
        }
        if accounts != 1 {
            return Err(KeydError::bad_request(
                "exactly one account recipient is required",
            ));
        }
        let handle = self.open_handle(content_key, ids, now)?;
        Ok(obj! { "handle" => handle, "wraps" => wraps })
    }

    fn restore_open(
        &mut self,
        a: &Args,
        now: i64,
        kem: Option<&HybridSealSecretKey>,
    ) -> KeydResult<Args> {
        no_extra_args(
            a,
            &["archiveId", "accountId", "serverId", "archiveDigest", "keyEnvelopeDigest", "envelope"],
        )?;
        let ids = ids_arg(a)?;
        let archive_digest = id_arg(a, "archiveDigest", 32, "32 bytes")?;
        let key_envelope_digest = id_arg(a, "keyEnvelopeDigest", 32, "32 bytes")?;
        let envelope_hex = str_arg(a, "envelope", 16384)?;
        let kem = kem.ok_or_else(|| KeydError::not_provisioned("no receive key provisioned"))?;
        let mismatch = || KeydError::failed("restore-mismatch");
        if envelope_hex.is_empty()
            || !envelope_hex.len().is_multiple_of(2)
            || !envelope_hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(mismatch());
        }
        let sealed = bytes_of(envelope_hex);
        if to_hex(&Sha256::digest(&sealed)) != key_envelope_digest {
            return Err(mismatch());
        }
        let ctx: [Vec<u8>; 5] = [
            bytes_of(&ids.account_id),
            bytes_of(&ids.server_id),
            bytes_of(&ids.archive_id),
            b"restore".to_vec(),
            bytes_of(&archive_digest),
        ];
        let refs: Vec<&[u8]> = ctx.iter().map(Vec::as_slice).collect();
        let opened = seal_open(kem, PURPOSE_WRAP, &refs, &sealed).map_err(|_| mismatch())?;
        if opened.plaintext.len() != 32 {
            return Err(KeydError::failed("decrypt-failed"));
        }
        let sender = to_hex(&opened.header.sender_key_id);
        let key = key32(&opened.plaintext);
        Ok(obj! { "handle" => self.open_handle(key, ids, now)?, "senderId" => sender })
    }
}
