//! The disk-backup manifest (pq-suites.md §31.2 R2; TS `packages/protocol/src/diskBackupManifest.ts`): the box's
//! STK-signed statement of the disk-key backup it deposited. keyd makes it at a keyslot change; the recovery
//! surface and admin phones verify it under the STK the effective head lists before opening the copy.
//!
//! ```text
//! pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
//! manifest = flagship/disk-backup-manifest/v1|accountId|serverId|recipientKeyId|umkEpoch|keyslotGen|pCommit|sealedDigest|issuedAt
//! ```

use flagship_protocol::envelope::KEY_ID_LEN;
use flagship_protocol::parse::encode_lower_hex;
use sha2::{Digest, Sha256};

use crate::account_backup::{ACCOUNT_ID_LEN, PASSPHRASE_LEN};
use crate::error::CryptoError;
use crate::sig::{HybridSigningKey, HybridVerifyingKey};

pub const PURPOSE_DISK_BACKUP_MANIFEST: &str = "flagship/disk-backup-manifest/v1";
pub const TAG_PCOMMIT: &str = "flagship/disk-backup-pcommit/v1";

/// The manifest's fields (ids as raw bytes; the statement writes them as lowercase hex).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskBackupManifest {
    pub account_id: [u8; ACCOUNT_ID_LEN],
    pub server_id: [u8; KEY_ID_LEN],
    pub recipient_key_id: [u8; KEY_ID_LEN],
    pub umk_epoch: u64,
    pub keyslot_gen: u64,
    pub p_commit: [u8; 32],
    pub sealed_digest: [u8; 32],
    pub issued_at: u64,
}

/// Why a manifest was refused, as the shared codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    BadEncoding,
    BadSignature,
    WrongServer,
    BackupGeneration,
    DecryptFailed,
}

impl ManifestError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadEncoding => "bad-encoding",
            Self::BadSignature => "bad-signature",
            Self::WrongServer => "wrong-server",
            Self::BackupGeneration => "backup-generation",
            Self::DecryptFailed => "decrypt-failed",
        }
    }
}

/// The commitment to the passphrase at a keyslot generation.
#[must_use]
pub fn p_commit(
    server_id: &[u8; KEY_ID_LEN],
    keyslot_gen: u64,
    passphrase: &[u8; PASSPHRASE_LEN],
) -> [u8; 32] {
    let mut h = Sha256::new();
    #[allow(clippy::cast_possible_truncation)]
    h.update([TAG_PCOMMIT.len() as u8]);
    h.update(TAG_PCOMMIT.as_bytes());
    h.update(server_id);
    h.update(keyslot_gen.to_be_bytes());
    h.update(passphrase);
    h.finalize().into()
}

/// SHA-256 of the envelope bytes.
#[must_use]
pub fn sealed_digest(sealed: &[u8]) -> [u8; 32] {
    Sha256::digest(sealed).into()
}

/// The signed statement.
///
/// # Errors
/// [`ManifestError::BadEncoding`] for a generation or epoch of 0.
pub fn statement(m: &DiskBackupManifest) -> Result<Vec<u8>, ManifestError> {
    if m.umk_epoch == 0 || m.keyslot_gen == 0 {
        return Err(ManifestError::BadEncoding);
    }
    Ok([
        PURPOSE_DISK_BACKUP_MANIFEST.to_owned(),
        encode_lower_hex(&m.account_id),
        encode_lower_hex(&m.server_id),
        encode_lower_hex(&m.recipient_key_id),
        m.umk_epoch.to_string(),
        m.keyslot_gen.to_string(),
        encode_lower_hex(&m.p_commit),
        encode_lower_hex(&m.sealed_digest),
        m.issued_at.to_string(),
    ]
    .join("|")
    .into_bytes())
}

/// Signs with the STK (`deterministic`: ML-DSA's rnd = 0 variant, vectors only).
///
/// # Errors
/// [`CryptoError::BadSecretKey`] for a zero generation or epoch; the signer's errors.
pub fn sign(
    m: &DiskBackupManifest,
    stk: &HybridSigningKey,
    deterministic: bool,
) -> Result<Vec<u8>, CryptoError> {
    let s = statement(m).map_err(|_| CryptoError::BadSecretKey)?;
    if deterministic {
        stk.sign_deterministic(PURPOSE_DISK_BACKUP_MANIFEST, &s)
    } else {
        stk.sign(PURPOSE_DISK_BACKUP_MANIFEST, &s)
    }
}

/// What the verifier expects, all from its own verified state (R-1): the server's STK as the effective head lists it,
/// the head's recipient key id and `umkEpoch`, the account and server, and the newest generation it has evidence of.
#[derive(Debug)]
pub struct Expect<'a> {
    pub account_id: &'a [u8; ACCOUNT_ID_LEN],
    pub server_id: &'a [u8; KEY_ID_LEN],
    pub stk: &'a HybridVerifyingKey,
    pub recipient_key_id: &'a [u8; KEY_ID_LEN],
    pub umk_epoch: u64,
    pub min_keyslot_gen: Option<u64>,
}

/// Verifies a manifest over the served ciphertext (§31.2 R2 "Verifying a copy"), before opening.
///
/// # Errors
/// [`ManifestError::BadSignature`], [`ManifestError::WrongServer`], [`ManifestError::BadEncoding`] (the fields do
/// not describe this copy or this head), [`ManifestError::BackupGeneration`] (older than the evidence).
pub fn verify(
    m: &DiskBackupManifest,
    signature: &[u8],
    sealed: &[u8],
    e: &Expect<'_>,
) -> Result<(), ManifestError> {
    let s = statement(m)?;
    e.stk
        .verify(PURPOSE_DISK_BACKUP_MANIFEST, &s, signature)
        .map_err(|_| ManifestError::BadSignature)?;
    if &m.server_id != e.server_id {
        return Err(ManifestError::WrongServer);
    }
    if &m.account_id != e.account_id
        || &m.recipient_key_id != e.recipient_key_id
        || m.umk_epoch != e.umk_epoch
    {
        return Err(ManifestError::BadEncoding);
    }
    if m.sealed_digest != sealed_digest(sealed) {
        return Err(ManifestError::BadEncoding);
    }
    if e.min_keyslot_gen.is_some_and(|g| m.keyslot_gen < g) {
        return Err(ManifestError::BackupGeneration);
    }
    Ok(())
}

/// After opening: the plaintext is the passphrase the box committed to.
///
/// # Errors
/// [`ManifestError::DecryptFailed`] otherwise.
pub fn check_passphrase(m: &DiskBackupManifest, passphrase: &[u8]) -> Result<(), ManifestError> {
    let p: &[u8; PASSPHRASE_LEN] = passphrase
        .try_into()
        .map_err(|_| ManifestError::DecryptFailed)?;
    let got = p_commit(&m.server_id, m.keyslot_gen, p);
    if got
        .iter()
        .zip(m.p_commit.iter())
        .fold(0u8, |d, (a, b)| d | (a ^ b))
        == 0
    {
        Ok(())
    } else {
        Err(ManifestError::DecryptFailed)
    }
}

/// keyd's heartbeat report of the disk's keyslot generation (TS `PURPOSE_DISK_KEYSLOT`).
pub const PURPOSE_DISK_KEYSLOT: &str = "flagship/disk-keyslot/v1";

/// `flagship/disk-keyslot/v1|<serverId>|<keyslotGen>|<issuedAt>` (TS `diskKeyslotStatement`).
#[must_use]
pub fn keyslot_statement(
    server_id: &[u8; KEY_ID_LEN],
    keyslot_gen: u64,
    issued_at: u64,
) -> Vec<u8> {
    format!(
        "{PURPOSE_DISK_KEYSLOT}|{}|{keyslot_gen}|{issued_at}",
        encode_lower_hex(server_id)
    )
    .into_bytes()
}
