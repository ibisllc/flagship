//! The account backup recipient and the disk-key backup (pq-suites.md §31.1-§31.2; TS
//! `packages/protocol/src/accountBackupRecipient.ts`). keyd seals with it at a keyslot change and a
//! `umk-rotate`; the recovery surface opens with it.
//!
//! ```text
//! PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
//! seed = HKDF-Expand-SHA256(PRK, "flagship/disk-backup/x-wing/v1", 32)
//! sealed = hybrid-seal/v1 to X-Wing(seed), purpose "flagship/disk-backup/v3", sender key id = serverId,
//!          context [accountId(16), serverId(32), u16be(3), recipientKeyId(32)], plaintext = P (64)
//! ```

use flagship_protocol::EnvelopeHeader;
use flagship_protocol::envelope::KEY_ID_LEN;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::seal::{
    ENCAPSULATION_RANDOMNESS_LEN, HybridSealPublicKey, HybridSealSecretKey, SECRET_KEY_LEN,
    SealOptions, open, seal, seal_with_randomness,
};

pub const RECIPIENT_INFO: &str = "flagship/disk-backup/x-wing/v1";
pub const PURPOSE_DISK_BACKUP_V3: &str = "flagship/disk-backup/v3";
pub const FORMAT_VERSION: u16 = 3;
pub const PASSPHRASE_LEN: usize = 64;
pub const ACCOUNT_ID_LEN: usize = 16;

/// The recipient's X-Wing seed from the UMK.
///
/// # Errors
/// Never in practice (HKDF-Expand of 32 bytes).
pub fn derive_seed(umk: &[u8; 32]) -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>, CryptoError> {
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    Hkdf::<Sha256>::new(Some(&[0u8; 32]), umk)
        .expand(RECIPIENT_INFO.as_bytes(), seed.as_mut())
        .map_err(|_| CryptoError::BadSecretKey)?;
    Ok(seed)
}

/// The recipient key pair for a UMK.
///
/// # Errors
/// [`CryptoError::BadSecretKey`] if the derived key is unusable.
pub fn recipient_secret(umk: &[u8; 32]) -> Result<HybridSealSecretKey, CryptoError> {
    HybridSealSecretKey::from_seed(&*derive_seed(umk)?)
}

/// A sealer's check of a recipient it was handed: a valid X-Wing key whose id is the stated id.
///
/// # Errors
/// [`CryptoError::BadPublicKey`] for an invalid key or another id.
pub fn check_recipient(
    key_id: &[u8; KEY_ID_LEN],
    xwing_pub: &[u8],
) -> Result<HybridSealPublicKey, CryptoError> {
    let pk = HybridSealPublicKey::from_bytes(xwing_pub)?;
    if &pk.key_id() != key_id {
        return Err(CryptoError::BadPublicKey);
    }
    Ok(pk)
}

fn context(
    account_id: &[u8; ACCOUNT_ID_LEN],
    server_id: &[u8; KEY_ID_LEN],
    recipient_id: &[u8; KEY_ID_LEN],
) -> [Vec<u8>; 4] {
    [
        account_id.to_vec(),
        server_id.to_vec(),
        FORMAT_VERSION.to_be_bytes().to_vec(),
        recipient_id.to_vec(),
    ]
}

/// Seals the disk passphrase for the account. `eseed` is for vectors only.
///
/// # Errors
/// The hybrid seal's errors.
pub fn seal_disk_backup(
    recipient: &HybridSealPublicKey,
    account_id: &[u8; ACCOUNT_ID_LEN],
    server_id: &[u8; KEY_ID_LEN],
    issued_at: u64,
    passphrase: &[u8; PASSPHRASE_LEN],
    eseed: Option<&[u8; ENCAPSULATION_RANDOMNESS_LEN]>,
) -> Result<Vec<u8>, CryptoError> {
    let opts = SealOptions {
        purpose: PURPOSE_DISK_BACKUP_V3,
        sender_key_id: *server_id,
        issued_at,
        expires_at: None,
        installation_id: None,
        authority_generation: None,
        session_nonce: None,
        policy_digest: None,
    };
    let ctx = context(account_id, server_id, &recipient.key_id());
    let refs: [&[u8]; 4] = [&ctx[0], &ctx[1], &ctx[2], &ctx[3]];
    match eseed {
        Some(e) => seal_with_randomness(recipient, &opts, &refs, passphrase, e),
        None => seal(recipient, &opts, &refs, passphrase),
    }
}

/// Opens a disk-key backup for the account and server the caller expects (from its verified state).
///
/// # Errors
/// [`CryptoError::DecryptFailed`] for another account, server or UMK, or a tampered copy; the envelope's errors.
pub fn open_disk_backup(
    umk: &[u8; 32],
    account_id: &[u8; ACCOUNT_ID_LEN],
    server_id: &[u8; KEY_ID_LEN],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (header, _, _) = EnvelopeHeader::decode_envelope(sealed)?;
    if &header.sender_key_id != server_id {
        return Err(CryptoError::DecryptFailed);
    }
    let sk = recipient_secret(umk)?;
    let ctx = context(account_id, server_id, &sk.public_key().key_id());
    let refs: [&[u8]; 4] = [&ctx[0], &ctx[1], &ctx[2], &ctx[3]];
    let opened = open(&sk, PURPOSE_DISK_BACKUP_V3, &refs, sealed).map_err(|e| match e {
        CryptoError::RecipientMismatch => CryptoError::DecryptFailed,
        other => other,
    })?;
    if opened.plaintext.len() != PASSPHRASE_LEN {
        return Err(CryptoError::DecryptFailed);
    }
    Ok(opened.plaintext)
}
