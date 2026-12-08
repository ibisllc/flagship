//! The operations keyd answers, an op-by-op port of `packages/keyd/src/service.ts`. The order
//! of argument checks follows the TS evaluation order, so the same bad request gets the same
//! error code from either backend.

use std::path::PathBuf;

use ed25519_dalek::Signer;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::acme::{AcmeAccount, AcmeRequest};
use crate::crypto::{Key32, gcm_open, gcm_seal, hkdf32, hmac_sha256, open_sealed, sha256};
use crate::files::save_key_file;
use crate::obj;
use crate::policy::{
    BOX_SIGN_PURPOSES, SWK_HKDF_LABELS, UNSEAL_PURPOSES, box_kem_binding_ok, check_sign,
    check_sign_with, is_disk_rekey_key, is_pairing_order, is_service_id,
};
use crate::tls::{
    ActivateSlot, Clock, TLS_SLOTS, TlsKeys, is_ecdhe_params, system_clock,
    tls12_server_signed_message, tls13_server_signed_message,
};
use crate::wire::{
    Args, ErrorCode, HexBounds, KEYD_PROTOCOL_VERSION, KeydError, KeydResult, PEM_MAX, hex_arg,
    no_extra_args, pem_arg, str_arg, string_list, to_hex,
};
use flagship_crypto::{HybridSealSecretKey, HybridSigningKey};
use flagship_protocol::parse::{TagNamespace, validate_purpose_tag};

const GOSSIP_TAG: &str = "flagship/gossip/v2|";
const ACCESS_SYNC_TAG: &str = "flagship/access-sync/v1|";
const ACCESS_SYNC_KEY_INFO: &[u8] = b"flagship/access-sync/key/v1";
const MAX_MAC_BYTES: usize = 64 * 1024;
const APP_COPY_ENV_PREFIX: &[u8] = b"flagship/app-copy-env/v1|";
const BULK: usize = 3 * 1024 * 1024;

const VAULT_REQUEST: &str = "flagship/vault-request/v1";

fn vault_writer_message(args: &Args, public: &str) -> KeydResult<String> {
    let invalid = || KeydError::bad_request("invalid Vault writer request");
    let string = |field| args.get(field).and_then(Value::as_str).ok_or_else(invalid);
    let id = |text: &str| {
        text.len() == 32
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let vault = string("vaultId")?;
    let op = string("op")?;
    let slot = string("slot")?;
    let object = string("object")?;
    let arg = string("arg")?;
    let issued_at = args
        .get("issuedAt")
        .and_then(Value::as_u64)
        .filter(|&time| time <= 9_007_199_254_740_991)
        .ok_or_else(invalid)?;
    let uses_object = matches!(
        op,
        "upload-start" | "upload-part" | "upload-complete" | "upload-abort" | "delete"
    );
    if !id(vault)
        || (!uses_object && !matches!(op, "status" | "list"))
        || (uses_object && (!id(slot) || !id(object)))
        || (!uses_object && !object.is_empty())
        || (!slot.is_empty() && !id(slot))
        || arg.len() > 128
        || !arg
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
    {
        return Err(invalid());
    }
    Ok(format!(
        "{VAULT_REQUEST}|{vault}|{public}|{op}|{slot}|{object}|{arg}|{issued_at}"
    ))
}

const VAULT_WRITE_V3: &str = "flagship/vault-write/v3";
fn vault_write_v3_message(args: &Args, public: &str) -> KeydResult<String> {
    let invalid = || KeydError::bad_request("invalid Vault writer request");
    let string = |field| args.get(field).and_then(Value::as_str).ok_or_else(invalid);
    let field = |name, size| {
        hex_arg(args, name, HexBounds::exact(size))
            .map(|v| to_hex(&v))
            .map_err(|_| invalid())
    };
    let op = string("op")?;
    let target = string("target")?;
    let issued_at = args
        .get("issuedAt")
        .and_then(Value::as_u64)
        .filter(|&time| time <= 9_007_199_254_740_991)
        .ok_or_else(invalid)?;
    if !matches!(
        op,
        "upload-start" | "upload-part" | "upload-complete" | "upload-abort" | "delete"
    ) || target.is_empty()
        || target.len() > 1024
        || target
            .chars()
            .any(|c| c <= '\u{1f}' || c == '\u{7f}' || c == '|')
    {
        return Err(invalid());
    }
    Ok(format!(
        "{VAULT_WRITE_V3}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        field("vaultId", 16)?,
        field("genesisDigest", 32)?,
        field("grantId", 16)?,
        field("headDigest", 32)?,
        public,
        field("permissionsDigest", 32)?,
        field("operationId", 16)?,
        op,
        target,
        field("payloadDigest", 32)?,
        issued_at
    ))
}

/// Where provisioned keys are written (`fileKeyStore`); `None` keeps them in memory only.
pub type KeyStoreDir = Option<PathBuf>;

pub struct KeydService {
    signing: Option<ed25519_dalek::SigningKey>,
    pub_hex: String,
    /// The STK AND its ML-DSA-65 key (`identity-mldsa.key`), for `sign.hybrid`.
    hybrid: Option<HybridSigningKey>,
    vault_writer: Option<HybridSigningKey>,
    vault_writer_seed: Option<Key32>,
    mldsa_pub_hex: Option<String>,
    /// The box's X-Wing receive key (`identity-kem.key`, boxKem.ts): the SWK, the CGK, their re-keys
    /// and a disk re-key's passphrase arrive hybrid-sealed to it.
    kem: Option<HybridSealSecretKey>,
    kem_pub_hex: Option<String>,
    kem_key_id_hex: Option<String>,
    swk: Option<Key32>,
    cgk: Option<Key32>,
    /// SWKs an account-key change replaced (`swk-retired.key`), oldest first: opened, never sealed with.
    swk_retired: Vec<Key32>,
    /// TS `ownerKeyPath`: the account key and admin root keyd followed past the ceremony's (rekey.rs).
    owner_key_path: Option<PathBuf>,
    owner_key: Option<crate::rekey::OwnerKeyState>,
    store: KeyStoreDir,
    tls: Option<TlsKeys>,
    acme: Option<AcmeAccount>,
    /// TS `owner`: the owner's account key and this box's name, pinned by root at the boot
    /// ceremony (`owner.json` + `policy.json`); a sealed delivery must be signed under it.
    owner: Option<(ed25519_dalek::VerifyingKey, String)>,
    /// The admin root from `owner.json` (`adminRootPubHex`), when the account has one.
    admin_root_hex: Option<String>,
    /// TS `ceremony`: the boot ceremony's one-time token and until when it lets a raw key in.
    ceremony: Option<(Key32, i64)>,
    /// Where `policy.json` lives, so an owner-signed move to another name can be kept.
    state_dir: Option<std::path::PathBuf>,
    clock: Clock,
    /// Server-archive keys (archive.rs): the deposited account keys and the open content keys.
    archive: crate::archive::ArchiveKeys,
    /// What keyd keeps of the owner's revocations and rank orders; `None` when `revocations.json`
    /// is unreadable (every master assertion is then refused rather than forgetting one).
    held: Option<crate::revocations::HeldRevocations>,
    held_path: Option<PathBuf>,
    /// TS `caKeysPath` / `revocationListPath`: root's CA keys and the newest `.com` list's time.
    ca_keys_path: Option<PathBuf>,
    list_path: Option<PathBuf>,
    list_at: Option<i64>,
    /// TS `orgPinPath`: the org this box belongs to and the org CGK version keyd holds (`org.json`).
    org_pin_path: Option<PathBuf>,
    org_pin: Option<crate::org_cgk::OrgCgkPin>,
    /// TS `authorityPinPath`: the account whose chain decides the `/boot` projection (`authority.json`).
    authority_pin_path: Option<PathBuf>,
    authority_pin: Option<crate::authority::AuthorityPin>,
    receipt_ca_pin: Option<Vec<String>>,
    /// TS `bootSharePath`: the disk passphrase and boot share (`boot-share.json`).
    boot_share_path: Option<PathBuf>,
    /// `Err(())`: the file exists but does not parse; every boot-share operation is refused.
    boot_share: Result<Option<crate::boot_share::BootShareState>, ()>,
}

impl std::fmt::Debug for KeydService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeydService")
            .field("public_key", &self.pub_hex)
            .field("has_swk", &self.swk.is_some())
            .field("has_cgk", &self.cgk.is_some())
            .finish_non_exhaustive()
    }
}

pub struct Handled {
    pub result: Args,
    pub purpose: Option<String>,
}

impl std::fmt::Debug for Handled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handled")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

fn done(result: Args) -> KeydResult<Handled> {
    Ok(Handled {
        result,
        purpose: None,
    })
}

fn auth_failed() -> KeydError {
    KeydError::failed("authentication failed")
}

fn key32(b: &[u8]) -> Key32 {
    let mut k = Zeroizing::new([0u8; 32]);
    if let Some(src) = b.get(..32) {
        k.copy_from_slice(src);
    }
    k
}

impl KeydService {
    pub fn new(
        identity_seed: &[u8; 32],
        swk: Option<Key32>,
        cgk: Option<Key32>,
        store: KeyStoreDir,
        tls: Option<TlsKeys>,
        acme: Option<AcmeAccount>,
    ) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(identity_seed);
        let pub_hex = to_hex(signing.verifying_key().as_bytes());
        Self {
            signing: Some(signing),
            pub_hex,
            hybrid: None,
            vault_writer: None,
            vault_writer_seed: None,
            mldsa_pub_hex: None,
            kem: None,
            kem_pub_hex: None,
            kem_key_id_hex: None,
            swk,
            cgk,
            swk_retired: Vec::new(),
            owner_key_path: None,
            owner_key: None,
            store,
            tls,
            acme,
            owner: None,
            admin_root_hex: None,
            ceremony: None,
            state_dir: None,
            clock: system_clock(),
            archive: crate::archive::ArchiveKeys::new(),
            held: Some(crate::revocations::HeldRevocations::default()),
            held_path: None,
            ca_keys_path: None,
            list_path: None,
            list_at: None,
            org_pin_path: None,
            org_pin: None,
            authority_pin_path: None,
            authority_pin: None,
            receipt_ca_pin: None,
            boot_share_path: None,
            boot_share: Ok(None),
        }
    }

    /// The SWKs an account-key change replaced (`swk-retired.key`), oldest first.
    #[must_use]
    pub fn with_swk_retired(mut self, keys: Vec<Key32>) -> Self {
        self.swk_retired = keys;
        self
    }

    /// TS `ownerKeyPath` (`owner-key.json`): an account-key change keyd verified after the boot
    /// ceremony overrides the ceremony's anchor. Call after `with_owner` and `with_admin_root`.
    #[must_use]
    pub fn with_owner_key(mut self, path: PathBuf) -> Self {
        self.owner_key = crate::rekey::OwnerKeyState::load(&path);
        if let (Some(state), Some((_, fqdn))) = (&self.owner_key, &self.owner) {
            let key = crate::crypto::from_hex(&state.irk_pub_hex)
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
            if let Some(k) = key {
                self.owner = Some((k, fqdn.clone()));
                self.admin_root_hex = Some(state.admin_root_pub_hex.clone());
            }
        }
        self.owner_key_path = Some(path);
        self
    }

    fn save_owner_key(&mut self, next: crate::rekey::OwnerKeyState) -> KeydResult<()> {
        if let Some(path) = &self.owner_key_path {
            crate::files::write_atomic(path, next.to_json().as_bytes(), 0o600)
                .map_err(|_| KeydError::failed("internal error"))?;
        }
        self.owner_key = Some(next);
        Ok(())
    }

    /// The box's first SWK: derivations that must survive an SWK re-key (app member ids, TLS-at-rest).
    fn identity_swk(&self) -> KeydResult<&[u8; 32]> {
        match self.swk_retired.first() {
            Some(k) => Ok(k),
            None => self.swk(),
        }
    }

    /// The current SWK, then the replaced ones, newest first (TS `#withAnySwk`).
    fn swks_to_open(&self) -> KeydResult<Vec<&[u8; 32]>> {
        let mut keys: Vec<&[u8; 32]> = vec![self.swk()?];
        keys.extend(self.swk_retired.iter().rev().map(|k| &**k));
        Ok(keys)
    }

    /// Where `org.json` lives (TS `orgPinPath`); a missing or damaged one pins nothing.
    #[must_use]
    pub fn with_org_pin(mut self, path: PathBuf) -> Self {
        self.org_pin = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| crate::org_cgk::check_pin(&v).ok());
        self.org_pin_path = Some(path);
        self
    }

    /// Where `authority.json` lives (TS `authorityPinPath`); a missing or damaged one pins nothing.
    #[must_use]
    pub fn with_authority_pin(mut self, path: PathBuf) -> Self {
        self.authority_pin = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| crate::authority::check_pin(&v).ok());
        self.authority_pin_path = Some(path);
        self
    }

    /// Where `boot-share.json` lives (TS `bootSharePath`); a damaged one refuses every boot-share operation.
    #[must_use]
    pub fn with_boot_share(mut self, path: PathBuf) -> Self {
        self.boot_share = match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
            Ok(t) => serde_json::from_str::<Value>(&t)
                .ok()
                .and_then(|v| crate::boot_share::check_state(&v).ok())
                .map(Some)
                .ok_or(()),
        };
        self.boot_share_path = Some(path);
        self
    }

    fn save_boot_share(&mut self, st: crate::boot_share::BootShareState) -> KeydResult<()> {
        if let Some(path) = &self.boot_share_path {
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, crate::boot_share::state_json(&st))
                .and_then(|()| std::fs::rename(&tmp, path))
                .map_err(|_| KeydError::failed("internal error"))?;
        }
        self.boot_share = Ok(Some(st));
        Ok(())
    }

    fn boot_share_or_err(&self) -> KeydResult<crate::boot_share::BootShareState> {
        match &self.boot_share {
            Err(()) => Err(KeydError::forbidden("the boot share file is unreadable")),
            Ok(None) => Err(KeydError::forbidden("no-boot-share")),
            Ok(Some(s)) => Ok(s.clone()),
        }
    }

    fn authority_failure(&mut self, e: crate::authority::AuthorityError) -> KeydError {
        let malformed = e.code == "malformed";
        if let Some(p) = e.pin
            && let Err(x) = self.save_authority_pin(*p)
        {
            return x;
        }
        if malformed {
            KeydError::bad_request(e.message)
        } else {
            KeydError::forbidden(e.code)
        }
    }

    fn save_authority_pin(&mut self, pin: crate::authority::AuthorityPin) -> KeydResult<()> {
        if let Some(path) = &self.authority_pin_path {
            let parent = path
                .parent()
                .ok_or_else(|| KeydError::failed("internal error"))?;
            crate::files::write_atomic(path, crate::authority::pin_json(&pin).as_bytes(), 0o600)
                .and_then(|()| std::fs::File::open(parent)?.sync_all())
                .map_err(|_| KeydError::failed("internal error"))?;
        }
        self.authority_pin = Some(pin);
        Ok(())
    }

    fn save_org_pin(&mut self, pin: crate::org_cgk::OrgCgkPin) -> KeydResult<()> {
        if let Some(path) = &self.org_pin_path {
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, crate::org_cgk::pin_json(&pin))
                .and_then(|()| std::fs::rename(&tmp, path))
                .map_err(|_| KeydError::failed("internal error"))?;
        }
        self.org_pin = Some(pin);
        Ok(())
    }

    /// Where root's CA keys (`ca-keys.json`) and the newest list's time (`revocation-list.json`) live.
    #[must_use]
    pub fn with_revocation_list(mut self, ca_keys: PathBuf, list: PathBuf) -> Self {
        self.list_at = crate::revocation_list::load_list_at(&list);
        self.ca_keys_path = Some(ca_keys);
        self.list_path = Some(list);
        self
    }

    /// Where keyd keeps the owner's revocations and rank orders (`revocations.json` in keyd's state).
    #[must_use]
    pub fn with_revocations(mut self, path: PathBuf) -> Self {
        self.held = crate::revocations::HeldRevocations::load(Some(&path));
        self.held_path = Some(path);
        self
    }

    fn held(&self) -> KeydResult<&crate::revocations::HeldRevocations> {
        self.held.as_ref().ok_or_else(|| {
            KeydError::failed("keyd's revocations file is damaged, so it signs no master assertion")
        })
    }

    /// The owner key root a sealed SWK/CGK delivery must be signed by (TS `owner`). An
    /// unparsable key or an empty name leaves no owner pinned, so no delivery is accepted.
    #[must_use]
    pub fn with_owner(mut self, irk_pub_hex: &str, server_fqdn: &str) -> Self {
        let key = (irk_pub_hex.len() == 64)
            .then(|| crate::crypto::from_hex(irk_pub_hex))
            .flatten()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
        self.owner = key
            .filter(|_| !server_fqdn.is_empty())
            .map(|k| (k, server_fqdn.to_lowercase()));
        self
    }

    /// keyd's state directory (`policy.json` is rewritten there when the owner moves the box to another name).
    #[must_use]
    pub fn with_state_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.state_dir = Some(dir);
        self
    }

    /// The admin root `owner.json` pins (TS `owner.adminRootPubHex`); anything but 64 hex is none.
    #[must_use]
    pub fn with_admin_root(mut self, admin_root_pub_hex: Option<&str>) -> Self {
        self.admin_root_hex = admin_root_pub_hex
            .filter(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            })
            .map(str::to_owned);
        self
    }

    /// The boot ceremony's token and its end, epoch ms (TS `ceremony`), read with `clock`.
    #[must_use]
    pub fn with_ceremony(mut self, token: Key32, not_after: i64, clock: Clock) -> Self {
        self.ceremony = Some((token, not_after));
        self.clock = clock;
        self
    }

    pub fn public_key_hex(&self) -> &str {
        &self.pub_hex
    }

    /// Adds the STK's ML-DSA-65 seed (TS `pqSeed`), so `pq.status` and `sign.hybrid` answer.
    ///
    /// # Errors
    /// A message when the seeds do not make a valid hybrid key.
    pub fn with_pq_seed(mut self, pq_seed: &[u8; 32]) -> Result<Self, String> {
        let stk = Zeroizing::new(self.stk().map_err(|e| e.message)?.to_bytes());
        let key = HybridSigningKey::from_seeds(&stk, pq_seed).map_err(|e| e.to_string())?;
        let ml = key
            .verifying_key()
            .as_bytes()
            .get(32..)
            .map(to_hex)
            .ok_or("bad hybrid key")?;
        self.mldsa_pub_hex = Some(ml);
        self.hybrid = Some(key);
        Ok(self)
    }

    /// Adds the Vault writer key from keyd's independent seed.
    ///
    /// # Errors
    /// A message when the derived seeds do not make a valid hybrid key.
    pub fn with_vault_writer_seed(mut self, seed: &[u8; 32]) -> Result<Self, String> {
        let ed = hkdf32(seed, &[], b"flagship/keyd/vault-writer-ed/v1");
        let mldsa = hkdf32(seed, &[], b"flagship/keyd/vault-writer-mldsa/v1");
        self.vault_writer =
            Some(HybridSigningKey::from_seeds(&ed, &mldsa).map_err(|e| e.to_string())?);
        self.vault_writer_seed = Some(Zeroizing::new(*seed));
        Ok(self)
    }

    /// Adds the box's X-Wing receive-key seed (TS `kemSeed`, boxKem.ts).
    ///
    /// # Errors
    /// A message when the seed does not make a valid key.
    pub fn with_kem_seed(mut self, kem_seed: &[u8; 32]) -> Result<Self, String> {
        let key = HybridSealSecretKey::from_seed(kem_seed).map_err(|e| e.to_string())?;
        self.kem_pub_hex = Some(to_hex(key.public_key().as_bytes()));
        self.kem_key_id_hex = Some(to_hex(&key.public_key().key_id()));
        self.kem = Some(key);
        Ok(self)
    }

    /// Opens a seal to the receive key (boxKem.ts `openAtBox`): purpose, context `[domain]` or
    /// `[domain, epoch]`. Any failure past the inputs is "could not open".
    fn open_at_box(
        &self,
        purpose: &str,
        domain: &str,
        epoch: Option<u64>,
        sealed: &[u8],
        failure: &'static str,
    ) -> KeydResult<Zeroizing<Vec<u8>>> {
        let kem = self
            .kem
            .as_ref()
            .ok_or_else(|| KeydError::not_provisioned("no receive key provisioned"))?;
        let epoch_text = epoch.map(|e| e.to_string());
        let mut ctx: Vec<&[u8]> = vec![domain.as_bytes()];
        if let Some(e) = &epoch_text {
            ctx.push(e.as_bytes());
        }
        flagship_crypto::open(kem, purpose, &ctx, sealed)
            .map(|o| o.plaintext)
            .map_err(|_| KeydError::failed(failure))
    }

    /// Drop every key (each type zeroizes itself on drop).
    pub fn destroy(&mut self) {
        self.vault_writer = None;
        self.vault_writer_seed = None;
        self.signing = None;
        self.hybrid = None;
        self.kem = None;
        self.swk = None;
        self.cgk = None;
        if let Some(t) = &mut self.tls {
            t.destroy();
        }
        if let Some(a) = &mut self.acme {
            a.destroy();
        }
        self.archive.destroy();
    }

    fn stk(&self) -> KeydResult<&ed25519_dalek::SigningKey> {
        self.signing
            .as_ref()
            .ok_or_else(|| KeydError::failed("internal error"))
    }
    fn mldsa_pub_hex(&self) -> KeydResult<&str> {
        self.mldsa_pub_hex
            .as_deref()
            .ok_or_else(|| KeydError::not_provisioned("no ML-DSA key provisioned"))
    }
    fn swk(&self) -> KeydResult<&[u8; 32]> {
        self.swk
            .as_deref()
            .ok_or_else(|| KeydError::not_provisioned("no SWK provisioned"))
    }
    fn cgk(&self) -> KeydResult<&[u8; 32]> {
        self.cgk
            .as_deref()
            .ok_or_else(|| KeydError::not_provisioned("no CGK provisioned"))
    }
    fn tls(&self) -> KeydResult<&TlsKeys> {
        self.tls
            .as_ref()
            .ok_or_else(|| KeydError::not_provisioned("this keyd serves no TLS keys"))
    }
    fn tls_mut(&mut self) -> KeydResult<&mut TlsKeys> {
        self.tls
            .as_mut()
            .ok_or_else(|| KeydError::not_provisioned("this keyd serves no TLS keys"))
    }
    fn acme(&self) -> KeydResult<&AcmeAccount> {
        self.acme
            .as_ref()
            .ok_or_else(|| KeydError::not_provisioned("this keyd serves no ACME account"))
    }
    fn acme_mut(&mut self) -> KeydResult<&mut AcmeAccount> {
        self.acme
            .as_mut()
            .ok_or_else(|| KeydError::not_provisioned("this keyd serves no ACME account"))
    }

    fn status(&self) -> Args {
        obj! { "publicKey" => self.pub_hex.clone(), "hasSwk" => self.swk.is_some(), "hasCgk" => self.cgk.is_some() }
    }

    /// `#req(a, name)`: the single bulk argument of a seal/encrypt operation.
    fn bulk(a: &Args, name: &str) -> KeydResult<Zeroizing<Vec<u8>>> {
        no_extra_args(a, &[name])?;
        hex_arg(a, name, HexBounds::range(0, BULK)).map(Zeroizing::new)
    }

    pub fn handle(&mut self, op: &str, a: &Args) -> KeydResult<Handled> {
        match op {
            "hello" => {
                no_extra_args(a, &["v", "component"])?;
                if a.get("v").and_then(Value::as_f64) != Some(1.0) {
                    return Err(KeydError::new(
                        ErrorCode::UnsupportedVersion,
                        "keyd speaks protocol 1 only",
                    ));
                }
                str_arg(a, "component", 64)?;
                let mut r = obj! { "v" => KEYD_PROTOCOL_VERSION };
                r.extend(self.status());
                done(r)
            }
            "status" => {
                no_extra_args(a, &[])?;
                done(self.status())
            }
            "sign" => {
                no_extra_args(a, &["msg"])?;
                let msg = hex_arg(a, "msg", HexBounds::min(1))?;
                let purpose = check_sign(&msg, &self.pub_hex, BOX_SIGN_PURPOSES)?;
                let sig = self.stk()?.sign(&msg);
                Ok(Handled {
                    result: obj! { "sig" => to_hex(&sig.to_bytes()) },
                    purpose: Some(purpose),
                })
            }
            "sign.identity" => {
                // A `master` identity assertion (TS sign.identity): signed only with the owner's
                // evidence for that very sign-in key, checked here against owner.json and the SWK.
                no_extra_args(
                    a,
                    &[
                        "msg",
                        "appId",
                        "identityPubHex",
                        "statement",
                        "signatureHex",
                        "signInPubHex",
                    ],
                )?;
                let msg = hex_arg(a, "msg", HexBounds::range(1, 4096))?;
                let purpose =
                    crate::policy::check_sign_master(&msg, &self.pub_hex, BOX_SIGN_PURPOSES)?;
                let Some((irk, _)) = &self.owner else {
                    return Err(KeydError::forbidden("no owner key is pinned for this box"));
                };
                let irk_hex = to_hex(irk.as_bytes());
                let swk = self.identity_swk()?;
                let app_id = str_arg(a, "appId", 128)?;
                let identity = str_arg(a, "identityPubHex", 64)?;
                let statement = str_arg(a, "statement", 4096)?;
                let signature = str_arg(a, "signatureHex", 128)?;
                let sign_in = if a.get("signInPubHex").is_some() {
                    Some(str_arg(a, "signInPubHex", 64)?)
                } else {
                    None
                };
                if !crate::policy::is_service_id(app_id) {
                    return Err(KeydError::bad_request(
                        "appId must be <creator>--<slug> or <slug>",
                    ));
                }
                // A daemon that withholds revocations must not keep master working (TS sign.identity).
                if self.list_at.is_none_or(|at| {
                    (self.clock)().saturating_sub(at) > crate::revocation_list::MAX_AGE_MS
                }) {
                    return Err(KeydError::forbidden(
                        "master needs a recent revocation list from .com (stale-revocations)",
                    ));
                }
                let ev = crate::policy::MasterEvidence {
                    app_id,
                    identity_pub_hex: identity,
                    sign_in_pub_hex: sign_in,
                    statement,
                    signature_hex: signature,
                };
                let stable =
                    |app: &str, pubk: &[u8; 32]| crate::crypto::member_stable_id(swk, app, pubk);
                let verify = |sig_hex: &str, m: &[u8], pub_hex: &str| -> bool {
                    let k = crate::crypto::from_hex(pub_hex)
                        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
                    let s = crate::crypto::from_hex(sig_hex)
                        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok());
                    match (k, s) {
                        (Some(k), Some(s)) => k
                            .verify_strict(m, &ed25519_dalek::Signature::from_bytes(&s))
                            .is_ok(),
                        _ => false,
                    }
                };
                let text = String::from_utf8_lossy(&msg);
                if let Some(code) = crate::policy::check_master_evidence(
                    &text,
                    &ev,
                    &irk_hex,
                    self.admin_root_hex.as_deref(),
                    (self.clock)(),
                    &stable,
                    &verify,
                    self.held()?,
                ) {
                    return Err(KeydError::forbidden(format!(
                        "master needs the owner's evidence for this key ({code})"
                    )));
                }
                let sig = self.stk()?.sign(&msg);
                Ok(Handled {
                    result: obj! { "sig" => to_hex(&sig.to_bytes()) },
                    purpose: Some(purpose),
                })
            }
            "evidence.note" => {
                // An owner-signed device revocation or rank order the daemon accepted (TS
                // evidence.note), kept on keyd's own disk.
                no_extra_args(
                    a,
                    &[
                        "statement",
                        "signatureHex",
                        "grantStatement",
                        "grantSignatureHex",
                    ],
                )?;
                let Some((irk, _)) = &self.owner else {
                    return Err(KeydError::forbidden("no owner key is pinned for this box"));
                };
                let irk_hex = to_hex(irk.as_bytes());
                let statement = str_arg(a, "statement", 4096)?;
                let signature_hex = str_arg(a, "signatureHex", 128)?;
                let grant_statement = if a.get("grantStatement").is_some() {
                    Some(str_arg(a, "grantStatement", 4096)?)
                } else {
                    None
                };
                let grant_signature_hex = if a.get("grantSignatureHex").is_some() {
                    Some(str_arg(a, "grantSignatureHex", 128)?)
                } else {
                    None
                };
                let note = crate::revocations::Note {
                    statement,
                    signature_hex,
                    grant_statement,
                    grant_signature_hex,
                };
                let (after, changed) = self
                    .held()?
                    .note(
                        &note,
                        &irk_hex,
                        self.admin_root_hex.as_deref(),
                        (self.clock)(),
                        &verify_hex,
                    )
                    .map_err(|code| {
                        KeydError::forbidden(format!(
                            "keyd keeps only the owner's own revocations and rank orders ({code})"
                        ))
                    })?;
                if changed {
                    if let Some(p) = &self.held_path {
                        crate::files::write_atomic(p, after.to_json().as_bytes(), 0o600)
                            .map_err(|_| KeydError::failed("could not keep the revocation"))?;
                    }
                    self.held = Some(after);
                }
                done(obj! { "changed" => changed })
            }
            "evidence.list" => {
                // `.com`'s CA-signed list of the account's revoked grants (TS evidence.list).
                no_extra_args(a, &["list"])?;
                let Some((irk, _)) = &self.owner else {
                    return Err(KeydError::forbidden("no owner key is pinned for this box"));
                };
                let irk_hex = to_hex(irk.as_bytes());
                let ca = self
                    .ca_keys_path
                    .as_deref()
                    .and_then(crate::revocation_list::load_ca_keys)
                    .ok_or_else(|| KeydError::forbidden("root has written no CA keys for keyd"))?;
                let (issued_at, ids) = crate::revocation_list::verify(
                    a.get("list").unwrap_or(&Value::Null),
                    &irk_hex,
                    &ca,
                    (self.clock)(),
                )
                .map_err(|code| {
                    KeydError::forbidden(format!(
                        "keyd takes only .com's signed list for this account ({code})"
                    ))
                })?;
                if self.list_at.is_some_and(|at| issued_at <= at) {
                    return done(obj! { "changed" => false });
                }
                let held = self.held()?;
                let fresh: Vec<String> = ids
                    .into_iter()
                    .filter(|id| !held.grant_revoked(id))
                    .collect();
                if held.grants.len().saturating_add(fresh.len()) > crate::revocation_list::MAX_IDS {
                    return Err(KeydError::forbidden(
                        "keyd holds too many revocations (full)",
                    ));
                }
                let added = fresh.len();
                if added > 0 {
                    let mut next = held.clone();
                    next.grants.extend(fresh);
                    if let Some(p) = &self.held_path {
                        crate::files::write_atomic(p, next.to_json().as_bytes(), 0o600)
                            .map_err(|_| KeydError::failed("could not keep the revocation"))?;
                    }
                    self.held = Some(next);
                }
                if let Some(p) = &self.list_path {
                    crate::files::write_atomic(
                        p,
                        format!("{{\"issuedAt\":{issued_at}}}").as_bytes(),
                        0o600,
                    )
                    .map_err(|_| KeydError::failed("could not keep the revocation list"))?;
                }
                self.list_at = Some(issued_at);
                done(obj! { "changed" => true, "added" => added })
            }
            "pq.status" => {
                no_extra_args(a, &[])?;
                let ml = self.mldsa_pub_hex()?.to_owned();
                let mut r = obj! { "publicKey" => self.pub_hex.clone(), "mldsaPublicKey" => ml };
                if let Some(k) = &self.kem_pub_hex {
                    r.insert("kemPublicKey".to_owned(), Value::from(k.clone()));
                }
                done(r)
            }
            "vault.prepare.v3"
            | "vault.replacement.public.v3"
            | "vault.replacement.prove.v3"
            | "vault.replacement.sign.v3" => {
                let proof = op == "vault.replacement.prove.v3";
                let sign = op == "vault.replacement.sign.v3";
                no_extra_args(
                    a,
                    if proof {
                        &[
                            "vaultId",
                            "generation",
                            "preparationId",
                            "genesisDigest",
                            "stateDigest",
                            "grantId",
                            "permissionsDigest",
                            "pairingSession",
                            "challenge",
                            "oldWriterPub",
                            "oldGeneration",
                            "newGeneration",
                        ]
                    } else if sign {
                        &[
                            "vaultId",
                            "generation",
                            "preparationId",
                            "genesisDigest",
                            "grantId",
                            "headDigest",
                            "permissionsDigest",
                            "operationId",
                            "op",
                            "target",
                            "payloadDigest",
                            "issuedAt",
                        ]
                    } else {
                        &["vaultId", "generation", "preparationId"]
                    },
                )?;
                let vault_id = to_hex(&hex_arg(a, "vaultId", HexBounds::exact(16))?);
                let generation = a
                    .get("generation")
                    .and_then(Value::as_u64)
                    .filter(|g| *g > 0 && *g <= 9_007_199_254_740_991)
                    .ok_or_else(|| KeydError::bad_request("invalid Vault writer generation"))?;
                let preparation_id = to_hex(&hex_arg(a, "preparationId", HexBounds::exact(32))?);
                if self.vault_writer_seed.is_none() {
                    return Err(KeydError::not_provisioned(
                        "Vault writer key is unavailable",
                    ));
                }
                let dir = self.store.as_ref().ok_or_else(|| {
                    KeydError::not_provisioned("Vault replacement storage is unavailable")
                })?;
                let root = if op == "vault.prepare.v3" {
                    crate::files::prepare_vault_writer_generation(
                        dir,
                        &vault_id,
                        generation,
                        &preparation_id,
                    )
                    .map(Some)
                } else {
                    crate::files::load_vault_writer_generation(
                        dir,
                        &vault_id,
                        generation,
                        &preparation_id,
                    )
                }
                .map_err(|_| KeydError::failed("Vault replacement storage failed"))?
                .ok_or_else(|| {
                    KeydError::not_provisioned("Vault replacement key is unavailable")
                })?;
                let context = format!(
                    "flagship/keyd/vault-replacement/v3|{vault_id}|{generation}|{preparation_id}"
                );
                let ed = hkdf32(root.as_ref(), &[], format!("{context}|ed25519").as_bytes());
                let ml = hkdf32(
                    root.as_ref(),
                    &[],
                    format!("{context}|ml-dsa-65").as_bytes(),
                );
                let key = HybridSigningKey::from_seeds(&ed, &ml)
                    .map_err(|_| KeydError::failed("could not derive Vault key"))?;
                let public = to_hex(key.verifying_key().as_bytes());
                if !proof && !sign {
                    return done(obj! {"publicKey" => public, "generation" => generation});
                }
                let invalid = || KeydError::bad_request("invalid Vault replacement request");
                let (purpose, message) = if proof {
                    let old_generation = a
                        .get("oldGeneration")
                        .and_then(Value::as_u64)
                        .filter(|g| *g <= 9_007_199_254_740_991)
                        .ok_or_else(invalid)?;
                    let new_generation = a
                        .get("newGeneration")
                        .and_then(Value::as_u64)
                        .ok_or_else(invalid)?;
                    if new_generation != generation
                        || new_generation <= old_generation
                        || a.get("challenge").and_then(Value::as_str)
                            != Some(preparation_id.as_str())
                    {
                        return Err(invalid());
                    }
                    let old_pub = hex_arg(a, "oldWriterPub", HexBounds::exact(1984))
                        .map_err(|_| invalid())?;
                    let field = |name, size| {
                        hex_arg(a, name, HexBounds::exact(size))
                            .map(|v| to_hex(&v))
                            .map_err(|_| invalid())
                    };
                    (
                        "flagship/vault-writer-replacement/v3",
                        format!(
                            "flagship/vault-writer-replacement/v3|{}|{}|{}|{}|flagship/vault-writer-enrollment/v3|{}|{}|{}|{}|{}|{}|{}|{}",
                            to_hex(&old_pub),
                            to_hex(&sha256(&old_pub)),
                            old_generation,
                            new_generation,
                            vault_id,
                            field("genesisDigest", 32)?,
                            field("stateDigest", 32)?,
                            field("grantId", 16)?,
                            public,
                            field("permissionsDigest", 32)?,
                            field("pairingSession", 32)?,
                            field("challenge", 32)?
                        ),
                    )
                } else {
                    (
                        VAULT_WRITE_V3,
                        vault_write_v3_message(a, &public).map_err(|_| invalid())?,
                    )
                };
                let signature = key
                    .sign(purpose, message.as_bytes())
                    .map_err(|_| KeydError::failed("could not sign"))?;
                Ok(Handled {
                    result: obj! {"sig" => to_hex(&signature)},
                    purpose: Some(purpose.to_owned()),
                })
            }
            "vault.public.v3" | "vault.sign.v3" | "vault.prove.v3" => {
                let allowed: &[&str] = match op {
                    "vault.public.v3" => &["vaultId"],
                    "vault.sign.v3" => &[
                        "vaultId",
                        "genesisDigest",
                        "grantId",
                        "headDigest",
                        "permissionsDigest",
                        "operationId",
                        "op",
                        "target",
                        "payloadDigest",
                        "issuedAt",
                    ],
                    _ => &[
                        "vaultId",
                        "genesisDigest",
                        "stateDigest",
                        "grantId",
                        "permissionsDigest",
                        "pairingSession",
                        "challenge",
                    ],
                };
                no_extra_args(a, allowed)?;
                let vault_id = to_hex(&hex_arg(a, "vaultId", HexBounds::exact(16))?);
                let root = self
                    .vault_writer_seed
                    .as_ref()
                    .ok_or_else(|| KeydError::not_provisioned("Vault writer key is unavailable"))?;
                let context = format!("flagship/keyd/vault-writer/v3|{vault_id}");
                let ed = hkdf32(root.as_ref(), &[], format!("{context}|ed25519").as_bytes());
                let ml = hkdf32(
                    root.as_ref(),
                    &[],
                    format!("{context}|ml-dsa-65").as_bytes(),
                );
                let key = HybridSigningKey::from_seeds(&ed, &ml)
                    .map_err(|_| KeydError::failed("could not derive Vault key"))?;
                let public = to_hex(key.verifying_key().as_bytes());
                if op == "vault.public.v3" {
                    return done(obj! { "publicKey" => public });
                }
                let (purpose, message) = if op == "vault.prove.v3" {
                    let field =
                        |name, size| hex_arg(a, name, HexBounds::exact(size)).map(|v| to_hex(&v));
                    (
                        "flagship/vault-writer-enrollment/v3",
                        format!(
                            "flagship/vault-writer-enrollment/v3|{}|{}|{}|{}|{}|{}|{}|{}",
                            vault_id,
                            field("genesisDigest", 32)?,
                            field("stateDigest", 32)?,
                            field("grantId", 16)?,
                            public,
                            field("permissionsDigest", 32)?,
                            field("pairingSession", 32)?,
                            field("challenge", 32)?
                        ),
                    )
                } else {
                    (VAULT_WRITE_V3, vault_write_v3_message(a, &public)?)
                };
                let sig = key
                    .sign(purpose, message.as_bytes())
                    .map_err(|_| KeydError::failed("could not sign"))?;
                Ok(Handled {
                    result: obj! { "sig" => to_hex(&sig) },
                    purpose: Some(purpose.to_owned()),
                })
            }
            "vault.public" | "vault.sign" => {
                let public_only = op == "vault.public";
                no_extra_args(
                    a,
                    if public_only {
                        &[]
                    } else {
                        &["vaultId", "op", "slot", "object", "arg", "issuedAt"]
                    },
                )?;
                let key = self
                    .vault_writer
                    .as_ref()
                    .ok_or_else(|| KeydError::not_provisioned("Vault writer key is unavailable"))?;
                let public = to_hex(key.verifying_key().as_bytes());
                if public_only {
                    return done(obj! { "publicKey" => public });
                }
                let msg = vault_writer_message(a, &public)?;
                let sig = key
                    .sign(VAULT_REQUEST, msg.as_bytes())
                    .map_err(|_| KeydError::failed("could not sign"))?;
                Ok(Handled {
                    result: obj! { "sig" => to_hex(&sig) },
                    purpose: Some(VAULT_REQUEST.to_owned()),
                })
            }
            "sign.hybrid" => {
                // The same purpose list as `sign`, signed with the STK AND its ML-DSA-65 key
                // (flagship/hybrid-sig/ed25519-mldsa65/v1, purpose = the message's own tag).
                no_extra_args(a, &["msg"])?;
                let msg = hex_arg(a, "msg", HexBounds::min(1))?;
                let ml = self.mldsa_pub_hex()?;
                let purpose = check_sign_with(&msg, &self.pub_hex, BOX_SIGN_PURPOSES, Some(ml))?;
                if purpose == "flagship/box-kem-binding/v1"
                    && !box_kem_binding_ok(&msg, &self.pub_hex, self.kem_key_id_hex.as_deref())
                {
                    return Err(KeydError::forbidden(
                        "the box vouches only for its own receive key, as the box",
                    ));
                }
                if validate_purpose_tag(&purpose, TagNamespace::Flagship).is_err() {
                    return Err(KeydError::forbidden("that purpose has no hybrid form"));
                }
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let sig = key
                    .sign(&purpose, &msg)
                    .map_err(|_| KeydError::failed("could not sign"))?;
                Ok(Handled {
                    result: obj! { "sig" => to_hex(&sig) },
                    purpose: Some(purpose),
                })
            }
            "unseal" => {
                // Only a sealed message the daemon must read, checked by its shape once opened; a
                // sealed key never comes back out (provision.* and acme.importGranted keep those).
                no_extra_args(a, &["blob", "purpose"])?;
                let blob = hex_arg(a, "blob", HexBounds::range(44, 1024 * 1024))?;
                let purpose = str_arg(a, "purpose", 32)?;
                if !UNSEAL_PURPOSES.contains(&purpose) {
                    return Err(KeydError::forbidden(
                        "keyd opens no sealed message of that kind",
                    ));
                }
                // A disk passphrase comes hybrid-sealed to the receive key (boxKem.ts); a pairing order to the STK.
                let plain = if purpose == "disk-rekey-key" {
                    let fqdn = self.owner.as_ref().map(|(_, f)| f.clone()).ok_or_else(|| {
                        KeydError::forbidden("no owner key is pinned for this box")
                    })?;
                    self.open_at_box(
                        "flagship/disk-rekey-seal/v1",
                        &fqdn,
                        None,
                        &blob,
                        "could not open the blob",
                    )?
                } else {
                    open_sealed(&blob, self.stk()?)
                        .map_err(|_| KeydError::failed("could not open the blob"))?
                };
                if purpose == "disk-rekey-key" {
                    if !is_disk_rekey_key(&plain) {
                        return Err(KeydError::forbidden(
                            "the sealed message is not a disk re-key",
                        ));
                    }
                } else if !is_pairing_order(&plain) {
                    return Err(KeydError::forbidden(
                        "the sealed message is not a pairing order",
                    ));
                }
                done(obj! { "plain" => to_hex(&plain) })
            }
            "swk.hkdf" => {
                // Only the two fixed, unsalted subkeys the daemon needs; the chunk, LLM, app-secret
                // and TLS-at-rest subkeys stay behind their own operations.
                no_extra_args(a, &["salt", "info"])?;
                let info = str_arg(a, "info", 128)?;
                if !SWK_HKDF_LABELS.contains(&info) {
                    return Err(KeydError::forbidden("that derivation label is not allowed"));
                }
                let salt = hex_arg(a, "salt", HexBounds::max(0))?;
                done(obj! { "key" => to_hex(hkdf32(self.swk()?, &salt, info.as_bytes()).as_ref()) })
            }
            "swk.seal" => {
                let pt = Self::bulk(a, "pt")?;
                let key = hkdf32(self.swk()?, &[], b"flagship.llm.v1");
                let (nonce, ct) =
                    gcm_seal(&key, &pt).map_err(|_| KeydError::failed("internal error"))?;
                done(obj! { "ciphertext" => to_hex(&ct), "nonce" => to_hex(&nonce) })
            }
            "swk.open" => {
                no_extra_args(a, &["ciphertext", "nonce"])?;
                let ct = hex_arg(a, "ciphertext", HexBounds::range(16, BULK))?;
                let nonce = hex_arg(a, "nonce", HexBounds::exact(12))?;
                let pt = self
                    .swks_to_open()?
                    .into_iter()
                    .find_map(|k| gcm_open(&hkdf32(k, &[], b"flagship.llm.v1"), &nonce, &ct).ok())
                    .ok_or_else(auth_failed)?;
                done(obj! { "pt" => to_hex(&pt) })
            }
            "swk.encryptChunk" => {
                let pt = Self::bulk(a, "pt")?;
                let content_hash = sha256(&pt);
                let key = hkdf32(self.swk()?, &content_hash, b"flagship.chunk.v1");
                let (nonce, ct) =
                    gcm_seal(&key, &pt).map_err(|_| KeydError::failed("internal error"))?;
                done(
                    obj! { "ciphertext" => to_hex(&ct), "nonce" => to_hex(&nonce), "contentHash" => to_hex(&content_hash) },
                )
            }
            "swk.decryptChunk" => {
                no_extra_args(a, &["ciphertext", "nonce", "contentHash"])?;
                let ct = hex_arg(a, "ciphertext", HexBounds::range(16, BULK))?;
                let nonce = hex_arg(a, "nonce", HexBounds::exact(12))?;
                let content_hash = hex_arg(a, "contentHash", HexBounds::exact(32))?;
                let pt = self
                    .swks_to_open()?
                    .into_iter()
                    .find_map(|k| {
                        gcm_open(&hkdf32(k, &content_hash, b"flagship.chunk.v1"), &nonce, &ct).ok()
                    })
                    .ok_or_else(auth_failed)?;
                done(obj! { "pt" => to_hex(&pt) })
            }
            "swk.deriveServiceSecret" => {
                no_extra_args(a, &["serviceId"])?;
                let swk = self.identity_swk()?;
                let id = str_arg(a, "serviceId", 200)?;
                if !is_service_id(id) {
                    return Err(KeydError::bad_request(
                        "serviceId must be <creator>--<slug> or <slug>",
                    ));
                }
                done(
                    obj! { "secret" => to_hex(hkdf32(swk, id.as_bytes(), b"flagship.app-secret.v1").as_ref()) },
                )
            }
            "swk.deriveTlsKey" => {
                no_extra_args(a, &["serverId"])?;
                let id = str_arg(a, "serverId", 253)?;
                done(
                    obj! { "key" => to_hex(hkdf32(self.identity_swk()?, id.as_bytes(), b"flagship.tls.v1").as_ref()) },
                )
            }
            "swk.deriveBackupManifestKey" => {
                no_extra_args(a, &[])?;
                done(
                    obj! { "key" => to_hex(hkdf32(self.swk()?, &[], b"flagship.pb-manifest.v1").as_ref()) },
                )
            }
            "cgk.seal" => {
                let pt = Self::bulk(a, "pt")?;
                let (nonce, ct) =
                    gcm_seal(self.cgk()?, &pt).map_err(|_| KeydError::failed("internal error"))?;
                done(obj! { "blob" => to_hex(&[&nonce[..], &ct].concat()) })
            }
            "cgk.open" => {
                let blob = Self::bulk(a, "blob")?;
                let cgk = self.cgk()?;
                let (nonce, ct) = blob.split_at_checked(12).ok_or_else(auth_failed)?;
                let pt = gcm_open(cgk, nonce, ct).map_err(|_| auth_failed())?;
                done(obj! { "pt" => to_hex(&pt) })
            }
            "cgk.deriveAppCopyEnvKey" => {
                no_extra_args(a, &["info"])?;
                let info = hex_arg(a, "info", HexBounds::range(1, 512))?;
                // TextDecoder drops one leading BOM before the prefix check; the HKDF input keeps it.
                let text = info.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(&info);
                if !text.starts_with(APP_COPY_ENV_PREFIX) {
                    return Err(KeydError::forbidden(
                        "app-copy env key info must be purpose-tagged",
                    ));
                }
                done(obj! { "key" => to_hex(hkdf32(self.cgk()?, &[], &info).as_ref()) })
            }
            "cgk.gossipMac" | "cgk.accessSyncMac" => {
                // Only the box's own two gossip message kinds, so the CGK is no general MAC oracle.
                no_extra_args(a, &["msg"])?;
                let msg = hex_arg(a, "msg", HexBounds::range(1, MAX_MAC_BYTES))?;
                let gossip = op == "cgk.gossipMac";
                let tag: &str = if gossip { GOSSIP_TAG } else { ACCESS_SYNC_TAG };
                if !msg.starts_with(tag.as_bytes()) {
                    return Err(KeydError::forbidden(format!(
                        "the gossip key MACs {} messages only",
                        tag.trim_end_matches('|')
                    )));
                }
                let cgk = self.cgk()?;
                let mac = if gossip {
                    hmac_sha256(cgk, &msg)
                } else {
                    hmac_sha256(hkdf32(cgk, &[], ACCESS_SYNC_KEY_INFO).as_ref(), &msg)
                };
                done(obj! { "mac" => to_hex(&mac) })
            }
            "tls.createKey" => {
                no_extra_args(a, &["names"])?;
                let names = string_list(a.get("names"))?;
                let (handle, spki) = self.tls_mut()?.create_key(&names)?;
                done(obj! { "handle" => handle, "spki" => spki })
            }
            "tls.csr" => {
                no_extra_args(a, &["handle"])?;
                let tls = self.tls()?;
                done(obj! { "csr" => to_hex(&tls.csr(str_arg(a, "handle", 32)?)?) })
            }
            "tls.install" => {
                no_extra_args(a, &["handle", "chain"])?;
                let chain = pem_arg(a, "chain", PEM_MAX)?;
                let tls = self.tls_mut()?;
                let (not_before, not_after, names) =
                    tls.install(str_arg(a, "handle", 32)?, chain)?;
                done(obj! { "notBefore" => not_before, "notAfter" => not_after, "names" => names })
            }
            "tls.activate" => {
                no_extra_args(a, &["handle", "slot"])?;
                let slot = match a.get("slot") {
                    None => None,
                    Some(v) => Some(
                        v.as_str()
                            .and_then(|s| {
                                if s == "direct" {
                                    Some(ActivateSlot::Direct)
                                } else {
                                    TLS_SLOTS
                                        .iter()
                                        .position(|n| *n == s)
                                        .map(ActivateSlot::Slot)
                                }
                            })
                            .ok_or_else(|| {
                                KeydError::bad_request("slot must be control, apps or direct")
                            })?,
                    ),
                };
                let tls = self.tls_mut()?;
                tls.activate(str_arg(a, "handle", 32)?, slot)?;
                done(obj! { "active" => true })
            }
            "tls.active" => {
                no_extra_args(a, &[])?;
                let tls = self.tls()?;
                done(obj! { "active" => tls.active(), "serving" => tls.serving_certs() })
            }
            "tls.sign" => {
                // keyd builds the signed input from the TLS fields: the certificate key signs TLS
                // 1.3 CertificateVerify and TLS 1.2 ServerKeyExchange inputs and nothing else.
                let handle = str_arg(a, "handle", 32)?;
                let version = str_arg(a, "tls", 8)?;
                let message = match version {
                    "1.3" => {
                        no_extra_args(a, &["handle", "tls", "transcriptHash"])?;
                        let th = hex_arg(a, "transcriptHash", HexBounds::range(32, 48))?;
                        if th.len() != 32 && th.len() != 48 {
                            return Err(KeydError::bad_request(
                                "transcriptHash must be 32 or 48 bytes",
                            ));
                        }
                        tls13_server_signed_message(&th)
                    }
                    "1.2" => {
                        no_extra_args(
                            a,
                            &["handle", "tls", "clientRandom", "serverRandom", "params"],
                        )?;
                        let cr = hex_arg(a, "clientRandom", HexBounds::exact(32))?;
                        let sr = hex_arg(a, "serverRandom", HexBounds::exact(32))?;
                        let params = hex_arg(a, "params", HexBounds::range(4, 4 + 133))?;
                        if !is_ecdhe_params(&params) {
                            return Err(KeydError::bad_request(
                                "params must be named-curve ECDHE parameters",
                            ));
                        }
                        tls12_server_signed_message(&cr, &sr, &params)
                    }
                    _ => return Err(KeydError::bad_request("tls must be 1.3 or 1.2")),
                };
                let tls = self.tls()?;
                done(obj! { "sig" => to_hex(&tls.sign_handshake(handle, &message)?) })
            }
            "tls.directNames" => {
                // The box's direct names, each verified by the daemon under the owner's signed order; keyd
                // bounds them to its own account's derived names and drops a gone name's keys.
                no_extra_args(a, &["names"])?;
                let names = string_list(a.get("names"))?;
                let (names, removed) = self.tls_mut()?.set_direct_names(&names)?;
                done(obj! { "names" => names, "removed" => removed })
            }
            "tls.list" => {
                no_extra_args(a, &[])?;
                let tls = self.tls()?;
                done(
                    obj! { "keys" => tls.list(), "allowedNames" => tls.names(), "directNames" => tls.direct_names() },
                )
            }
            "tls.remove" => {
                no_extra_args(a, &["handle"])?;
                let tls = self.tls_mut()?;
                tls.remove(str_arg(a, "handle", 32)?)?;
                done(obj! { "removed" => true })
            }
            "acme.create" => {
                no_extra_args(a, &[])?;
                self.acme_mut()?.create()?;
                done(obj! { "jwk" => self.acme()?.jwk()? })
            }
            "acme.importGranted" => {
                // The owner sealed the account key to this box's identity; keyd opens it and keeps it.
                no_extra_args(a, &["blob"])?;
                let blob = hex_arg(a, "blob", HexBounds::range(44, 64 * 1024))?;
                let plain = open_sealed(&blob, self.stk()?)
                    .map_err(|_| KeydError::failed("could not open the granted account key"))?;
                let pem = Zeroizing::new(String::from_utf8_lossy(&plain).into_owned());
                self.acme_mut()?.import_pem(&pem)?;
                done(obj! { "jwk" => self.acme()?.jwk()? })
            }
            "acme.jwk" => {
                no_extra_args(a, &[])?;
                let acct = self.acme()?;
                let mut r = obj! { "present" => acct.present() };
                if acct.present() {
                    r.insert("jwk".into(), acct.jwk()?);
                    r.insert("thumbprint".into(), Value::from(acct.thumbprint()?));
                }
                done(r)
            }
            "acme.sign" => {
                no_extra_args(
                    a,
                    &[
                        "kind",
                        "url",
                        "nonce",
                        "kid",
                        "contact",
                        "names",
                        "handle",
                        "certificate",
                        "reason",
                    ],
                )?;
                let req = acme_request(a)?;
                let acct = self.acme()?;
                let tls = self.tls()?;
                done(acct.sign(&req, tls)?)
            }
            "policy.rename" => {
                // The owner moves this box to another name in the same account (Migrate: the replacement takes the
                // retired server's name). keyd takes the new name only from the owner's own signed root entitlement for
                // THIS key, never on the daemon's word, and only inside the account zone the box already sits in.
                no_extra_args(a, &["username", "podCanonical", "issuedAt", "signatureHex"])?;
                let Some((irk, fqdn)) = &self.owner else {
                    return Err(KeydError::forbidden("no owner key is pinned for this box"));
                };
                let username = str_arg(a, "username", 64)?.to_owned();
                let canonical = str_arg(a, "podCanonical", 253)?.to_lowercase();
                let issued_at = safe_integer(a.get("issuedAt")).ok_or_else(|| {
                    KeydError::bad_request("issuedAt must be a non-negative integer")
                })?;
                let signature = hex_arg(a, "signatureHex", HexBounds::exact(64))?;
                let zone = crate::files::account_zone_of(&canonical, crate::files::SERVICES_APEXES);
                if zone.is_none()
                    || zone != crate::files::account_zone_of(fqdn, crate::files::SERVICES_APEXES)
                {
                    return Err(KeydError::forbidden(
                        "a box moves only within its own account",
                    ));
                }
                let statement = format!(
                    "flagship/root-entitlement/v1|{username}|{}|{canonical}|{issued_at}",
                    self.pub_hex
                );
                let signer = match self
                    .admin_root_hex
                    .as_deref()
                    .and_then(crate::crypto::from_hex)
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                    .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
                {
                    Some(root) => root,
                    None => *irk,
                };
                let verified = <[u8; 64]>::try_from(signature.as_slice()).is_ok_and(|sig| {
                    signer
                        .verify_strict(
                            statement.as_bytes(),
                            &ed25519_dalek::Signature::from_bytes(&sig),
                        )
                        .is_ok()
                });
                if !verified {
                    return Err(KeydError::forbidden(
                        "the owner did not sign this move for this box",
                    ));
                }
                if canonical != *fqdn {
                    if let Some(dir) = &self.state_dir {
                        let path = dir.join("policy.json");
                        let tmp = dir.join("policy.json.tmp");
                        let body = format!("{{\"serverFqdn\":\"{canonical}\"}}");
                        std::fs::write(&tmp, body)
                            .and_then(|()| std::fs::rename(&tmp, &path))
                            .map_err(|e| {
                                KeydError::failed(format!("could not keep the new name: {e}"))
                            })?;
                    }
                    let irk_keep = *irk;
                    self.owner = Some((irk_keep, canonical.clone()));
                    if let Some(tls) = self.tls.as_mut() {
                        tls.set_allowed(crate::files::names_for(&canonical));
                    }
                }
                done(obj! { "serverFqdn" => canonical })
            }
            "provision.swk" | "provision.cgk" => {
                // Only on proof of authority (service.ts): a sealed delivery signed by the owner
                // key pinned at the boot ceremony, or a raw key with the ceremony's token.
                no_extra_args(
                    a,
                    &[
                        "key",
                        "sealed",
                        "serverDomain",
                        "issuedAt",
                        "signature",
                        "ceremony",
                    ],
                )?;
                let which = if op == "provision.swk" { "swk" } else { "cgk" };
                if a.contains_key("key") == a.contains_key("sealed") {
                    return Err(KeydError::bad_request("give key or sealed"));
                }
                let key = if a.contains_key("sealed") {
                    let sealed = hex_arg(a, "sealed", HexBounds::range(1136, 4096))?;
                    let domain = str_arg(a, "serverDomain", 253)?.to_owned();
                    let issued_at = safe_integer(a.get("issuedAt")).ok_or_else(|| {
                        KeydError::bad_request("issuedAt must be a non-negative integer")
                    })?;
                    let signature = hex_arg(a, "signature", HexBounds::exact(64))?;
                    let Some((owner, fqdn)) = &self.owner else {
                        return Err(KeydError::forbidden("no owner key is pinned for this box"));
                    };
                    let signed = format!(
                        "flagship/{which}-delivery/v2|{domain}|{}|{issued_at}",
                        to_hex(&sealed)
                    );
                    let verified = domain.to_lowercase() == *fqdn
                        && <[u8; 64]>::try_from(signature.as_slice()).is_ok_and(|sig| {
                            owner
                                .verify_strict(
                                    signed.as_bytes(),
                                    &ed25519_dalek::Signature::from_bytes(&sig),
                                )
                                .is_ok()
                        });
                    if !verified {
                        return Err(KeydError::forbidden(
                            "the owner did not sign this delivery for this box",
                        ));
                    }
                    let purpose = if which == "swk" {
                        "flagship/swk-delivery/v2"
                    } else {
                        "flagship/cgk-delivery/v2"
                    };
                    let plain = self.open_at_box(
                        purpose,
                        fqdn,
                        None,
                        &sealed,
                        "could not open the sealed key",
                    )?;
                    if plain.len() != 32 {
                        return Err(KeydError::failed("the sealed key is not 32 bytes"));
                    }
                    key32(&plain)
                } else {
                    if a.contains_key("serverDomain")
                        || a.contains_key("issuedAt")
                        || a.contains_key("signature")
                    {
                        return Err(KeydError::bad_request(
                            "a raw key carries only the ceremony token",
                        ));
                    }
                    let key = key32(&Zeroizing::new(hex_arg(a, "key", HexBounds::exact(32))?));
                    let token = hex_arg(a, "ceremony", HexBounds::exact(32))?;
                    let now = (self.clock)();
                    let let_in = self.ceremony.as_ref().is_some_and(|(t, not_after)| {
                        now <= *not_after && crate::crypto::ct_eq(t.as_ref(), &token)
                    });
                    if !let_in {
                        return Err(KeydError::forbidden(
                            "a raw key is let in only during the boot ceremony",
                        ));
                    }
                    key
                };
                let current = if which == "swk" { &self.swk } else { &self.cgk };
                // A key is provisioned once. Replacing one is a restore or replacement workflow
                // (a new keyd state, made offline by root), never a request over the socket.
                if let Some(cur) = current {
                    if cur.as_ref() == key.as_ref() {
                        return done(obj! { "stored" => false, "already" => true });
                    }
                    return Err(KeydError::forbidden(format!(
                        "{which} is already provisioned"
                    )));
                }
                if let Some(dir) = &self.store {
                    save_key_file(dir, which, &key)
                        .map_err(|_| KeydError::failed("internal error"))?;
                }
                if which == "swk" {
                    self.swk = Some(key);
                } else {
                    self.cgk = Some(key);
                }
                // Each empty slot once; with both filled the ceremony token is spent.
                if self.swk.is_some() && self.cgk.is_some() {
                    self.ceremony = None;
                }
                done(obj! { "stored" => true })
            }
            "owner.rotate" => {
                // TS `owner.rotate`: the account's key lane, checked under the admin root keyd holds.
                no_extra_args(a, &["events"])?;
                let Some((irk, fqdn)) = &self.owner else {
                    return Err(KeydError::forbidden("no admin root is pinned for this box"));
                };
                let Some(root) = self.admin_root_hex.clone() else {
                    return Err(KeydError::forbidden("no admin root is pinned for this box"));
                };
                let zone = crate::files::account_zone_of(fqdn, crate::files::SERVICES_APEXES)
                    .ok_or_else(|| KeydError::forbidden("this box's name names no account"))?;
                let user = zone.split('.').next().unwrap_or_default().to_owned();
                let from = self
                    .owner_key
                    .clone()
                    .unwrap_or(crate::rekey::OwnerKeyState {
                        irk_pub_hex: to_hex(irk.as_bytes()),
                        admin_root_pub_hex: root,
                        epoch: None,
                        slot_cgk: None,
                        slot_swk: None,
                    });
                let events = crate::rekey::parse_lane_events(a.get("events"))
                    .map_err(KeydError::forbidden)?;
                let next = crate::rekey::apply_lane_events(&from, &user, &events)
                    .map_err(KeydError::forbidden)?;
                let moved = next != from;
                if moved || self.owner_key.is_none() {
                    let key = crate::crypto::from_hex(&next.irk_pub_hex)
                        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
                        .ok_or_else(|| KeydError::forbidden("the new account key is not a key"))?;
                    let fqdn = fqdn.clone();
                    self.owner = Some((key, fqdn));
                    self.admin_root_hex = Some(next.admin_root_pub_hex.clone());
                    self.save_owner_key(next.clone())?;
                }
                let mut r = obj! { "irkPubHex" => next.irk_pub_hex.clone(), "adminRootPubHex" => next.admin_root_pub_hex.clone(), "moved" => moved };
                r.insert("epoch".into(), next.epoch.map_or(Value::Null, Value::from));
                done(r)
            }
            "rekey.cgk" | "rekey.swk" => {
                // TS `rekey.cgk` / `rekey.swk`: once per epoch, under the admin root keyd holds.
                let swk_op = op == "rekey.swk";
                if swk_op {
                    no_extra_args(
                        a,
                        &[
                            "serverDomain",
                            "toEpoch",
                            "oldSwkCommit",
                            "sealed",
                            "issuedAt",
                            "signature",
                        ],
                    )?;
                } else {
                    no_extra_args(
                        a,
                        &["serverDomain", "toEpoch", "sealed", "issuedAt", "signature"],
                    )?;
                }
                let (Some((_, fqdn)), Some(root), Some(state)) = (
                    &self.owner,
                    self.admin_root_hex.clone(),
                    self.owner_key.clone(),
                ) else {
                    return Err(KeydError::forbidden(
                        "keyd has not followed an account-key change",
                    ));
                };
                let Some(epoch) = state.epoch else {
                    return Err(KeydError::forbidden(
                        "keyd has not followed an account-key change",
                    ));
                };
                let fqdn = fqdn.clone();
                let domain = str_arg(a, "serverDomain", 253)?.to_owned();
                let sealed = hex_arg(a, "sealed", HexBounds::range(1136, 4096))?;
                let signature = hex_arg(a, "signature", HexBounds::exact(64))?;
                let (Some(to_epoch), Some(issued_at)) = (
                    safe_integer(a.get("toEpoch")),
                    safe_integer(a.get("issuedAt")),
                ) else {
                    return Err(KeydError::bad_request(
                        "toEpoch and issuedAt must be non-negative integers",
                    ));
                };
                let commit = if swk_op {
                    str_arg(a, "oldSwkCommit", 64)?.to_owned()
                } else {
                    String::new()
                };
                if swk_op
                    && !(commit.len() == 64
                        && commit
                            .bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
                {
                    return Err(KeydError::bad_request("oldSwkCommit must be 32 bytes hex"));
                }
                let text = if swk_op {
                    format!(
                        "flagship/swk-rekey/v1|{domain}|{to_epoch}|{commit}|{}|{issued_at}",
                        to_hex(&sealed)
                    )
                } else {
                    format!(
                        "flagship/cgk-rekey/v1|{domain}|{to_epoch}|{}|{issued_at}",
                        to_hex(&sealed)
                    )
                };
                if domain.to_lowercase() != fqdn
                    || !crate::rekey::verify_text(&to_hex(&signature), &text, &root)
                {
                    return Err(KeydError::forbidden(
                        "the admin root did not sign this re-key for this box",
                    ));
                }
                if to_epoch != epoch {
                    return Err(KeydError::forbidden(
                        "the re-key is not for the account key keyd holds",
                    ));
                }
                let purpose = if swk_op {
                    "flagship/swk-rekey-seal/v1"
                } else {
                    "flagship/cgk-rekey-seal/v1"
                };
                let plain = self.open_at_box(
                    purpose,
                    &fqdn,
                    Some(to_epoch),
                    &sealed,
                    "could not open the sealed key",
                )?;
                if plain.len() != 32 {
                    return Err(KeydError::failed("the sealed key is not 32 bytes"));
                }
                let key = key32(&plain);
                let current = if swk_op {
                    self.swk.as_ref()
                } else {
                    self.cgk.as_ref()
                };
                if current.is_some_and(|c| c.as_ref() == key.as_ref()) {
                    return done(obj! { "stored" => false, "already" => true });
                }
                let slot = if swk_op {
                    state.slot_swk
                } else {
                    state.slot_cgk
                };
                if slot.is_some_and(|s| s >= to_epoch) {
                    let which = if swk_op { "swk" } else { "cgk" };
                    return Err(KeydError::forbidden(format!(
                        "{which} was already replaced for this account key"
                    )));
                }
                if swk_op {
                    let Some(cur) = self.swk.clone() else {
                        return Err(KeydError::forbidden("no SWK to replace"));
                    };
                    if crate::rekey::swk_commit_hex(&cur) != commit {
                        return Err(KeydError::forbidden(
                            "the re-key does not replace the SWK this box holds",
                        ));
                    }
                    let mut retired = self.swk_retired.clone();
                    retired.push(cur);
                    if let Some(dir) = &self.store {
                        let mut text = Zeroizing::new(String::new());
                        for k in &retired {
                            text.push_str(&to_hex(k.as_ref()));
                        }
                        text.push('\n');
                        crate::files::write_atomic(
                            &dir.join("swk-retired.key"),
                            text.as_bytes(),
                            0o400,
                        )
                        .map_err(|_| KeydError::failed("internal error"))?;
                        save_key_file(dir, "swk", &key)
                            .map_err(|_| KeydError::failed("internal error"))?;
                    }
                    self.swk_retired = retired;
                    self.swk = Some(key);
                } else {
                    if let Some(dir) = &self.store {
                        save_key_file(dir, "cgk", &key)
                            .map_err(|_| KeydError::failed("internal error"))?;
                    }
                    self.cgk = Some(key);
                }
                let mut next = state;
                if swk_op {
                    next.slot_swk = Some(to_epoch);
                } else {
                    next.slot_cgk = Some(to_epoch);
                }
                self.save_owner_key(next)?;
                done(obj! { "stored" => true })
            }
            "org.pin" => {
                // TS `org.pin`: the org this box belongs to, set once with the boot ceremony's token.
                no_extra_args(
                    a,
                    &[
                        "orgId",
                        "genesisHash",
                        "serverDomain",
                        "cgkVersion",
                        "oarVersion",
                        "oarHash",
                        "ceremony",
                    ],
                )?;
                let token = hex_arg(a, "ceremony", HexBounds::exact(32))?;
                let now = (self.clock)();
                let let_in = self.ceremony.as_ref().is_some_and(|(t, not_after)| {
                    now <= *not_after && crate::crypto::ct_eq(t.as_ref(), &token)
                });
                if !let_in {
                    return Err(KeydError::forbidden(
                        "an org is pinned only during the boot ceremony",
                    ));
                }
                let mut fields = a.clone();
                fields.remove("ceremony");
                let pin = crate::org_cgk::check_pin(&Value::Object(fields))
                    .map_err(|e| KeydError::bad_request(e.to_string()))?;
                if let Some(cur) = &self.org_pin {
                    if cur.org_id == pin.org_id
                        && cur.genesis_hash == pin.genesis_hash
                        && cur.server_domain == pin.server_domain
                    {
                        return done(obj! { "stored" => false, "already" => true });
                    }
                    return Err(KeydError::forbidden("this box is already pinned to an org"));
                }
                self.save_org_pin(pin)?;
                done(obj! { "stored" => true })
            }
            "authority.pin" => {
                // TS `authority.pin`: the account whose chain decides the unlock projection, set once with
                // the boot ceremony's token; the recipe's head (optional) is where the first chain must reach.
                no_extra_args(
                    a,
                    &[
                        "accountId",
                        "genesisHash",
                        "headVersion",
                        "headHash",
                        "ceremony",
                    ],
                )?;
                let token = hex_arg(a, "ceremony", HexBounds::exact(32))?;
                let now = (self.clock)();
                let let_in = self.ceremony.as_ref().is_some_and(|(t, not_after)| {
                    now <= *not_after && crate::crypto::ct_eq(t.as_ref(), &token)
                });
                if !let_in {
                    return Err(KeydError::forbidden(
                        "the account is pinned only during the boot ceremony",
                    ));
                }
                if a.contains_key("headVersion") != a.contains_key("headHash") {
                    return Err(KeydError::bad_request(
                        "headVersion and headHash go together",
                    ));
                }
                let mut fields = Map::new();
                fields.insert("v".into(), Value::from(1));
                for k in ["accountId", "genesisHash"] {
                    if let Some(v) = a.get(k) {
                        fields.insert(k.into(), v.clone());
                    }
                }
                if let (Some(v), Some(h)) = (a.get("headVersion"), a.get("headHash")) {
                    let mut head = Map::new();
                    head.insert("version".into(), v.clone());
                    head.insert("stateHash".into(), h.clone());
                    fields.insert("head".into(), Value::Object(head));
                }
                let pin = crate::authority::check_pin(&Value::Object(fields))
                    .map_err(|e| KeydError::bad_request(e.message))?;
                if let Some(cur) = &self.authority_pin {
                    if cur.account_id == pin.account_id && cur.genesis_hash == pin.genesis_hash {
                        return done(obj! { "stored" => false, "already" => true });
                    }
                    return Err(KeydError::forbidden(
                        "this box is already pinned to an account",
                    ));
                }
                self.save_authority_pin(pin)?;
                done(obj! { "stored" => true })
            }
            "authority.project" => {
                // TS `authority.project`: the /boot unlock projection, from a chain keyd verifies itself, for the
                // boot share keyd holds now.
                no_extra_args(a, &["chain", "proposal"])?;
                let Some(pin) = self.authority_pin.clone() else {
                    return Err(KeydError::forbidden("no account is pinned for this box"));
                };
                let share = self.boot_share_or_err()?;
                let (share_gen, share_id) = crate::boot_share::share_ref(&share.current);
                let _ = self.mldsa_pub_hex()?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let server_id = to_hex(&key.verifying_key().key_id());
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let (body, next) = match crate::authority::project_for_keyd(
                    &pin,
                    &server_id,
                    a,
                    (share_gen, &share_id),
                    now,
                ) {
                    Ok(x) => x,
                    Err(e) => return Err(self.authority_failure(e)),
                };
                let canonical = flagship_crypto::auth_state::canonical_json(&body)
                    .map_err(|_| KeydError::failed("internal error"))?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let sig = key
                    .sign(
                        flagship_crypto::auth_state::TAG_UNLOCK_AUTHORITY,
                        canonical.as_bytes(),
                    )
                    .map_err(|_| KeydError::failed("could not sign"))?;
                let version = body.get("version").cloned().unwrap_or(Value::Null);
                self.save_authority_pin(next)?;
                let mut projection = Map::new();
                projection.insert("body".into(), body);
                projection.insert("sig".into(), Value::from(to_hex(&sig)));
                done(obj! { "projection" => Value::Object(projection), "version" => version })
            }
            "access.record" => {
                use flagship_crypto::access_execution::{
                    TAG_ACCESS_EXECUTION, access_execution_bytes, access_execution_state,
                    access_execution_verdict, verify_access_execution_receipt,
                };
                use flagship_crypto::command::{Context, Freshness, command_hash};

                no_extra_args(a, &["chain", "command", "headReceipt", "receiptKey"])?;
                let (Some(pin), Some(pin_path)) =
                    (self.authority_pin.clone(), self.authority_pin_path.clone())
                else {
                    return Err(KeydError::forbidden("no account is pinned for this box"));
                };
                let refused = || KeydError::forbidden("access execution refused");
                let failed = || KeydError::failed("could not record access execution");
                let now = u64::try_from((self.clock)()).map_err(|_| refused())?;
                let (state, next) = match crate::authority::verify_chain_for_keyd(&pin, a, now) {
                    Ok(result) => result,
                    Err(e) => return Err(self.authority_failure(e)),
                };
                let stk = self.hybrid.as_ref().ok_or_else(refused)?.verifying_key();
                let server_id = to_hex(&stk.key_id());
                let (head, records) = access_execution_state(&state).ok_or_else(refused)?;
                let context = Context {
                    head: &head,
                    records: &records,
                    server_id: Some(&server_id),
                    now,
                    freshness: &|_| Freshness::Fresh,
                };
                let ca_pin = self.receipt_ca_pin.as_deref();
                let baked;
                let ca_pin = match ca_pin {
                    Some(pin) => pin,
                    None => {
                        baked = flagship_crypto::ca_time::CaLeasePqPin::baked();
                        &baked.key_ids
                    }
                };
                let input = a.get("command").ok_or_else(refused)?;
                let mut receipt = serde_json::json!({
                    "v": 1,
                    "executedAt": now,
                    "headReceipt": a.get("headReceipt"),
                    "receiptKey": a.get("receiptKey"),
                });
                let command = access_execution_verdict(input, &receipt, &context, ca_pin)
                    .ok_or_else(refused)?;
                let op_id = command
                    .payload
                    .get("opId")
                    .and_then(Value::as_str)
                    .ok_or_else(refused)?;
                let hash = command_hash(&command).ok_or_else(refused)?;
                let dir = pin_path
                    .parent()
                    .ok_or_else(failed)?
                    .join("access-execution");
                let path = dir.join(format!("{op_id}.json"));
                match std::fs::read_to_string(&path) {
                    Ok(saved) => {
                        let record: Value = serde_json::from_str(&saved).map_err(|_| failed())?;
                        if record.get("commandHash").and_then(Value::as_str) != Some(&hash) {
                            return Err(KeydError::forbidden(
                                "access execution operation already recorded",
                            ));
                        }
                        let saved_receipt = record.get("receipt").ok_or_else(failed)?;
                        if verify_access_execution_receipt(
                            input,
                            saved_receipt,
                            &context,
                            &stk,
                            ca_pin,
                        )
                        .is_none()
                        {
                            return Err(KeydError::failed("access execution record is invalid"));
                        }
                        std::fs::File::open(&dir)
                            .and_then(|f| f.sync_all())
                            .map_err(|_| failed())?;
                        return done(obj! { "receipt" => saved_receipt.clone() });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(failed()),
                }
                crate::files::ensure_dir(&dir, 0o700).map_err(|_| failed())?;
                self.save_authority_pin(next)?;
                let message = access_execution_bytes(&command, &receipt).ok_or_else(refused)?;
                let signature = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(refused)?
                    .sign(TAG_ACCESS_EXECUTION, &message)
                    .map_err(|_| failed())?;
                receipt
                    .as_object_mut()
                    .ok_or_else(failed)?
                    .insert("signature".into(), Value::from(to_hex(&signature)));
                let record = serde_json::json!({ "commandHash": hash, "command": input, "receipt": receipt });
                crate::files::write_atomic(&path, record.to_string().as_bytes(), 0o600)
                    .and_then(|()| std::fs::File::open(&dir)?.sync_all())
                    .map_err(|_| failed())?;
                done(obj! { "receipt" => receipt })
            }
            "disk.provision" => {
                // TS `disk.provision`: P and the first boot share, once, with the boot ceremony's token. The share
                // goes back for /boot; P never leaves keyd.
                no_extra_args(a, &["passphrase", "ceremony"])?;
                let token = hex_arg(a, "ceremony", HexBounds::exact(32))?;
                let now = (self.clock)();
                let let_in = self.ceremony.as_ref().is_some_and(|(t, not_after)| {
                    now <= *not_after && crate::crypto::ct_eq(t.as_ref(), &token)
                });
                if !let_in {
                    return Err(KeydError::forbidden(
                        "the disk passphrase is set only during the boot ceremony",
                    ));
                }
                let passphrase =
                    zeroize::Zeroizing::new(hex_arg(a, "passphrase", HexBounds::exact(64))?);
                if self.boot_share_path.is_none() {
                    return Err(KeydError::not_provisioned("this keyd keeps no boot share"));
                }
                match &self.boot_share {
                    Err(()) => {
                        return Err(KeydError::forbidden("the boot share file is unreadable"));
                    }
                    Ok(Some(cur)) => {
                        if crate::crypto::ct_eq(cur.p.as_bytes(), to_hex(&passphrase).as_bytes()) {
                            let (g, id) = crate::boot_share::share_ref(&cur.current);
                            let k = cur.current.key.clone();
                            return done(
                                obj! { "stored" => false, "already" => true, "shareGen" => g, "shareId" => id, "kBoot" => k },
                            );
                        }
                        return Err(KeydError::forbidden(
                            "this box already holds a disk passphrase",
                        ));
                    }
                    Ok(None) => {}
                }
                let key = crate::crypto::random::<64>().map_err(|_| KeydError::failed("random"))?;
                let st = crate::boot_share::provision(&passphrase, &key)
                    .map_err(|e| KeydError::bad_request(e.message))?;
                let (g, id) = crate::boot_share::share_ref(&st.current);
                let k = st.current.key.clone();
                self.save_boot_share(st)?;
                done(obj! { "stored" => true, "shareGen" => g, "shareId" => id, "kBoot" => k })
            }
            "boot.share.status" => {
                no_extra_args(a, &[])?;
                match &self.boot_share {
                    Err(()) => Err(KeydError::forbidden("the boot share file is unreadable")),
                    Ok(None) => done(obj! { "provisioned" => false }),
                    Ok(Some(st)) => {
                        let (g, id) = crate::boot_share::share_ref(&st.current);
                        let mut m = Map::new();
                        m.insert("provisioned".into(), Value::from(true));
                        m.insert("keyslotGen".into(), Value::from(st.keyslot_gen));
                        m.insert("shareGen".into(), Value::from(g));
                        m.insert("shareId".into(), Value::from(id));
                        if let Some((p, _)) = &st.pending {
                            let (pg, pid) = crate::boot_share::share_ref(p);
                            let mut pm = Map::new();
                            pm.insert("shareGen".into(), Value::from(pg));
                            pm.insert("shareId".into(), Value::from(pid));
                            m.insert("pending".into(), Value::Object(pm));
                        }
                        done(m)
                    }
                }
            }
            "unlock.wraps" => {
                // TS `unlock.wraps`: every unlock holder's wrap of S, from a chain keyd verifies itself, signed for
                // .com; a new boot share when a credential that received S is no longer a holder.
                no_extra_args(a, &["chain", "proposal"])?;
                let Some(pin) = self.authority_pin.clone() else {
                    return Err(KeydError::forbidden("no account is pinned for this box"));
                };
                let share = self.boot_share_or_err()?;
                let _ = self.mldsa_pub_hex()?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let server_id = to_hex(&key.verifying_key().key_id());
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let (head, next) = match crate::authority::verify_chain_for_keyd(&pin, a, now) {
                    Ok(x) => x,
                    Err(e) => return Err(self.authority_failure(e)),
                };
                let in_set = head
                    .body
                    .get("servers")
                    .and_then(Value::as_array)
                    .is_some_and(|ss| {
                        ss.iter().any(|x| {
                            x.get("serverId").and_then(Value::as_str) == Some(server_id.as_str())
                        })
                    });
                if !in_set {
                    return Err(KeydError::forbidden("wrong-server"));
                }
                let w = crate::boot_share::wraps_for_keyd(&share, &head, &server_id, now, || {
                    crate::crypto::random::<64>()
                        .map(zeroize::Zeroizing::new)
                        .map_err(|_| crate::boot_share::BootShareError {
                            code: "malformed",
                            message: "random".into(),
                        })
                })
                .map_err(|e| KeydError::failed(e.message))?;
                let canonical = flagship_crypto::auth_state::canonical_json(&w.body)
                    .map_err(|_| KeydError::failed("internal error"))?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let sig = key
                    .sign(
                        flagship_crypto::disk_unlock_wrap::TAG_UNLOCK_WRAPS_DEPOSIT,
                        canonical.as_bytes(),
                    )
                    .map_err(|_| KeydError::failed("could not sign"))?;
                let share_id = w.body.get("shareId").cloned().unwrap_or(Value::Null);
                self.save_boot_share(w.state)?;
                self.save_authority_pin(next)?;
                let mut deposit = Map::new();
                deposit.insert("body".into(), w.body);
                deposit.insert("sig".into(), Value::from(to_hex(&sig)));
                let mut out = Map::new();
                out.insert("deposit".into(), Value::Object(deposit));
                out.insert("rotated".into(), Value::from(w.rotated));
                if let Some(g) = w.new_share {
                    let mut ns = Map::new();
                    ns.insert("shareGen".into(), Value::from(g.generation));
                    ns.insert("shareId".into(), share_id);
                    ns.insert("kBoot".into(), Value::from(g.key));
                    out.insert("newShare".into(), Value::Object(ns));
                }
                done(out)
            }
            "boot.share.commit" => {
                // TS `boot.share.commit`: the open rotation's share is on /boot and its wraps are at .com.
                no_extra_args(a, &["shareGen"])?;
                let share = self.boot_share_or_err()?;
                let (st, retired) =
                    crate::boot_share::commit(&share, a.get("shareGen")).map_err(|e| {
                        if e.code == "malformed" {
                            KeydError::bad_request(e.message)
                        } else {
                            KeydError::forbidden(e.code)
                        }
                    })?;
                let (g, id) = crate::boot_share::share_ref(&st.current);
                self.save_boot_share(st)?;
                done(obj! { "shareGen" => g, "shareId" => id, "retired" => retired })
            }
            "disk.backup.sign" => {
                // TS `disk.backup.sign`: the box-signed disk-backup manifest (§31.2 R2) at keyd's keyslot generation.
                no_extra_args(a, &["backup", "next"])?;
                let share = self.boot_share_or_err()?;
                let _ = self.mldsa_pub_hex()?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let server_id = key.verifying_key().key_id();
                let next = match a.get("next") {
                    None => None,
                    Some(_) => Some(zeroize::Zeroizing::new(hex_arg(
                        a,
                        "next",
                        HexBounds::exact(64),
                    )?)),
                };
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let m = crate::boot_share::manifest_for_keyd(
                    &share,
                    a.get("backup"),
                    next.as_ref().map(|n| n.as_slice()),
                    now,
                )
                .map_err(|e| KeydError::bad_request(e.message))?;
                if m.server_id != server_id {
                    return Err(KeydError::forbidden("wrong-server"));
                }
                if self
                    .authority_pin
                    .as_ref()
                    .is_some_and(|pin| to_hex(&m.account_id) != pin.account_id)
                {
                    return Err(KeydError::forbidden("wrong-account"));
                }
                let sig = flagship_crypto::disk_backup_manifest::sign(&m, key, false)
                    .map_err(|_| KeydError::failed("could not sign"))?;
                let mut mf = Map::new();
                mf.insert("v".into(), Value::from(1));
                mf.insert("accountId".into(), Value::from(to_hex(&m.account_id)));
                mf.insert("serverId".into(), Value::from(to_hex(&m.server_id)));
                mf.insert(
                    "recipientKeyId".into(),
                    Value::from(to_hex(&m.recipient_key_id)),
                );
                mf.insert("umkEpoch".into(), Value::from(m.umk_epoch));
                mf.insert("keyslotGen".into(), Value::from(m.keyslot_gen));
                mf.insert("pCommit".into(), Value::from(to_hex(&m.p_commit)));
                mf.insert("sealedDigest".into(), Value::from(to_hex(&m.sealed_digest)));
                mf.insert("issuedAt".into(), Value::from(m.issued_at));
                mf.insert("sig".into(), Value::from(to_hex(&sig)));
                done(obj! { "manifest" => Value::Object(mf) })
            }
            "disk.keyslot.report" => {
                // TS `disk.keyslot.report`: the keyslot generation, signed for the heartbeat (§31.2 R2).
                no_extra_args(a, &[])?;
                let share = self.boot_share_or_err()?;
                let _ = self.mldsa_pub_hex()?;
                let key = self
                    .hybrid
                    .as_ref()
                    .ok_or_else(|| KeydError::failed("internal error"))?;
                let server_id = key.verifying_key().key_id();
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let statement = flagship_crypto::disk_backup_manifest::keyslot_statement(
                    &server_id,
                    share.keyslot_gen,
                    now,
                );
                let sig = key
                    .sign(
                        flagship_crypto::disk_backup_manifest::PURPOSE_DISK_KEYSLOT,
                        &statement,
                    )
                    .map_err(|_| KeydError::failed("could not sign"))?;
                let report = obj! {
                    "serverId" => to_hex(&server_id),
                    "keyslotGen" => share.keyslot_gen,
                    "issuedAt" => now,
                    "sig" => to_hex(&sig),
                };
                done(obj! { "report" => Value::Object(report) })
            }
            "disk.keyslot.stage" | "disk.keyslot.advance" => {
                // TS `disk.keyslot.stage` / `disk.keyslot.advance`: stage while both keyslots open the disk (the
                // wraps move to the new passphrase); advance once the old keyslot is gone (P is the staged one).
                no_extra_args(a, &["current", "next"])?;
                let share = self.boot_share_or_err()?;
                let current = zeroize::Zeroizing::new(hex_arg(a, "current", HexBounds::exact(64))?);
                let next = zeroize::Zeroizing::new(hex_arg(a, "next", HexBounds::exact(64))?);
                let step = if op == "disk.keyslot.stage" {
                    crate::boot_share::stage_keyslot
                } else {
                    crate::boot_share::advance_keyslot
                };
                let (st, already) = step(&share, &current, &next).map_err(|e| {
                    if e.code == "malformed" {
                        KeydError::bad_request(e.message)
                    } else {
                        KeydError::forbidden(e.code)
                    }
                })?;
                let g = st.keyslot_gen;
                if !already {
                    self.save_boot_share(st)?;
                }
                done(obj! { "keyslotGen" => g, "already" => already })
            }
            "org.head" => {
                // TS `org.head`: the org chain the daemon pinned; keyd replays it and moves its head
                // forward, never back, so a chain later cut below it is refused (05c review F4).
                no_extra_args(a, &["chain"])?;
                let Some(pin) = self.org_pin.clone() else {
                    return Err(KeydError::forbidden("no org is pinned for this box"));
                };
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let (ver, hash) =
                    crate::org_cgk::verify_head(a.get("chain"), &pin, now).map_err(|e| {
                        if e.code == "malformed" {
                            KeydError::bad_request(e.to_string())
                        } else {
                            KeydError::forbidden(e.to_string())
                        }
                    })?;
                let held = pin.oar_version;
                if held.is_none_or(|h| ver > h) {
                    self.save_org_pin(crate::org_cgk::OrgCgkPin {
                        oar_version: Some(ver),
                        oar_hash: Some(hash),
                        ..pin
                    })?;
                }
                done(obj! { "oarVersion" => ver.max(held.unwrap_or(0)) })
            }
            "cgk.orgAdopt" => {
                // TS `cgk.orgAdopt`: a rotated org CGK, only on evidence keyd checks itself.
                no_extra_args(
                    a,
                    &["chain", "ring", "recipients", "approvals", "key", "between"],
                )?;
                let Some(pin) = self.org_pin.clone() else {
                    return Err(KeydError::forbidden("no org is pinned for this box"));
                };
                let now = u64::try_from((self.clock)()).unwrap_or(0);
                let adopted = crate::org_cgk::verify_adoption(a, &pin, now).map_err(|e| {
                    if e.code == "malformed" {
                        KeydError::bad_request(e.to_string())
                    } else {
                        KeydError::forbidden(e.to_string())
                    }
                })?;
                let version = adopted.version;
                let key = key32(&Zeroizing::new(adopted.key.to_vec()));
                if let Some(dir) = &self.store {
                    save_key_file(dir, "cgk", &key)
                        .map_err(|_| KeydError::failed("internal error"))?;
                }
                self.cgk = Some(key);
                // The head and the ring keyd now holds: a later chain must reach this head, the
                // next ring link to this one.
                self.save_org_pin(crate::org_cgk::OrgCgkPin {
                    cgk_version: version,
                    oar_version: Some(adopted.oar_version),
                    oar_hash: Some(adopted.oar_hash.clone()),
                    cgk_ring_sha256: Some(adopted.ring_sha256.clone()),
                    ..pin
                })?;
                done(obj! { "version" => version })
            }
            "archive.create"
            | "archive.passcodeSlot"
            | "archive.import"
            | "archive.restoreOpen"
            | "archive.sealFrame"
            | "archive.openFrame"
            | "archive.sealBody"
            | "archive.openBody"
            | "archive.close" => {
                let now = (self.clock)();
                done(self.archive.handle(op, a, now, self.kem.as_ref())?)
            }
            _ => Err(KeydError::new(ErrorCode::UnknownOp, "unknown operation")),
        }
    }
}

fn verify_hex(sig_hex: &str, m: &[u8], pub_hex: &str) -> bool {
    let k = crate::crypto::from_hex(pub_hex)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
    let s = crate::crypto::from_hex(sig_hex).and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok());
    match (k, s) {
        (Some(k), Some(s)) => k
            .verify_strict(m, &ed25519_dalek::Signature::from_bytes(&s))
            .is_ok(),
        _ => false,
    }
}

/// `typeof v === "number" && Number.isSafeInteger(v) && v >= 0`, as the integer it is.
pub(crate) fn safe_integer(v: Option<&Value>) -> Option<u64> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    let n = match v? {
        Value::Number(n) => n,
        _ => return None,
    };
    if let Some(u) = n.as_u64() {
        return (u <= 9_007_199_254_740_991).then_some(u);
    }
    let f = n.as_f64()?;
    // `-0` is a safe integer in JS and prints as `0`.
    if f.fract() != 0.0 || !(0.0..=MAX_SAFE).contains(&f.abs()) || f < 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(f.abs() as u64)
}

/// The ACME request named by `kind`, with `service.ts`'s argument checks in its order.
fn acme_request(a: &Args) -> KeydResult<AcmeRequest> {
    let kind = str_arg(a, "kind", 24)?;
    let url = str_arg(a, "url", 512)?.to_owned();
    let nonce = str_arg(a, "nonce", 128)?.to_owned();
    let kid = || str_arg(a, "kid", 512).map(str::to_owned);
    Ok(match kind {
        "newAccount" => AcmeRequest::NewAccount {
            url,
            nonce,
            contact: str_arg(a, "contact", 256)?.to_owned(),
        },
        "newOrder" => {
            let names = string_list(a.get("names"))?;
            AcmeRequest::NewOrder {
                url,
                nonce,
                kid: kid()?,
                names,
            }
        }
        "postAsGet" => AcmeRequest::PostAsGet {
            url,
            nonce,
            kid: kid()?,
        },
        "challenge" => AcmeRequest::Challenge {
            url,
            nonce,
            kid: kid()?,
        },
        "finalize" => {
            let kid = kid()?;
            AcmeRequest::Finalize {
                url,
                nonce,
                kid,
                handle: str_arg(a, "handle", 32)?.to_owned(),
            }
        }
        "revoke" => {
            let kid = kid()?;
            let certificate_der = hex_arg(a, "certificate", HexBounds::range(64, 16 * 1024))?;
            let reason = a.get("reason").and_then(Value::as_f64).unwrap_or(0.0);
            AcmeRequest::Revoke {
                url,
                nonce,
                kid,
                certificate_der,
                reason,
            }
        }
        _ => return Err(KeydError::bad_request("unknown ACME request kind")),
    })
}

#[cfg(test)]
mod access_execution_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use flagship_crypto::auth_state::state_hash;
    use flagship_crypto::command::{TAG_COMMAND_V1, command_canonical, parse_command};
    use flagship_crypto::head_receipt::{
        HeadReceiptFields, receipt_key_cert_statement, receipt_key_id, sign_head_receipt,
        sign_receipt_key_cert,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn seed(label: &str) -> [u8; 32] {
        Sha256::digest(format!("flagship/q01-fixture/v1|{label}")).into()
    }

    #[test]
    fn vault_writer_is_discarded_on_destroy() {
        let mut service = KeydService::new(&[1; 32], None, None, None, None, None)
            .with_vault_writer_seed(&[2; 32])
            .unwrap();
        assert!(service.handle("vault.public", &Map::new()).is_ok());
        service.destroy();
        assert!(service.handle("vault.public", &Map::new()).is_err());
        assert!(service.vault_writer_seed.is_none());
    }

    #[test]
    fn access_record_checks_head_and_persists_one_receipt_across_restart() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../packages/protocol/test-vectors/auth-state/vectors.json"
        ))
        .unwrap();
        let genesis = &vectors["fixtures"]["hops"]["g1"];
        let now = vectors["now"].as_u64().unwrap();
        let head = &genesis["body"];
        let account_id = head["accountId"].as_str().unwrap();
        let state_hash = state_hash(head).unwrap();
        let server_id = &vectors["fixtures"]["servers"]["home"]["serverId"];
        let signer = &vectors["fixtures"]["credentials"]["admin-phone"]["id"];
        let ca =
            HybridSigningKey::from_seeds(&seed("access-ca/ed"), &seed("access-ca/mldsa")).unwrap();
        let receipt_key =
            HybridSigningKey::from_seeds(&seed("access-receipt/ed"), &seed("access-receipt/mldsa"))
                .unwrap();
        let cert = receipt_key_cert_statement(
            receipt_key.verifying_key().as_bytes(),
            now - 172_800_000,
            now + 60_000,
        )
        .unwrap();
        let cert =
            sign_receipt_key_cert(&cert, &seed("access-ca/ed"), &seed("access-ca/mldsa"), true)
                .unwrap();
        let proof = |issued_at| {
            sign_head_receipt(
                &HeadReceiptFields {
                    account_id: account_id.into(),
                    version: 1,
                    state_hash: state_hash.clone(),
                    pending: "none".into(),
                    issued_at,
                },
                &receipt_key,
                true,
            )
            .unwrap()
        };
        let op_id = format!("{now:016x}abababababababab");
        let signed = |nonce: &str| {
            let mut command = json!({
                "v": 1, "op": "members.access-mode", "accountId": account_id, "authVersion": 1, "serverId": server_id,
                "signer": signer, "stateHash": state_hash, "issuedAt": now, "expiresAt": now + 60_000,
                "nonce": nonce, "payload": { "ref": "alice--notes", "mode": "open", "opId": op_id },
            });
            let parsed = parse_command(&command).unwrap().0;
            let admin =
                HybridSigningKey::from_seeds(&seed("admin-phone/ed"), &seed("admin-phone/mldsa"))
                    .unwrap();
            let canonical = command_canonical(&parsed).unwrap();
            let sig = admin
                .sign_deterministic(TAG_COMMAND_V1, canonical.as_bytes())
                .unwrap();
            let (ed, ml) = sig.split_at(64);
            command["sig"] = json!({ "cred": signer, "ed": to_hex(ed), "mldsa": to_hex(ml) });
            command
        };
        let mut args = obj! { "chain" => json!([genesis]), "command" => signed(&"ab".repeat(16)), "headReceipt" => proof(now), "receiptKey" => cert };
        let path =
            std::env::temp_dir().join(format!("keyd-access-execution-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let open = |clock: u64| {
            let mut service = KeydService::new(&seed("home/stk-ed"), None, None, None, None, None)
                .with_pq_seed(&seed("home/stk-mldsa"))
                .unwrap()
                .with_authority_pin(path.join("authority.json"));
            service.clock = Box::new(move || i64::try_from(clock).unwrap());
            service.receipt_ca_pin = Some(vec![receipt_key_id(ca.verifying_key().as_bytes())]);
            service
        };
        let mut svc = open(now);
        assert!(svc.handle("access.record", &args).is_err());
        let pin = crate::authority::check_pin(
            &json!({ "v": 1, "accountId": account_id, "genesisHash": state_hash }),
        )
        .unwrap();
        svc.save_authority_pin(pin).unwrap();
        args.insert("headReceipt".into(), proof(now - 90_000_000));
        assert!(svc.handle("access.record", &args).is_err());
        args.insert("headReceipt".into(), proof(now));
        let issued = svc.handle("access.record", &args).unwrap().result;
        drop(svc);
        let mut again = open(now + 1);
        assert_eq!(again.handle("access.record", &args).unwrap().result, issued);
        args.insert("command".into(), signed(&"cd".repeat(16)));
        assert!(again.handle("access.record", &args).is_err());
        std::fs::remove_dir_all(&path).unwrap();
    }
}
