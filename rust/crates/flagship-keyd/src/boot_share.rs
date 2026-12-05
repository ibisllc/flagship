//! keyd's disk passphrase `P` and boot share `K_boot` (pq-suites.md §30.1-§30.2; q01-plan-v2 P17). Port of
//! `packages/keyd/src/bootShare.ts`: same file (`boot-share.json`, byte for byte), same rotation rule, same codes.
//!
//! keyd never returns `P`; it returns a `K_boot` only for the daemon to put on `/boot`. A credential that received S
//! for a generation and is no longer an unlock holder opens a new generation (`pending`), committed by
//! `boot.share.commit` once the daemon has stored it and deposited its wraps.

use std::collections::BTreeSet;

use flagship_crypto::auth_state::AuthState;
use flagship_crypto::disk_unlock_wrap::{
    UnlockHolder, boot_share_id, make_unlock_wraps, needs_share_rotation, unlock_holders,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

pub const BOOT_SHARE_FILE: &str = "boot-share.json";

/// `malformed` (bad request) or a reason for `forbidden`.
#[derive(Debug)]
pub struct BootShareError {
    pub code: &'static str,
    pub message: String,
}

fn err(code: &'static str, message: &str) -> BootShareError {
    BootShareError {
        code,
        message: message.to_owned(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareGen {
    pub generation: u64,
    /// hex, 128 characters
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootShareState {
    /// hex, 128 characters
    pub p: String,
    /// Which keyslot generation `p` is (1 at install, +1 per keyslot change; §31.2 R2).
    pub keyslot_gen: u64,
    /// A keyslot change's new passphrase, hex, staged while both keyslots open the disk (TS `nextP`).
    pub next_p: Option<String>,
    pub current: ShareGen,
    pub wrapped: Vec<String>,
    pub pending: Option<(ShareGen, Vec<String>)>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 128
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_holder(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 129
        && b.get(64) == Some(&b':')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 64 || c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn gen_of(v: Option<&Value>) -> Option<u64> {
    v?.as_u64()
        .filter(|n| (1..=9_007_199_254_740_991).contains(n))
}

fn unhex(s: &str) -> Zeroizing<Vec<u8>> {
    let nib = |c: u8| -> u8 {
        if c.is_ascii_digit() {
            c.wrapping_sub(b'0')
        } else {
            c.wrapping_sub(b'a').wrapping_add(10)
        }
    };
    Zeroizing::new(
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| (nib(*a) << 4) | nib(*b))
            .collect(),
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn check_gen(v: Option<&Value>, what: &str) -> Result<ShareGen, BootShareError> {
    let o = v
        .and_then(Value::as_object)
        .ok_or_else(|| err("malformed", &format!("bad {what}")))?;
    let generation =
        gen_of(o.get("gen")).ok_or_else(|| err("malformed", &format!("bad {what}")))?;
    let key = o
        .get("key")
        .and_then(Value::as_str)
        .filter(|k| is_hex64(k))
        .ok_or_else(|| err("malformed", &format!("bad {what}")))?;
    Ok(ShareGen {
        generation,
        key: key.to_owned(),
    })
}

fn check_wrapped(v: Option<&Value>) -> Result<Vec<String>, BootShareError> {
    let a = v
        .and_then(Value::as_array)
        .ok_or_else(|| err("malformed", "bad wrapped list"))?;
    a.iter()
        .map(|x| {
            x.as_str()
                .filter(|s| is_holder(s))
                .map(str::to_owned)
                .ok_or_else(|| err("malformed", "bad wrapped list"))
        })
        .collect()
}

/// Parses `boot-share.json` (TS `checkBootShareState`).
///
/// # Errors
/// `malformed` for anything that is not a boot share file.
pub fn check_state(x: &Value) -> Result<BootShareState, BootShareError> {
    let o = x
        .as_object()
        .ok_or_else(|| err("malformed", "not a boot share file"))?;
    if o.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(err("malformed", "not a boot share file"));
    }
    let p = o
        .get("P")
        .and_then(Value::as_str)
        .filter(|s| is_hex64(s))
        .ok_or_else(|| err("malformed", "bad passphrase"))?;
    let keyslot_gen =
        gen_of(o.get("keyslotGen")).ok_or_else(|| err("malformed", "bad keyslot generation"))?;
    let next_p = match o.get("nextP") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|n| is_hex64(n) && *n != p)
                .ok_or_else(|| err("malformed", "bad staged passphrase"))?
                .to_owned(),
        ),
    };
    let current = check_gen(o.get("current"), "current share")?;
    let wrapped = check_wrapped(o.get("wrapped"))?;
    let pending = match o.get("pending") {
        None => None,
        Some(pv) => {
            let g = check_gen(Some(pv), "pending share")?;
            if Some(g.generation) != current.generation.checked_add(1) {
                return Err(err(
                    "malformed",
                    "the pending share is not the next generation",
                ));
            }
            Some((g, check_wrapped(pv.get("wrapped"))?))
        }
    };
    Ok(BootShareState {
        p: p.to_owned(),
        keyslot_gen,
        next_p,
        current,
        wrapped,
        pending,
    })
}

fn gen_json(g: &ShareGen, wrapped: Option<&[String]>) -> Value {
    let mut m = Map::new();
    m.insert("gen".into(), Value::from(g.generation));
    m.insert("key".into(), Value::from(g.key.clone()));
    if let Some(w) = wrapped {
        m.insert("wrapped".into(), Value::from(w.to_vec()));
    }
    Value::Object(m)
}

/// The file as stored (same field order as the TS `JSON.stringify`).
#[must_use]
pub fn state_json(s: &BootShareState) -> String {
    let mut o = Map::new();
    o.insert("v".into(), Value::from(1));
    o.insert("P".into(), Value::from(s.p.clone()));
    o.insert("keyslotGen".into(), Value::from(s.keyslot_gen));
    if let Some(n) = &s.next_p {
        o.insert("nextP".into(), Value::from(n.clone()));
    }
    o.insert("current".into(), gen_json(&s.current, None));
    o.insert("wrapped".into(), Value::from(s.wrapped.clone()));
    if let Some((g, w)) = &s.pending {
        o.insert("pending".into(), gen_json(g, Some(w)));
    }
    Value::Object(o).to_string()
}

/// `(shareGen, shareId)` of a generation.
#[must_use]
pub fn share_ref(g: &ShareGen) -> (u64, String) {
    (
        g.generation,
        boot_share_id(g.generation, &unhex(&g.key)).unwrap_or_default(),
    )
}

/// `disk.provision`: the first state from the install's passphrase and a fresh share.
///
/// # Errors
/// `malformed` when either is not 64 bytes.
pub fn provision(passphrase: &[u8], key: &[u8]) -> Result<BootShareState, BootShareError> {
    if passphrase.len() != 64 || key.len() != 64 {
        return Err(err("malformed", "the disk passphrase must be 64 bytes"));
    }
    Ok(BootShareState {
        p: hex(passphrase),
        keyslot_gen: 1,
        next_p: None,
        current: ShareGen {
            generation: 1,
            key: hex(key),
        },
        wrapped: Vec::new(),
        pending: None,
    })
}

/// What `unlock.wraps` returns before signing.
#[derive(Debug)]
pub struct Wraps {
    pub state: BootShareState,
    pub body: Value,
    pub new_share: Option<ShareGen>,
    pub rotated: bool,
}

fn union(a: &[String], holders: &[UnlockHolder]) -> Vec<String> {
    let mut s: BTreeSet<String> = a.iter().cloned().collect();
    s.extend(holders.iter().map(UnlockHolder::key));
    s.into_iter().collect()
}

/// `unlock.wraps` after the chain check (TS `wrapsForKeyd`). `fresh` gives a new 64-byte key when a rotation opens.
///
/// # Errors
/// `malformed` for a bad key, or a wrap that cannot be made.
pub fn wraps_for_keyd(
    s: &BootShareState,
    head: &AuthState,
    server_id: &str,
    now: u64,
    fresh: impl FnOnce() -> Result<Zeroizing<[u8; 64]>, BootShareError>,
) -> Result<Wraps, BootShareError> {
    let mut state = s.clone();
    let holders = unlock_holders(head, server_id, now);
    let stale = match &state.pending {
        Some((_, w)) => needs_share_rotation(w, &holders),
        None => needs_share_rotation(&state.wrapped, &holders),
    };
    let mut rotated = false;
    if stale {
        let key = fresh()?;
        let generation = state
            .current
            .generation
            .checked_add(1)
            .ok_or_else(|| err("malformed", "generation overflow"))?;
        state.pending = Some((
            ShareGen {
                generation,
                key: hex(key.as_slice()),
            },
            Vec::new(),
        ));
        rotated = true;
    }
    let g = state
        .pending
        .as_ref()
        .map_or(&state.current, |(g, _)| g)
        .clone();
    // A staged keyslot change: both keyslots open the disk, and the wraps already name the passphrase that stays.
    let p = unhex(state.next_p.as_ref().unwrap_or(&state.p));
    let (made, share_id, wraps) =
        make_unlock_wraps(head, server_id, &p, &unhex(&g.key), g.generation, now)
            .map_err(|_| err("malformed", "could not make the wraps"))?;
    match &mut state.pending {
        Some((_, w)) => *w = union(w, &made),
        None => state.wrapped = union(&state.wrapped, &made),
    }
    let mut body = Map::new();
    body.insert("v".into(), Value::from(1));
    body.insert(
        "accountId".into(),
        head.body.get("accountId").cloned().unwrap_or(Value::Null),
    );
    body.insert("serverId".into(), Value::from(server_id));
    body.insert("shareGen".into(), Value::from(g.generation));
    body.insert("shareId".into(), Value::from(share_id));
    body.insert(
        "authVersion".into(),
        head.body.get("version").cloned().unwrap_or(Value::Null),
    );
    body.insert("issuedAt".into(), Value::from(now));
    body.insert("wraps".into(), Value::from(wraps));
    let new_share = state.pending.as_ref().map(|(g, _)| g.clone());
    Ok(Wraps {
        state,
        body: Value::Object(body),
        new_share,
        rotated,
    })
}

/// `boot.share.commit` (TS `commitBootShare`): the new state and the retired generation (0: nothing retired).
///
/// # Errors
/// `malformed` for a bad generation, `share-gen-mismatch` when no rotation is open for it.
pub fn commit(
    s: &BootShareState,
    share_gen: Option<&Value>,
) -> Result<(BootShareState, u64), BootShareError> {
    let g = gen_of(share_gen).ok_or_else(|| err("malformed", "bad shareGen"))?;
    match &s.pending {
        None if g == s.current.generation => Ok((s.clone(), 0)),
        Some((p, w)) if g == p.generation => Ok((
            BootShareState {
                p: s.p.clone(),
                keyslot_gen: s.keyslot_gen,
                next_p: s.next_p.clone(),
                current: p.clone(),
                wrapped: w.clone(),
                pending: None,
            },
            s.current.generation,
        )),
        _ => Err(err(
            "share-gen-mismatch",
            "no rotation is open for that generation",
        )),
    }
}

fn check_lengths(current: &[u8], next: &[u8]) -> Result<(), BootShareError> {
    if current.len() != 64 || next.len() != 64 {
        return Err(err("malformed", "the disk passphrase must be 64 bytes"));
    }
    Ok(())
}

/// `disk.keyslot.stage` (TS `stageKeyslot`): both keyslots open the disk; from now on the wraps are made under `next`.
/// `Ok((state, true))` when keyd holds `next` as P or has staged it. A different staged passphrase is replaced.
///
/// # Errors
/// `malformed` for a wrong length, `keyslot-mismatch` when `current` is not keyd's P.
pub fn stage_keyslot(
    s: &BootShareState,
    current: &[u8],
    next: &[u8],
) -> Result<(BootShareState, bool), BootShareError> {
    check_lengths(current, next)?;
    let p = unhex(&s.p);
    let staged = s.next_p.as_ref().map(|n| unhex(n));
    if crate::crypto::ct_eq(&p, next) || staged.is_some_and(|n| crate::crypto::ct_eq(&n, next)) {
        return Ok((s.clone(), true));
    }
    if !crate::crypto::ct_eq(&p, current) {
        return Err(err(
            "keyslot-mismatch",
            "the current passphrase is not the one keyd holds",
        ));
    }
    let mut st = s.clone();
    st.next_p = Some(hex(next));
    Ok((st, false))
}

/// `disk.keyslot.advance` (TS `advanceKeyslot`): once the old keyslot is gone, the staged passphrase becomes P at the
/// next generation; the wrapped lists stay (the wraps were made under it while staged). `Ok((state, true))` when keyd
/// already holds `next`.
///
/// # Errors
/// `malformed` for a wrong length, `keyslot-mismatch` when `current` is not keyd's P, `keyslot-not-staged` when
/// `next` was not staged.
pub fn advance_keyslot(
    s: &BootShareState,
    current: &[u8],
    next: &[u8],
) -> Result<(BootShareState, bool), BootShareError> {
    check_lengths(current, next)?;
    let p = unhex(&s.p);
    if crate::crypto::ct_eq(&p, next) {
        return Ok((s.clone(), true));
    }
    if !crate::crypto::ct_eq(&p, current) {
        return Err(err(
            "keyslot-mismatch",
            "the current passphrase is not the one keyd holds",
        ));
    }
    let staged = s
        .next_p
        .as_ref()
        .filter(|n| crate::crypto::ct_eq(&unhex(n), next))
        .ok_or_else(|| {
            err(
                "keyslot-not-staged",
                "the new passphrase was not staged before the old keyslot went",
            )
        })?;
    let keyslot_gen = s
        .keyslot_gen
        .checked_add(1)
        .filter(|g| *g <= 9_007_199_254_740_991)
        .ok_or_else(|| err("malformed", "bad keyslot generation"))?;
    Ok((
        BootShareState {
            p: staged.clone(),
            keyslot_gen,
            next_p: None,
            current: s.current.clone(),
            wrapped: s.wrapped.clone(),
            pending: s.pending.clone(),
        },
        false,
    ))
}

fn hex_of<const N: usize>(o: &Map<String, Value>, k: &str) -> Option<[u8; N]> {
    let v = o.get(k)?.as_str()?;
    if Some(v.len()) != N.checked_mul(2)
        || !v
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    unhex(v).as_slice().try_into().ok()
}

/// `disk.backup.sign` (TS `diskBackupManifestForKeyd`): the manifest fields for a `flagship/disk-backup/v3` wire the
/// daemon sealed, at keyd's generation (no `next`) or the one a keyslot change moves to. The wire gets the public
/// shape check (TS `parseDiskBackup`): exact keys, `v` 3, and an envelope header that agrees with it.
///
/// # Errors
/// `malformed` for anything that is not such a wire, or a `next` that is not 64 bytes.
pub fn manifest_for_keyd(
    s: &BootShareState,
    backup: Option<&Value>,
    next: Option<&[u8]>,
    issued_at: u64,
) -> Result<flagship_crypto::disk_backup_manifest::DiskBackupManifest, BootShareError> {
    use flagship_crypto::disk_backup_manifest::{DiskBackupManifest, p_commit, sealed_digest};
    use flagship_protocol::envelope::EnvelopeHeader;
    use flagship_protocol::suite::SuiteId;
    let bad = || err("malformed", "bad backup");
    let o = backup.and_then(Value::as_object).ok_or_else(bad)?;
    let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys
        != [
            "accountId",
            "issuedAt",
            "recipientKeyId",
            "sealed",
            "serverId",
            "umkEpoch",
            "v",
        ]
        || o.get("v").and_then(Value::as_u64) != Some(3)
    {
        return Err(bad());
    }
    let account_id: [u8; 16] = hex_of(o, "accountId").ok_or_else(bad)?;
    let server_id: [u8; 32] = hex_of(o, "serverId").ok_or_else(bad)?;
    let recipient_key_id: [u8; 32] = hex_of(o, "recipientKeyId").ok_or_else(bad)?;
    let umk_epoch = gen_of(o.get("umkEpoch")).ok_or_else(bad)?;
    let wire_issued_at = o
        .get("issuedAt")
        .and_then(Value::as_u64)
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or_else(bad)?;
    let sealed_hex = o
        .get("sealed")
        .and_then(Value::as_str)
        .filter(|v| {
            !v.is_empty()
                && v.len() % 2 == 0
                && v.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .ok_or_else(bad)?;
    let sealed = unhex(sealed_hex);
    let (h, _, _) = EnvelopeHeader::decode_envelope(&sealed).map_err(|_| bad())?;
    let body = flagship_crypto::seal::ENC_LEN + 64 + flagship_crypto::seal::TAG_LEN;
    if h.suite != SuiteId::HybridSealV1
        || h.purpose != flagship_crypto::account_backup::PURPOSE_DISK_BACKUP_V3
        || h.sender_key_id != server_id
        || h.recipient_key_id != Some(recipient_key_id)
        || h.issued_at != wire_issued_at
        || usize::try_from(h.body_len).ok() != Some(body)
    {
        return Err(bad());
    }
    let p = unhex(&s.p);
    let (keyslot_gen, pass): (u64, &[u8]) = match next {
        None => (s.keyslot_gen, &p),
        Some(n) if n.len() != 64 => {
            return Err(err("malformed", "the disk passphrase must be 64 bytes"));
        }
        Some(n) if crate::crypto::ct_eq(&p, n) => (s.keyslot_gen, n),
        Some(n) => (s.keyslot_gen.checked_add(1).ok_or_else(bad)?, n),
    };
    let pass: &[u8; 64] = pass.try_into().map_err(|_| bad())?;
    Ok(DiskBackupManifest {
        account_id,
        server_id,
        recipient_key_id,
        umk_epoch,
        keyslot_gen,
        p_commit: p_commit(&server_id, keyslot_gen, pass),
        sealed_digest: sealed_digest(&sealed),
        issued_at,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn state() -> BootShareState {
        provision(&[0x11; 64], &[0x22; 64]).unwrap()
    }

    #[test]
    fn advance_needs_the_staged_passphrase() {
        let (p, n) = ([0x11u8; 64], [0x5cu8; 64]);
        let s = state();
        assert_eq!(
            advance_keyslot(&s, &p, &n).unwrap_err().code,
            "keyslot-not-staged"
        );
        assert_eq!(
            stage_keyslot(&s, &[0xee; 64], &n).unwrap_err().code,
            "keyslot-mismatch"
        );
        let (staged, already) = stage_keyslot(&s, &p, &n).unwrap();
        assert!(!already);
        assert_eq!(staged.next_p.as_deref(), Some(hex(&n).as_str()));
        assert_eq!(staged.keyslot_gen, 1);
        assert!(stage_keyslot(&staged, &p, &n).unwrap().1);
        let text = state_json(&staged);
        assert!(text.contains("\"keyslotGen\":1,\"nextP\":"));
        assert_eq!(
            check_state(&serde_json::from_str(&text).unwrap()).unwrap(),
            staged
        );
        assert_eq!(
            advance_keyslot(&staged, &p, &[0xab; 64]).unwrap_err().code,
            "keyslot-not-staged"
        );
        let (moved, already) = advance_keyslot(&staged, &p, &n).unwrap();
        assert!(!already);
        assert_eq!(moved.p, hex(&n));
        assert_eq!(moved.keyslot_gen, 2);
        assert_eq!(moved.next_p, None);
        assert_eq!(moved.wrapped, staged.wrapped);
        assert!(advance_keyslot(&moved, &p, &n).unwrap().1);
        assert!(stage_keyslot(&moved, &p, &n).unwrap().1);
    }

    #[test]
    fn a_staged_passphrase_equal_to_p_is_malformed() {
        let mut v: Value = serde_json::from_str(&state_json(&state())).unwrap();
        let p = v["P"].clone();
        v.as_object_mut().unwrap().insert("nextP".into(), p);
        assert_eq!(check_state(&v).unwrap_err().code, "malformed");
    }
}
