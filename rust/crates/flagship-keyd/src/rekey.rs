//! keyd's side of an account-key change (TS `rekey.ts`, docs/account-key-rotation.md "Servers").
//!
//! keyd follows the account's key lane only on evidence it checks under the admin root it holds:
//! `owner.rotate` moves the root (`flagship/admin-root-rotation/v1`, signed by the old root) and the
//! account key and epoch (`flagship/account-key-rotation/v1`, signed by the root it names);
//! `rekey.cgk` / `rekey.swk` replace a key once per epoch under that root. State:
//! `owner-key.json` `{ irkPubHex, adminRootPubHex, epoch, slots: { cgk, swk } }`.

use std::path::Path;

use serde_json::{Map, Value};

const TAG_ROOT: &str = "flagship/admin-root-rotation/v1";
const TAG_HOP: &str = "flagship/account-key-rotation/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerKeyState {
    pub irk_pub_hex: String,
    pub admin_root_pub_hex: String,
    pub epoch: Option<u64>,
    pub slot_cgk: Option<u64>,
    pub slot_swk: Option<u64>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn uint(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 16
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= 9_007_199_254_740_991)
}

fn as_uint(v: Option<&Value>) -> Option<u64> {
    let f = v?.as_f64()?;
    (f >= 0.0 && f.fract() == 0.0 && f <= 9_007_199_254_740_991.0).then_some(f as u64)
}

impl OwnerKeyState {
    #[must_use]
    pub fn load(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        let irk = v.get("irkPubHex")?.as_str()?;
        let root = v.get("adminRootPubHex")?.as_str()?;
        if !is_hex64(irk) || !is_hex64(root) {
            return None;
        }
        let slots = v.get("slots");
        Some(Self {
            irk_pub_hex: irk.to_owned(),
            admin_root_pub_hex: root.to_owned(),
            epoch: as_uint(v.get("epoch")),
            slot_cgk: as_uint(slots.and_then(|s| s.get("cgk"))),
            slot_swk: as_uint(slots.and_then(|s| s.get("swk"))),
        })
    }

    /// The same JSON shape the TS backend writes.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut slots = Map::new();
        if let Some(c) = self.slot_cgk {
            slots.insert("cgk".into(), Value::from(c));
        }
        if let Some(s) = self.slot_swk {
            slots.insert("swk".into(), Value::from(s));
        }
        let mut o = Map::new();
        o.insert("irkPubHex".into(), Value::from(self.irk_pub_hex.clone()));
        o.insert(
            "adminRootPubHex".into(),
            Value::from(self.admin_root_pub_hex.clone()),
        );
        o.insert("epoch".into(), self.epoch.map_or(Value::Null, Value::from));
        o.insert("slots".into(), Value::Object(slots));
        Value::Object(o).to_string()
    }
}

#[derive(Debug)]
pub struct LaneEvent {
    pub root_rotation: bool,
    pub canonical: String,
    pub signature_hex: String,
}

/// Parses `events` (1 to 64 lane events); the error is the refusal text.
pub fn parse_lane_events(v: Option<&Value>) -> Result<Vec<LaneEvent>, &'static str> {
    let list = v
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= 64)
        .ok_or("events must be 1 to 64 lane events")?;
    list.iter()
        .map(|e| {
            let kind = e.get("kind").and_then(Value::as_str);
            let canonical = e
                .get("canonical")
                .and_then(Value::as_str)
                .filter(|c| c.len() <= 4096);
            let sig = e.get("signatureHex").and_then(Value::as_str);
            match (kind, canonical, sig) {
                (Some(k @ ("admin-root-rotation" | "account-key-rotation")), Some(c), Some(s)) => {
                    Ok(LaneEvent {
                        root_rotation: k == "admin-root-rotation",
                        canonical: c.to_owned(),
                        signature_hex: s.to_lowercase(),
                    })
                }
                _ => Err("malformed lane event"),
            }
        })
        .collect()
}

/// TS `swkCommitHex`: SHA-256 of `flagship/swk-commit/v1|` and the SWK, lowercase hex.
#[must_use]
pub fn swk_commit_hex(swk: &[u8; 32]) -> String {
    let mut buf = b"flagship/swk-commit/v1|".to_vec();
    buf.extend_from_slice(swk);
    crate::wire::to_hex(&crate::crypto::sha256(&buf))
}

#[must_use]
pub fn verify_text(sig_hex: &str, msg: &str, pub_hex: &str) -> bool {
    if sig_hex.len() != 128 || !is_hex64(pub_hex) {
        return false;
    }
    let (Some(sig), Some(key)) = (
        crate::crypto::from_hex(sig_hex),
        crate::crypto::from_hex(pub_hex),
    ) else {
        return false;
    };
    let (Ok(sig), Ok(key)) = (
        <[u8; 64]>::try_from(sig.as_slice()),
        <[u8; 32]>::try_from(key.as_slice()),
    ) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|k| {
        k.verify_strict(msg.as_bytes(), &ed25519_dalek::Signature::from_bytes(&sig))
            .is_ok()
    })
}

/// TS `applyLaneEvents`: replay from `from`; an event that departs from keyd's position and does
/// not verify refuses the whole call.
pub fn apply_lane_events(
    from: &OwnerKeyState,
    username: &str,
    events: &[LaneEvent],
) -> Result<OwnerKeyState, &'static str> {
    let mut next = from.clone();
    for e in events {
        let f: Vec<&str> = e.canonical.split('|').collect();
        if e.root_rotation {
            let [tag, user, old_root, new_root, issued] = f.as_slice() else {
                return Err("malformed admin-root rotation");
            };
            if *tag != TAG_ROOT
                || *user != username
                || !is_hex64(old_root)
                || !is_hex64(new_root)
                || uint(issued).is_none()
            {
                return Err("malformed admin-root rotation");
            }
            if *old_root != next.admin_root_pub_hex {
                continue;
            }
            if !verify_text(&e.signature_hex, &e.canonical, &next.admin_root_pub_hex) {
                return Err("an admin-root rotation is not signed by the root keyd holds");
            }
            next.admin_root_pub_hex = (*new_root).to_owned();
            continue;
        }
        let [
            tag,
            user,
            from_epoch,
            to_epoch,
            old_irk,
            new_irk,
            _,
            _,
            _,
            hop_root,
            _,
            _,
            _,
            _,
            _,
        ] = f.as_slice()
        else {
            return Err("malformed account-key change");
        };
        if *tag != TAG_HOP || *user != username {
            return Err("malformed account-key change");
        }
        let Some(from_epoch) = uint(from_epoch) else {
            return Err("malformed account-key change");
        };
        let Some(next_epoch) = from_epoch.checked_add(1) else {
            return Err("malformed account-key change");
        };
        if uint(to_epoch) != Some(next_epoch)
            || !is_hex64(old_irk)
            || !is_hex64(new_irk)
            || !is_hex64(hop_root)
        {
            return Err("malformed account-key change");
        }
        if *old_irk != next.irk_pub_hex {
            continue;
        }
        if next.epoch.is_some_and(|e| e != from_epoch) {
            return Err("the change does not start at the epoch keyd holds");
        }
        if *hop_root != next.admin_root_pub_hex
            || !verify_text(&e.signature_hex, &e.canonical, &next.admin_root_pub_hex)
        {
            return Err("the account-key change is not signed by the admin root keyd holds");
        }
        next.irk_pub_hex = (*new_irk).to_owned();
        next.epoch = Some(next_epoch);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::arithmetic_side_effects)]
    use super::*;
    use ed25519_dalek::Signer;

    const VECTOR_COMMIT_11: &str =
        "54c8971dbf8f279bb3618334c0456fea4ec26e762f4b0454d0ad5b83bad4c9ee";

    fn key(b: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
    }
    fn hex(b: &[u8]) -> String {
        crate::wire::to_hex(b)
    }
    fn hop(
        from: u64,
        old: &str,
        new: &str,
        root: &str,
        signer: &ed25519_dalek::SigningKey,
    ) -> LaneEvent {
        let z = "00".repeat(32);
        let c = format!(
            "{TAG_HOP}|alice|{from}|{}|{old}|{new}|web|{z}|{z}|{root}|none|{z}|none|{}|1000",
            from + 1,
            "ab".repeat(16)
        );
        let s = hex(&signer.sign(c.as_bytes()).to_bytes());
        LaneEvent {
            root_rotation: false,
            canonical: c,
            signature_hex: s,
        }
    }

    #[test]
    fn follows_root_then_hop_and_refuses_forgeries() {
        let (root, root2) = (key(0x61), key(0x62));
        let rh = hex(root.verifying_key().as_bytes());
        let rh2 = hex(root2.verifying_key().as_bytes());
        let (irk0, irk1) = (
            hex(key(0x63).verifying_key().as_bytes()),
            hex(key(0x64).verifying_key().as_bytes()),
        );
        let start = OwnerKeyState {
            irk_pub_hex: irk0.clone(),
            admin_root_pub_hex: rh.clone(),
            epoch: None,
            slot_cgk: None,
            slot_swk: None,
        };
        assert!(apply_lane_events(&start, "alice", &[hop(0, &irk0, &irk1, &rh, &root2)]).is_err());
        let rot = format!("{TAG_ROOT}|alice|{rh}|{rh2}|900");
        let rot_sig = hex(&root.sign(rot.as_bytes()).to_bytes());
        let events = [
            LaneEvent {
                root_rotation: true,
                canonical: rot,
                signature_hex: rot_sig,
            },
            hop(0, &irk0, &irk1, &rh2, &root2),
        ];
        let next = apply_lane_events(&start, "alice", &events).expect("verified lane");
        assert_eq!(
            (
                next.irk_pub_hex.as_str(),
                next.admin_root_pub_hex.as_str(),
                next.epoch
            ),
            (irk1.as_str(), rh2.as_str(), Some(1))
        );
        assert_eq!(
            apply_lane_events(&next, "alice", &events).expect("replay"),
            next
        );
        assert!(apply_lane_events(&next, "alice", &[hop(4, &irk1, &irk0, &rh2, &root2)]).is_err());
        assert_eq!(OwnerKeyState::load(Path::new("/nonexistent")), None);
        // packages/protocol/test-vectors/server-rekey/vectors.json `swkCommit`.
        assert_eq!(swk_commit_hex(&[0x11; 32]), VECTOR_COMMIT_11);
    }
}
