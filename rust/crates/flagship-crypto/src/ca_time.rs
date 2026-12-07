//! CA-signed time for the boot client (pq-suites.md §17, §30; Q01 P18), the Rust twin of TS `verifySignedTime`
//! (`signedTime.ts`) over the chain the daemon builds (`caTrustChainFromFolder`: `verifyMandateChainFromPin` +
//! `gateCaLeasesPq` + `authorizedCaKeys`), with the CA's hybrid half (`caKeyPq.ts`).
//!
//! The box asks `.com` for the time with a fresh nonce (`POST /api/time`) and accepts the answer only when its key is
//! a CA key the baked maintainer pin authorizes at that time, through a lease whose PQ companion verifies under a
//! ca-track key the baked CA lease pin names, and the CA's hybrid signature over the same bytes verifies under a CA
//! key that holder named. The chain comes from `/boot/flagship-ca-trust.json` (the daemon's copy of `.maintainers/`;
//! the pins, not the file, are the trust root). Leases are gated at the answer's own time.
//!
//! Vectors: `packages/protocol/test-vectors/boot-ca-time/vectors.json` (`npx tsx tools/boot-ca-time-vectors.ts`).

use flagship_protocol::SuiteId;
use flagship_protocol::parse::{encode_lower_hex, parse_lower_hex};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::entitlements::verify as ed25519_verify;
use crate::key_id::key_id;
use crate::maintainer_ca::{
    authorized_ca_keys, ca_endorsement_canonical, verify_mandate_chain_from_pin,
};
use crate::release::RELEASE_POLICY;
use crate::trust::{
    BindingWire, Envelope, Expectation, Role, VerifiedBinding, verify_binding,
    verify_critical_signature,
};

pub const TAG_SIGNED_TIME: &str = "flagship/signed-time/v1";
pub const TAG_CA_LEASE_V2: &str = "flagship/ca-lease/v2";
pub const TAG_CA_KEY_PQ: &str = "flagship/ca-key-pq/v1";
pub const CA_LEASE_PQ_BINDING_SUBJECT: &str = "flagship-ca-track";
pub const CA_KEY_BINDING_SUBJECT: &str = "flagship-ca";
/// The daemon's copy of the ca-track snapshot on `/boot`: `{v:1, mandates, endorsements, pqBindings, pqEndorsements}`.
pub const BOOT_CA_TRUST_FILE: &str = "flagship-ca-trust.json";
const HYBRID_SUITE: &str = "hybrid-ed25519-mldsa65/v1";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// TS `CaLeasePqPin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaLeasePqPin {
    pub key_ids: Vec<String>,
    pub legacy_leases: Vec<String>,
}

impl CaLeasePqPin {
    /// TS `CA_LEASE_PQ_PIN` (`caLeasePq.ts`), baked: the vectors' `bakedPins` must match.
    #[must_use]
    pub fn baked() -> Self {
        Self {
            // BEGIN CA_LEASE_PQ_PIN (generated)
            key_ids: vec![
                "1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434".to_owned(),
            ],
            legacy_leases: [
                "05992604e11f53b3ede67ac98c089faa8b45e23b6f543fdba1927a08df29f57f",
                "38d5ebb0d6ebf7742416076366ce3ef50c02273f91515224b2937c56e958c278",
                "6f11e97e0ce6fc6e77edf2aa2676c08fa2d73424803b5900cc22479194f4a363",
                "a1606216cf39cccc9d02e2d22d74874037da59f137bb065e55c9f6d9937f14a4",
            ]
            .map(str::to_owned)
            .to_vec(),
            // END CA_LEASE_PQ_PIN
        }
    }

    /// From the TS wire form (`{version:1, keyIds, legacyLeases}`).
    #[must_use]
    pub fn from_value(v: &Value) -> Option<Self> {
        let list = |k: &str| -> Option<Vec<String>> {
            v.get(k)?
                .as_array()?
                .iter()
                .map(|x| x.as_str().map(str::to_ascii_lowercase))
                .collect()
        };
        (v.get("version")?.as_u64()? == 1).then_some(())?;
        Some(Self {
            key_ids: list("keyIds")?,
            legacy_leases: list("legacyLeases")?,
        })
    }

    #[must_use]
    pub fn configured(&self) -> bool {
        !self.key_ids.is_empty()
    }
}

/// `/boot/flagship-ca-trust.json`. Anything but `{v:1, …}` with the four arrays is an empty snapshot, which
/// authorizes no key.
#[derive(Clone, Debug, Default)]
pub struct CaTrustBundle {
    pub mandates: Vec<Value>,
    pub endorsements: Vec<Value>,
    pub pq_bindings: Vec<Value>,
    pub pq_endorsements: Vec<Value>,
}

impl CaTrustBundle {
    #[must_use]
    pub fn from_value(v: &Value) -> Self {
        let arr = |k: &str| v.get(k).and_then(Value::as_array).cloned();
        if v.get("v").and_then(Value::as_u64) != Some(1) {
            return Self::default();
        }
        match (
            arr("mandates"),
            arr("endorsements"),
            arr("pqBindings"),
            arr("pqEndorsements"),
        ) {
            (Some(mandates), Some(endorsements), Some(pq_bindings), Some(pq_endorsements)) => {
                Self {
                    mandates,
                    endorsements,
                    pq_bindings,
                    pq_endorsements,
                }
            }
            _ => Self::default(),
        }
    }

    /// The CA keys authorized at `now` (ms), leases gated by the PQ rule at `now`.
    #[must_use]
    pub fn authorized_ca_keys(
        &self,
        mandate_pin: &str,
        lease_pin: &CaLeasePqPin,
        now: u64,
    ) -> Vec<String> {
        if mandate_pin.is_empty() {
            return Vec::new();
        }
        let chain = verify_mandate_chain_from_pin(mandate_pin, &self.mandates);
        let leases = gate_ca_leases_pq(
            &self.endorsements,
            &self.pq_bindings,
            &self.pq_endorsements,
            lease_pin,
            now,
        );
        authorized_ca_keys(&leases, &chain, i64::try_from(now).unwrap_or(i64::MAX))
    }
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sig_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn safe_uint(v: Option<&Value>) -> Option<u64> {
    let x = v?;
    let n = x.as_u64().or_else(|| {
        let f = x.as_f64()?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        (f.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&f)).then_some(f as u64)
    })?;
    (n <= MAX_SAFE_INTEGER).then_some(n)
}

/// TS `pqKeyBindingFromWire`'s shape check: exactly the seven fields, as a [`BindingWire`].
pub(crate) fn binding_wire(v: &Value) -> Option<BindingWire<'_>> {
    let o: &Map<String, Value> = v.as_object()?;
    let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys
        != [
            "ed25519PubHex",
            "issuedAt",
            "mldsaPubHex",
            "role",
            "signature",
            "subjectId",
            "v",
        ]
    {
        return None;
    }
    let version = u8::try_from(o.get("v")?.as_u64()?)
        .ok()
        .filter(|v| *v == 1 || *v == 2)?;
    Some(BindingWire {
        version,
        role: o.get("role")?.as_str()?,
        subject_id: o.get("subjectId")?.as_str()?,
        ed25519_pub_hex: o.get("ed25519PubHex")?.as_str()?,
        mldsa_pub_hex: o.get("mldsaPubHex")?.as_str()?,
        issued_at: safe_uint(o.get("issuedAt"))?,
        signature_hex: o.get("signature")?.as_str()?,
    })
}

fn binding_key_id(b: &VerifiedBinding) -> String {
    encode_lower_hex(&key_id(
        SuiteId::HybridSigEd25519MlDsa65V1,
        b.hybrid_key().as_bytes(),
    ))
}

fn wire_key_id(w: &BindingWire<'_>) -> Option<String> {
    let pk = parse_lower_hex(
        &format!("{}{}", w.ed25519_pub_hex, w.mldsa_pub_hex),
        0,
        1 << 16,
    )
    .ok()?;
    Some(encode_lower_hex(&key_id(
        SuiteId::HybridSigEd25519MlDsa65V1,
        &pk,
    )))
}

/// TS `caTrackBindings`: the ca-track holder's verified hybrid keys whose key id the pin names, by key id.
#[must_use]
pub fn ca_track_bindings(
    wires: &[Value],
    pin: &CaLeasePqPin,
    now: u64,
) -> Vec<(String, VerifiedBinding)> {
    let mut out: Vec<(String, VerifiedBinding)> = Vec::new();
    for raw in wires {
        let Some(w) = binding_wire(raw) else { continue };
        let Some(id) = wire_key_id(&w) else { continue };
        if !pin.key_ids.contains(&id) {
            continue;
        }
        let e = Expectation {
            role: Role::ReleaseKey,
            subject_id: CA_LEASE_PQ_BINDING_SUBJECT,
            ed25519_pub_hex: w.ed25519_pub_hex,
            mldsa_pub_hex: None,
            now,
            min_issued_at: None,
        };
        if let Ok(b) = verify_binding(&w, &e) {
            let id = binding_key_id(&b);
            out.retain(|(k, _)| *k != id);
            out.push((id, b));
        }
    }
    out
}

/// TS `caLeaseV1Digest`.
#[must_use]
pub fn ca_lease_v1_digest(e: &Value) -> Option<String> {
    Some(encode_lower_hex(&Sha256::digest(
        ca_endorsement_canonical(e)?.as_bytes(),
    )))
}

fn companion_verifies(
    e: &Value,
    digest: &str,
    wire: &Value,
    bindings: &[(String, VerifiedBinding)],
) -> bool {
    let s = |k: &str| wire.get(k).and_then(Value::as_str);
    let id = e.get("endorsementId").and_then(Value::as_str);
    if s("kind") != Some("CaEndorsementPq")
        || wire.get("version").and_then(Value::as_u64) != Some(2)
        || id.is_none()
        || s("endorsementId") != id
        || s("v1Digest") != Some(digest)
        || s("suite") != Some(HYBRID_SUITE)
    {
        return false;
    }
    let (Some(kid), Some(sig), Some(id)) = (s("keyId"), s("signature"), id) else {
        return false;
    };
    if !lower_hex(kid, 64) || !sig_hex(sig) {
        return false;
    }
    let Some((_, b)) = bindings.iter().find(|(k, _)| k == kid) else {
        return false;
    };
    let signed_by = e
        .get("signedBy")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if encode_lower_hex(b.ed25519_pub()) != signed_by {
        return false;
    }
    let Ok(sig) = parse_lower_hex(sig, 0, 1 << 16) else {
        return false;
    };
    let msg = format!("{TAG_CA_LEASE_V2}|{id}|{digest}|{signed_by}|{kid}");
    b.hybrid_key()
        .verify(TAG_CA_LEASE_V2, msg.as_bytes(), &sig)
        .is_ok()
}

/// TS `gateCaLeasesPq(...).accepted`: without a pin every lease passes; with one a lease counts only with a verified
/// companion, or when its v1 digest is in `legacyLeases`.
#[must_use]
pub fn gate_ca_leases_pq(
    leases: &[Value],
    bindings: &[Value],
    companions: &[Value],
    pin: &CaLeasePqPin,
    now: u64,
) -> Vec<Value> {
    if !pin.configured() {
        return leases.to_vec();
    }
    let verified = ca_track_bindings(bindings, pin, now);
    leases
        .iter()
        .filter(|e| {
            let Some(digest) = ca_lease_v1_digest(e) else {
                return false;
            };
            if pin.legacy_leases.contains(&digest) {
                return true;
            }
            let id = e.get("endorsementId");
            companions
                .iter()
                .filter(|c| c.get("endorsementId") == id)
                .any(|c| companion_verifies(e, &digest, c, &verified))
        })
        .cloned()
        .collect()
}

/// TS `verifyCaKeyPq`: the CA's verified hybrid key, or the refusal code.
///
/// # Errors
/// `ca-pq-pin-unconfigured`, `ca-pq-malformed`, `ca-pq-not-authorized`, `ca-pq-binding`, `ca-pq-key-mismatch`,
/// `ca-pq-holder-unknown` or `ca-pq-statement`.
pub fn verify_ca_key_pq(
    wire: Option<&Value>,
    authorized: &[String],
    holder_bindings: &[Value],
    now: u64,
    pin: &CaLeasePqPin,
) -> Result<VerifiedBinding, &'static str> {
    if !pin.configured() {
        return Err("ca-pq-pin-unconfigured");
    }
    let w = wire.filter(|w| w.is_object()).ok_or("ca-pq-malformed")?;
    let s = |k: &str| w.get(k).and_then(Value::as_str);
    let sig = s("signature").filter(|x| sig_hex(x));
    if s("kind") != Some("CaKeyPq")
        || w.get("version").and_then(Value::as_u64) != Some(1)
        || sig.is_none()
    {
        return Err("ca-pq-malformed");
    }
    let (Some(ca_ed), Some(ca_kid), Some(holder_kid), Some(issued_at), Some(sig)) = (
        s("caEd25519PubHex").filter(|x| lower_hex(x, 64)),
        s("caKeyId").filter(|x| lower_hex(x, 64)),
        s("holderKeyId").filter(|x| lower_hex(x, 64)),
        safe_uint(w.get("issuedAt")),
        sig,
    ) else {
        return Err("ca-pq-malformed");
    };
    if !authorized.iter().any(|k| k.eq_ignore_ascii_case(ca_ed)) {
        return Err("ca-pq-not-authorized");
    }
    let binding = w
        .get("binding")
        .and_then(binding_wire)
        .and_then(|bw| {
            verify_binding(
                &bw,
                &Expectation {
                    role: Role::CaKey,
                    subject_id: CA_KEY_BINDING_SUBJECT,
                    ed25519_pub_hex: ca_ed,
                    mldsa_pub_hex: None,
                    now,
                    min_issued_at: None,
                },
            )
            .ok()
        })
        .ok_or("ca-pq-binding")?;
    if binding_key_id(&binding) != ca_kid {
        return Err("ca-pq-key-mismatch");
    }
    let holders = ca_track_bindings(holder_bindings, pin, now);
    let (_, holder) = holders
        .iter()
        .find(|(k, _)| k == holder_kid)
        .ok_or("ca-pq-holder-unknown")?;
    let st = format!("{TAG_CA_KEY_PQ}|{ca_ed}|{ca_kid}|{holder_kid}|{issued_at}");
    let sig = parse_lower_hex(sig, 0, 1 << 16).map_err(|_| "ca-pq-statement")?;
    holder
        .hybrid_key()
        .verify(TAG_CA_KEY_PQ, st.as_bytes(), &sig)
        .map_err(|_| "ca-pq-statement")?;
    Ok(binding)
}

/// What the CA's hybrid half is checked under: the CA keys the lease chain authorizes, the ca-track bindings and the
/// CA lease pin.
#[derive(Clone, Copy, Debug)]
pub struct CaPqTrust<'a> {
    pub authorized: &'a [String],
    pub holder_bindings: &'a [Value],
    pub pin: &'a CaLeasePqPin,
}

/// TS `caTimePqRefusal`: `Ok(())` when the CA's hybrid half over `message` verifies under a CA key the holder named
/// and that key is `key_hex`.
///
/// # Errors
/// `pq-required`, a [`verify_ca_key_pq`] code, `ca-pq-signature` or `ca-pq-not-authorized`.
pub fn ca_time_pq(
    pq: Option<&Value>,
    message: &[u8],
    purpose: &str,
    key_hex: &str,
    at: u64,
    trust: &CaPqTrust<'_>,
) -> Result<(), &'static str> {
    let p = pq.filter(|p| p.is_object()).ok_or("pq-required")?;
    let sig = p
        .get("signature")
        .and_then(Value::as_str)
        .filter(|s| sig_hex(s))
        .ok_or("pq-required")?;
    let binding = verify_ca_key_pq(
        p.get("caPq"),
        trust.authorized,
        trust.holder_bindings,
        at,
        trust.pin,
    )?;
    let ed = encode_lower_hex(binding.ed25519_pub());
    verify_critical_signature(
        message,
        purpose,
        Envelope {
            suite: HYBRID_SUITE,
            signature_hex: sig,
        },
        &ed,
        Some(&binding),
        &RELEASE_POLICY,
    )
    .map_err(|_| "ca-pq-signature")?;
    if ed.eq_ignore_ascii_case(key_hex) {
        Ok(())
    } else {
        Err("ca-pq-not-authorized")
    }
}

/// TS `verifySignedTime` with the chain from `bundle`: the authenticated time (ms) of `.com`'s answer to `nonce_hex`.
///
/// # Errors
/// `malformed`, `nonce`, `key-not-authorized`, `signature`, or a [`ca_time_pq`] code.
pub fn verify_signed_time(
    wire: &Value,
    nonce_hex: &str,
    bundle: &CaTrustBundle,
    mandate_pin: &str,
    lease_pin: &CaLeasePqPin,
) -> Result<u64, &'static str> {
    let w = wire.as_object().ok_or("malformed")?;
    let (Some(nonce), Some(t), Some(key), Some(sig)) = (
        w.get("nonce").and_then(Value::as_str),
        w.get("timeMs").filter(|v| v.is_number()),
        w.get("keyHex").and_then(Value::as_str),
        w.get("signature").and_then(Value::as_str),
    ) else {
        return Err("malformed");
    };
    let time = safe_uint(Some(t)).filter(|n| *n > 0).ok_or("malformed")?;
    if !lower_hex(key, 64) || !lower_hex(sig, 128) {
        return Err("malformed");
    }
    if nonce != nonce_hex {
        return Err("nonce");
    }
    let keys = bundle.authorized_ca_keys(mandate_pin, lease_pin, time);
    if !keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
        return Err("key-not-authorized");
    }
    if !lower_hex(nonce_hex, 64) {
        return Err("signature");
    }
    let msg = format!("{TAG_SIGNED_TIME}|{nonce_hex}|{time}");
    if !ed25519_verify(&msg, sig, key) {
        return Err("signature");
    }
    ca_time_pq(
        w.get("pq"),
        msg.as_bytes(),
        TAG_SIGNED_TIME,
        key,
        time,
        &CaPqTrust {
            authorized: &keys,
            holder_bindings: &bundle.pq_bindings,
            pin: lease_pin,
        },
    )?;
    Ok(time)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::maintainer_ca::MAINTAINER_PINNED_MANDATE_HASH;

    const VECTORS: &str =
        include_str!("../../../../packages/protocol/test-vectors/boot-ca-time/vectors.json");

    #[test]
    fn the_typescript_verdicts() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        let top = CaTrustBundle::from_value(&doc["bundle"]);
        for c in doc["cases"].as_array().unwrap() {
            let bundle = c
                .get("bundle")
                .map_or_else(|| top.clone(), CaTrustBundle::from_value);
            let pin = CaLeasePqPin::from_value(&c["caLeasePqPin"]).unwrap();
            let got = verify_signed_time(
                &c["wire"],
                c["nonce"].as_str().unwrap(),
                &bundle,
                c["mandatePin"].as_str().unwrap(),
                &pin,
            );
            let want = &c["expect"];
            let name = c["name"].as_str().unwrap();
            if want["ok"].as_bool().unwrap() {
                assert_eq!(got, Ok(want["timeMs"].as_u64().unwrap()), "{name}");
            } else {
                assert_eq!(got, Err(want["code"].as_str().unwrap()), "{name}");
            }
        }
    }

    #[test]
    fn the_baked_pins_are_the_typescript_ones() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(
            doc["bakedPins"]["mandate"].as_str().unwrap(),
            MAINTAINER_PINNED_MANDATE_HASH
        );
        assert_eq!(
            CaLeasePqPin::from_value(&doc["bakedPins"]["caLeasePq"]).unwrap(),
            CaLeasePqPin::baked()
        );
    }

    #[test]
    fn a_bundle_that_is_not_v1_authorizes_nothing() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        let mut b = doc["bundle"].clone();
        b["v"] = Value::from(2);
        assert!(CaTrustBundle::from_value(&b).mandates.is_empty());
    }
}
