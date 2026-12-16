//! What the box identity key may sign and how fast: an exact port of `packages/keyd/src/policy.ts`.

use std::collections::HashMap;

use crate::wire::{ErrorCode, KeydError, KeydResult, js_is_space};

/// `BOX_SIGN_PURPOSES`. A conformance test compares this list with the TS source.
pub const BOX_SIGN_PURPOSES: &[&str] = &[
    "flagship/install-service/v1",
    // A marketplace listing and the upload of its code bundle (server-daemon marketplace/routes.ts).
    "flagship/marketplace-list/v2",
    "flagship/marketplace-bundle-upload/v1",
    "flagship/update-pull/v1",
    "flagship/secret-request/v1",
    "flagship/tunnel-hello/v2",
    "flagship/daemon-status/v1",
    "flagship/box-health/v1",
    // The outbound proxy's lane (server-daemon outboundProxy/lane.ts).
    "flagship/box-proxy-lane/v1",
    "flagship/service-invite-list/v1",
    "flagship/service-invite-create-fetch/v1",
    "flagship/service-invite-co-manager/v1",
    "flagship/service-invite-box-revoke/v1",
    "flagship/server-revoke-by-self/v1",
    "flagship/server-migration-attach/v1",
    "flagship/server-migration-ack/v1",
    "flagship/pod-binding/v1",
    "flagship/pb-manifest/v1",
    "flagship/mint-reservation/v1",
    "flagship/lan-hint/v1",
    "flagship/lan-hint/v2",
    "flagship/direct-address/v1",
    "flagship/overlay-quic-key/v1",
    "flagship/rescue-hello/v1",
    "flagship/dns01-publish/v1",
    "flagship/dns01-delete/v1",
    "flagship/box-trust-status/v1",
    "flagship/box-read-token-request/v1",
    "flagship/server-register/v1",
    "flagship/org-server-register/v1",
    "flagship/org-box-kem/v1",
    "flagship/org-box-log-head/v1",
    "flagship/org-read-token-request/v1",
    "flagship/put-sealed-luks-key/v1",
    "flagship/boot-suspension/v1",
    "flagship/boot-auth/v1",
    "flagship/boot-key-binding/v1",
    "flagship/pq-key-binding/v1",
    "flagship/boot-key-binding/v2",
    "flagship/boot-key-binding/v3",
    "flagship/box-kem-binding/v1",
    "flagship/archive-rewrap/v1",
    "flagship/pq-session-accept/v1",
    "flagship/pq-session-finish/v1",
    "flagship/inject/v1",
    "flagship/sibling-hello/v1",
    "flagship/sibling-sync/v1",
    "flagship/push-relay/v1",
    "flagship/app-copy-fetch/v1",
    "flagship/app-sync-hello/v1",
    "flagship/app-sync-crown-request/v1",
    "flagship/cluster-backup-frame/v1",
    "flagship/pb-http/v1",
    "flagship/app-release/v1",
    "flagship/identity-header/v1",
    "flagship/custom-domain-cert/v1",
    "flagship/pb-checkin/v1",
    "flagship/pb-directory/v1",
    "flagship/pb-tokens/v1",
    "flagship/pb-redeem/v1",
    "flagship/pb-filler-fetch/v1",
    "flagship/pb-filler-proof/v1",
    "flagship/pb-root-deposit/v1",
    "flagship/chat-wire/v1",
    "flagship/certificate-order/v1",
    "flagship/relay-attachment/v1",
    "flagship/box-claim-receipt/v1",
    // The server join (pq-suites.md §28.12): hybrid only, the "server" role only.
    "flagship/server-join/v1",
    // The tunnel hello (pq-suites.md §36): hybrid only, this box's own key.
    "flagship/tunnel-hello/v3",
    "pb-put",
    "pb-resp",
    "pb/request-peers/v1",
];

/// `SWK_HKDF_LABELS`: the only workload-key derivations keyd hands out (both unsalted).
pub const SWK_HKDF_LABELS: &[&str] = &[
    "flagship.pb-manifest.v1",
    "flagship/peer-backup-key/v1",
    "flagship/reissue-journal-key/v1",
];

/// `UNSEAL_PURPOSES`: the sealed messages keyd opens and returns.
pub const UNSEAL_PURPOSES: &[&str] = &["pairing-order", "disk-rekey-key"];

/// `isDiskRekeyKey`: UTF-8 `flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<diskKeyHex>`, the
/// domain `[a-z0-9.-]{1,253}`, the epoch a canonical decimal of at most 16 digits, the key 16 to 256
/// bytes of lowercase hex.
pub fn is_disk_rekey_key(plain: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(plain) else {
        return false;
    };
    let Some(rest) = text.strip_prefix("flagship/disk-rekey-key/v1|") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('|').collect();
    let [domain, epoch, key] = parts.as_slice() else {
        return false;
    };
    let domain_ok = (1..=253).contains(&domain.len())
        && domain
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-');
    let epoch_ok = (1..=16).contains(&epoch.len())
        && epoch.bytes().all(|c| c.is_ascii_digit())
        && (*epoch == "0" || !epoch.starts_with('0'));
    let key_ok = key.len() % 2 == 0
        && (32..=512).contains(&key.len())
        && key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    domain_ok && epoch_ok && key_ok
}

/// `isPairingOrder`: UTF-8 JSON `{"request": {"type": "add-paired-session", ..}, "signature": "..", ..}`.
pub fn is_pairing_order(plain: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(plain) else {
        return false;
    };
    let Ok(serde_json::Value::Object(o)) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(serde_json::Value::Object(r)) = o.get("request") else {
        return false;
    };
    r.get("type").and_then(serde_json::Value::as_str) == Some("add-paired-session")
        && o.get("signature").is_some_and(serde_json::Value::is_string)
}

fn is_service_label(p: &str) -> bool {
    let b = p.as_bytes();
    let ok = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    b.first().is_some_and(ok) && b.len() <= 63 && b.iter().all(|c| ok(c) || *c == b'-')
}

/// `isServiceId`: `<creator>--<slug>` or a bare `<slug>`, each half a lowercase DNS label.
pub fn is_service_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split("--").collect();
    parts.len() <= 2 && parts.iter().all(|p| is_service_label(p))
}

pub const MAX_SIGN_BYTES: usize = 256 * 1024;

/// `RELAY_ATTACHMENT_MAX_MS`: the longest relay attachment the box key signs (`ATTACH_TTL_MS`).
pub const RELAY_ATTACHMENT_MAX_MS: u64 = 30 * 60_000;

/// A canonical decimal (`^(?:0|[1-9][0-9]{0,15})$`), as the TS policy reads relay-attachment times.
pub(crate) fn canonical_decimal(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let ok = match b {
        [b'0'] => true,
        [first, rest @ ..] => {
            (b'1'..=b'9').contains(first) && rest.len() <= 15 && rest.iter().all(u8::is_ascii_digit)
        }
        [] => false,
    };
    if ok { s.parse().ok() } else { None }
}

fn no_purpose() -> KeydError {
    KeydError::forbidden("the message does not start with a purpose")
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

/// `purposeOf`: everything before the first `|` of the message's first 256 bytes, which must
/// be valid UTF-8 (a fatal `TextDecoder`, which also drops one leading BOM).
pub fn purpose_of(msg: &[u8]) -> KeydResult<String> {
    let head = msg.get(..msg.len().min(256)).unwrap_or(msg);
    let text = std::str::from_utf8(head).map_err(|_| no_purpose())?;
    let text = strip_bom(text);
    match text.find('|') {
        Some(bar) if bar > 0 => Ok(text.get(..bar).unwrap_or_default().to_owned()),
        _ => Err(no_purpose()),
    }
}

/// `checkSign`. Returns the purpose to record in the audit log.
pub fn check_sign(msg: &[u8], public_key_hex: &str, allowed: &[&str]) -> KeydResult<String> {
    check_sign_with(msg, public_key_hex, allowed, None)
}

/// `HYBRID_ONLY_PURPOSES`: signed with both keys only (`sign.hybrid`).
pub const HYBRID_ONLY_PURPOSES: &[&str] = &[
    "flagship/pq-key-binding/v1",
    "flagship/boot-key-binding/v2",
    "flagship/boot-key-binding/v3",
    "flagship/box-kem-binding/v1",
    "flagship/pq-session-accept/v1",
    "flagship/pq-session-finish/v1",
    "flagship/box-claim-receipt/v1",
    "flagship/app-sync-crown-request/v1",
    "flagship/server-join/v1",
    "flagship/tunnel-hello/v3",
];

fn receipt_text_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b' ' | b'-'))
}

fn lower_hex_len(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The claim receipt's fixed shape: the box's own two keys and one claim transcript.
fn claim_receipt_ok(msg: &[u8], public_key_hex: &str, mldsa_pub_hex: Option<&str>) -> bool {
    let Ok(text) = std::str::from_utf8(msg) else {
        return false;
    };
    let p: Vec<&str> = text.split('|').collect();
    let [_, mode, domain, serial, keys, p5, p6, p7, p8, issued] = p.as_slice() else {
        return false;
    };
    let own = format!("{public_key_hex}{}", mldsa_pub_hex.unwrap_or(""));
    let serial_ok = (8..=64).contains(&serial.len())
        && serial
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    let issued_ok = !issued.is_empty()
        && issued.len() <= 16
        && issued.bytes().all(|c| c.is_ascii_digit())
        && (*issued == "0" || !issued.starts_with('0'));
    (*mode == "open" || *mode == "code")
        && session_domain_ok(domain)
        && serial_ok
        && *keys == own
        && (p5.is_empty() || lower_hex_len(p5, 64))
        && receipt_text_ok(p6)
        && receipt_text_ok(p7)
        && lower_hex_len(p8, 128)
        && issued_ok
}

/// `flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>` (boxKem.ts): the box vouches
/// only for its own receive key, as the box (TS `checkSign`).
pub fn box_kem_binding_ok(msg: &[u8], public_key_hex: &str, kem_key_id_hex: Option<&str>) -> bool {
    let Ok(text) = std::str::from_utf8(msg) else {
        return false;
    };
    let p: Vec<&str> = text.split('|').collect();
    let [_, domain, stk, kid, issued] = p.as_slice() else {
        return false;
    };
    let issued_ok = !issued.is_empty()
        && issued.len() <= 16
        && issued.bytes().all(|c| c.is_ascii_digit())
        && (*issued == "0" || !issued.starts_with('0'));
    session_domain_ok(domain)
        && *stk == public_key_hex
        && kem_key_id_hex.is_some_and(|k| *kid == k)
        && issued_ok
}

fn session_domain_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.len() <= 253
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
}

/// `checkSign` with its `hybrid` argument: the STK's ML-DSA public key when the request is
/// `sign.hybrid`, `None` for `sign`.
pub fn check_sign_with(
    msg: &[u8],
    public_key_hex: &str,
    allowed: &[&str],
    mldsa_pub_hex: Option<&str>,
) -> KeydResult<String> {
    check_sign_inner(msg, public_key_hex, allowed, mldsa_pub_hex, false)
}

/// `checkSign` with `masterEvidence: true` (the `sign.identity` op): only a `master` assertion.
pub fn check_sign_master(msg: &[u8], public_key_hex: &str, allowed: &[&str]) -> KeydResult<String> {
    check_sign_inner(msg, public_key_hex, allowed, None, true)
}

fn check_sign_inner(
    msg: &[u8],
    public_key_hex: &str,
    allowed: &[&str],
    mldsa_pub_hex: Option<&str>,
    master_evidence: bool,
) -> KeydResult<String> {
    if msg.is_empty() || msg.len() > MAX_SIGN_BYTES {
        return Err(KeydError::bad_request("message size out of range"));
    }
    let purpose = purpose_of(msg)?;
    if !allowed.contains(&purpose.as_str()) {
        return Err(KeydError::forbidden(format!(
            "the box does not sign {}",
            js_slice(&purpose, 64)
        )));
    }
    if HYBRID_ONLY_PURPOSES.contains(&purpose.as_str()) && mldsa_pub_hex.is_none() {
        return Err(KeydError::forbidden(
            "the box signs that with both of its keys only",
        ));
    }
    if purpose == "flagship/pq-key-binding/v1" {
        // tag|role|subjectId|ed25519PubHex|mldsaPubHex|issuedAt
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = text.split('|').collect();
        let part = |i: usize| parts.get(i).copied();
        if parts.len() != 6
            || part(1) != Some("box-stk")
            || part(3) != Some(public_key_hex)
            || part(4) != mldsa_pub_hex
        {
            return Err(KeydError::forbidden(
                "the box binds only its own two keys, as the box",
            ));
        }
    }
    if purpose == "flagship/pq-session-accept/v1" || purpose == "flagship/pq-session-finish/v1" {
        // tag|<server domain>|<128-hex transcript digest>
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = text.split('|').collect();
        let digest_ok = parts.get(2).is_some_and(|d| {
            d.len() == 128
                && d.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        });
        if parts.len() != 3 || !parts.get(1).is_some_and(|d| session_domain_ok(d)) || !digest_ok {
            return Err(KeydError::forbidden(
                "a session signature names a server and one transcript digest",
            ));
        }
    }
    if purpose == "flagship/server-join/v1" {
        // tag|server|<accountId 32 hex>|<state hash 64 hex>: one join, as the box.
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = text.split('|').collect();
        let ok = matches!(parts.as_slice(), [_, "server", account, hash] if lower_hex_len(account, 32) && lower_hex_len(hash, 64));
        if !ok {
            return Err(KeydError::forbidden(
                "a server join names one account and one state, as the box",
            ));
        }
    }
    if purpose == "flagship/tunnel-hello/v3" {
        // tag|<server domain>|<stk pub 64 hex>|<nonce 64 hex>|<issuedAt ms>: one hello, this box's own key.
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = text.split('|').collect();
        let ok = matches!(parts.as_slice(), [_, domain, key, nonce, at]
            if session_domain_ok(domain)
                && *key == public_key_hex
                && lower_hex_len(nonce, 64)
                && !at.is_empty()
                && at.len() <= 16
                && at.bytes().all(|c| c.is_ascii_digit())
                && (*at == "0" || !at.starts_with('0')));
        if !ok {
            return Err(KeydError::forbidden(
                "a tunnel hello names one server and this box's own key",
            ));
        }
    }
    if purpose == "flagship/box-claim-receipt/v1"
        && !claim_receipt_ok(msg, public_key_hex, mldsa_pub_hex)
    {
        return Err(KeydError::forbidden(
            "a claim receipt names the box's own two keys and one claim transcript",
        ));
    }
    if purpose == "flagship/inject/v1" || purpose == "flagship/identity-header/v1" {
        // The identity the box asserts to an app (protocol identityAssertion.ts): a member's
        // rank, an anonymous visitor or an API key, one fixed shape each.
        let text = String::from_utf8_lossy(msg);
        if let Some(code) = identity_assertion_refusal(strip_bom(&text)) {
            return Err(KeydError::forbidden(format!(
                "the box asserts only a member, anonymous or an API key ({code})"
            )));
        }
        // Master is asserted only through sign.identity, with the owner's evidence keyd checks.
        let is_master = asserted_identity(strip_bom(&text)).is_some_and(|a| a.2 == "master");
        if is_master && !master_evidence {
            return Err(KeydError::forbidden(
                "master needs sign.identity with the owner's evidence",
            ));
        }
        if !is_master && master_evidence {
            return Err(KeydError::forbidden(
                "sign.identity is for master assertions only",
            ));
        }
    }
    if purpose == "flagship/relay-attachment/v1" {
        // tag|serverFqdn|boxPub|regGen|relayId|attachedAt|issuedAt|notAfter
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = text.split('|').collect();
        let issued = parts.get(6).and_then(|s| canonical_decimal(s));
        let not_after = parts.get(7).and_then(|s| canonical_decimal(s));
        let span_ok = matches!((issued, not_after), (Some(i), Some(n)) if n > i && n.checked_sub(i).is_some_and(|d| d <= RELAY_ATTACHMENT_MAX_MS));
        if parts.len() != 8 || parts.get(2).copied() != Some(public_key_hex) || !span_ok {
            return Err(KeydError::forbidden(
                "the box attaches only itself, for at most 30 minutes",
            ));
        }
    }
    if purpose == "flagship/boot-suspension/v1" || purpose == "flagship/boot-auth/v1" {
        let text = String::from_utf8_lossy(msg);
        let parts: Vec<&str> = strip_bom(&text).split('|').collect();
        let part = |i: usize| parts.get(i).copied();
        if purpose == "flagship/boot-suspension/v1" {
            // tag|serverDomain|epoch|seq|action|reason|signer|issuedAt
            let seq_ok = part(3).map(js_number).is_some_and(|n| n >= 1.0);
            if parts.len() != 8 || part(6) != Some("box") || part(4) != Some("suspend") || !seq_ok {
                return Err(KeydError::forbidden(
                    "the box key may only sign a suspend, as the box",
                ));
            }
        } else if parts.len() != 8 || part(1) != Some("box") || part(5) != Some(public_key_hex) {
            // tag|role|serverDomain|method|path|pubKeyHex|nonceHex|issuedAt
            return Err(KeydError::forbidden(
                "the box key signs boot requests as the box only",
            ));
        }
    }
    Ok(purpose)
}

const ASSERTED_RANKS: &[&str] = &["member", "manager", "master"];

fn assertion_field(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

fn assertion_time(s: &str) -> bool {
    let b = s.as_bytes();
    match b {
        [b'0'] => true,
        [first, rest @ ..] => {
            (b'1'..=b'9').contains(first) && rest.len() <= 15 && rest.iter().all(u8::is_ascii_digit)
        }
        [] => false,
    }
}

fn api_user(s: &str) -> bool {
    s.strip_prefix("apikey:").is_some_and(|k| {
        (1..=64).contains(&k.len())
            && k.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    })
}

fn user_role_refusal(user: &str, role: &str, api_allowed: bool) -> Option<&'static str> {
    if !assertion_field(user) {
        return Some("bad-user");
    }
    if role == "anonymous" {
        return (user != "anonymous").then_some("bad-user");
    }
    if role == "api" {
        if !api_allowed {
            return Some("bad-role");
        }
        return (!api_user(user)).then_some("bad-user");
    }
    if !ASSERTED_RANKS.contains(&role) {
        return Some("bad-role");
    }
    (user == "anonymous" || user.starts_with("apikey:")).then_some("bad-user")
}

/// `checkIdentityAssertion` (protocol identityAssertion.ts): `None` for a well-formed
/// `flagship/inject/v1` or `flagship/identity-header/v1`, else the refusal code. Vectors:
/// packages/protocol/test-vectors/identity-assertion.
/// `assertedIdentity`: (app, user, role) of a well-formed assertion (app `None` for the header).
pub fn asserted_identity(text: &str) -> Option<(Option<&str>, &str, &str)> {
    if identity_assertion_refusal(text).is_some() {
        return None;
    }
    let p: Vec<&str> = text.split('|').collect();
    match p.first().copied() {
        Some("flagship/inject/v1") => {
            Some((p.get(1).copied(), p.get(2).copied()?, p.get(3).copied()?))
        }
        _ => Some((None, p.get(1).copied()?, p.get(2).copied()?)),
    }
}

fn is_hex_len(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The evidence keyd checks before it signs `master` (TS `MasterEvidence`).
#[derive(Debug)]
pub struct MasterEvidence<'a> {
    pub app_id: &'a str,
    pub identity_pub_hex: &'a str,
    /// The key the owner's statement names (the device that signed in); the identity key when `None`.
    pub sign_in_pub_hex: Option<&'a str>,
    pub statement: &'a str,
    pub signature_hex: &'a str,
}

/// `checkMasterEvidence` (identityAssertion.ts), same codes in the same order.
#[allow(clippy::too_many_arguments)]
pub fn check_master_evidence(
    text: &str,
    ev: &MasterEvidence<'_>,
    irk_pub_hex: &str,
    admin_root_pub_hex: Option<&str>,
    now: i64,
    stable_id_of: &dyn Fn(&str, &[u8; 32]) -> String,
    verify: &dyn Fn(&str, &[u8], &str) -> bool,
    held: &crate::revocations::HeldRevocations,
) -> Option<&'static str> {
    let Some((app, user, role)) = asserted_identity(text) else {
        return Some("not-master");
    };
    if role != "master" {
        return Some("not-master");
    }
    if !assertion_field(ev.app_id) || !is_hex_len(ev.identity_pub_hex, 64) {
        return Some("bad-evidence");
    }
    if ev.statement.len() > 4096 || !is_hex_len(ev.signature_hex, 128) {
        return Some("bad-evidence");
    }
    if app.is_some_and(|a| a != ev.app_id) {
        return Some("wrong-app");
    }
    let Some(pub_bytes) = crate::crypto::from_hex(ev.identity_pub_hex)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        return Some("bad-evidence");
    };
    if stable_id_of(ev.app_id, &pub_bytes) != user {
        return Some("wrong-member");
    }
    if ev.sign_in_pub_hex.is_some_and(|k| !is_hex_len(k, 64)) {
        return Some("bad-evidence");
    }
    let key = ev.sign_in_pub_hex.unwrap_or(ev.identity_pub_hex);
    let root = admin_root_pub_hex.filter(|r| is_hex_len(r, 64));
    let signer = root.unwrap_or(irk_pub_hex);
    let p: Vec<&str> = ev.statement.split('|').collect();
    let part = |i: usize| p.get(i).copied().unwrap_or_default();
    let skewed = |at: u64| {
        i64::try_from(at).map_or(true, |a| {
            a > now.saturating_add(crate::revocations::SKEW_MS)
        })
    };
    let is_grant = part(0) == "flagship/device-capability-grant/v2";
    let (target, issued_at) = match part(0) {
        "flagship/device-capability-grant/v2" => {
            if p.len() != 8 {
                return Some("bad-evidence");
            }
            if part(4) != key {
                return Some("wrong-key");
            }
            if root.is_some() && !part(5).split(',').any(|x| x == "admin") {
                return Some("not-admin");
            }
            if canonical_decimal(part(7)).is_none_or(|e| i64::try_from(e).is_ok_and(|e| e <= now)) {
                return Some("expired");
            }
            let Some(issued) = canonical_decimal(part(6)) else {
                return Some("bad-evidence");
            };
            if skewed(issued) {
                return Some("future");
            }
            (format!("device:{key}"), None)
        }
        "flagship/app-rank/v1" => {
            if p.len() != 5 {
                return Some("bad-evidence");
            }
            if part(1) != ev.app_id {
                return Some("wrong-app");
            }
            let dev = format!("device:{key}");
            let aid = format!("aid:{key}");
            let own_aid = format!("aid:{}", ev.identity_pub_hex);
            if part(2) != dev && part(2) != aid && part(2) != own_aid {
                return Some("wrong-key");
            }
            if part(3) != "master" {
                return Some("not-admin");
            }
            let Some(issued) = canonical_decimal(part(4)) else {
                return Some("bad-evidence");
            };
            if skewed(issued) {
                return Some("future");
            }
            (part(2).to_owned(), Some(issued))
        }
        _ => return Some("bad-evidence"),
    };
    if !verify(ev.signature_hex, ev.statement.as_bytes(), signer) {
        return Some("bad-signature");
    }
    let target_key = target.split_once(':').map_or("", |(_, k)| k);
    if (is_grant && held.grant_revoked(part(1))) || held.key_revoked(target_key) {
        return Some("revoked");
    }
    let (latest_at, latest_rank) = held.latest(ev.app_id, &target)?;
    let superseded = match issued_at {
        None => latest_rank != "master",
        Some(at) => *latest_at > at || (*latest_at == at && latest_rank != "master"),
    };
    superseded.then_some("superseded")
}

pub fn identity_assertion_refusal(text: &str) -> Option<&'static str> {
    let parts: Vec<&str> = text.split('|').collect();
    let part = |i: usize| parts.get(i).copied().unwrap_or_default();
    match part(0) {
        "flagship/inject/v1" => {
            if parts.len() != 5 && parts.len() != 6 {
                return Some("bad-shape");
            }
            if !assertion_field(part(1)) {
                return Some("bad-app");
            }
            if let Some(r) = user_role_refusal(part(2), part(3), true) {
                return Some(r);
            }
            if !assertion_time(part(4)) {
                return Some("bad-time");
            }
            if part(3) == "api" {
                return (parts.len() != 6 || !matches!(part(5), "read" | "write"))
                    .then_some("bad-scope");
            }
            (parts.len() == 6).then_some("bad-shape")
        }
        "flagship/identity-header/v1" => {
            if parts.len() != 4 {
                return Some("bad-shape");
            }
            if let Some(r) = user_role_refusal(part(1), part(2), false) {
                return Some(r);
            }
            (!assertion_time(part(3))).then_some("bad-time")
        }
        _ => Some("not-an-assertion"),
    }
}

/// `s.slice(0, n)` for UTF-16 code units, never splitting a surrogate pair.
pub fn js_slice(s: &str, n: usize) -> &str {
    let mut units = 0usize;
    for (i, c) in s.char_indices() {
        units = units.saturating_add(c.len_utf16());
        if units > n {
            return s.get(..i).unwrap_or_default();
        }
    }
    s
}

/// JavaScript's `Number(string)` (ToNumber applied to a String).
pub fn js_number(s: &str) -> f64 {
    let t = s.trim_matches(|c: char| js_is_space(c));
    if t.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(digits) = t.strip_prefix(prefix) {
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            let mut v = 0.0f64;
            for c in digits.chars() {
                v = v * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0));
            }
            return v;
        }
    }
    let (sign, body) = match t.as_bytes().first() {
        Some(b'+') => (1.0, t.get(1..).unwrap_or_default()),
        Some(b'-') => (-1.0, t.get(1..).unwrap_or_default()),
        _ => (1.0, t),
    };
    if body == "Infinity" {
        return sign * f64::INFINITY;
    }
    if !is_decimal_literal(body) {
        return f64::NAN;
    }
    body.parse::<f64>().map_or(f64::NAN, |v| sign * v)
}

/// StrUnsignedDecimalLiteral: digits [. digits?] | . digits, then an optional exponent.
fn is_decimal_literal(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i = i.saturating_add(1);
        }
        *i > start
    };
    let int = digits(&mut i);
    let mut frac = false;
    if b.get(i) == Some(&b'.') {
        i = i.saturating_add(1);
        frac = digits(&mut i);
    }
    if !int && !frac {
        return false;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i = i.saturating_add(1);
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i = i.saturating_add(1);
        }
        if !digits(&mut i) {
            return false;
        }
    }
    i == b.len()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limit {
    pub per_second: f64,
    pub burst: f64,
}

/// `DEFAULT_RATE_LIMITS`, in the TS declaration order.
pub const DEFAULT_RATE_LIMITS: &[(&str, Limit)] = &[
    (
        "sign",
        Limit {
            per_second: 2000.0,
            burst: 4000.0,
        },
    ),
    (
        "sign.hybrid",
        Limit {
            per_second: 200.0,
            burst: 400.0,
        },
    ),
    (
        "vault.sign",
        Limit {
            per_second: 8.0,
            burst: 32.0,
        },
    ),
    (
        "vault.prepare.v3",
        Limit {
            per_second: 0.2,
            burst: 4.0,
        },
    ),
    (
        "vault.replacement.prove.v3",
        Limit {
            per_second: 8.0,
            burst: 32.0,
        },
    ),
    (
        "vault.replacement.sign.v3",
        Limit {
            per_second: 8.0,
            burst: 32.0,
        },
    ),
    (
        "vault.sign.v3",
        Limit {
            per_second: 8.0,
            burst: 32.0,
        },
    ),
    (
        "vault.prove.v3",
        Limit {
            per_second: 8.0,
            burst: 32.0,
        },
    ),
    (
        "unseal",
        Limit {
            per_second: 50.0,
            burst: 100.0,
        },
    ),
    (
        "tls.sign",
        Limit {
            per_second: 500.0,
            burst: 1000.0,
        },
    ),
    (
        "tls.createKey",
        Limit {
            per_second: 24.0 / 3600.0,
            burst: 24.0,
        },
    ),
    (
        "tls.directNames",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "tls.install",
        Limit {
            per_second: 0.2,
            burst: 10.0,
        },
    ),
    (
        "acme.sign",
        Limit {
            per_second: 2.0,
            burst: 60.0,
        },
    ),
    (
        "acme.importGranted",
        Limit {
            per_second: 1.0 / 60.0,
            burst: 3.0,
        },
    ),
    (
        "acme.create",
        Limit {
            per_second: 1.0 / 60.0,
            burst: 3.0,
        },
    ),
    (
        "provision.swk",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "provision.cgk",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "org.pin",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "org.head",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "authority.pin",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "authority.project",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "access.record",
        Limit {
            per_second: 2.0,
            burst: 10.0,
        },
    ),
    (
        "disk.provision",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "boot.share.status",
        Limit {
            per_second: 1.0,
            burst: 20.0,
        },
    ),
    (
        "unlock.wraps",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "boot.share.commit",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "disk.backup.sign",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "disk.keyslot.stage",
        Limit {
            per_second: 0.1,
            burst: 5.0,
        },
    ),
    (
        "disk.keyslot.advance",
        Limit {
            per_second: 0.1,
            burst: 5.0,
        },
    ),
    (
        "disk.keyslot.report",
        Limit {
            per_second: 1.0,
            burst: 20.0,
        },
    ),
    (
        "cgk.orgAdopt",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "policy.rename",
        Limit {
            per_second: 0.1,
            burst: 3.0,
        },
    ),
    (
        "owner.rotate",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "rekey.cgk",
        Limit {
            per_second: 0.1,
            burst: 5.0,
        },
    ),
    (
        "rekey.swk",
        Limit {
            per_second: 0.1,
            burst: 5.0,
        },
    ),
    (
        "archive.create",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "archive.passcodeSlot",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "archive.import",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "archive.restoreOpen",
        Limit {
            per_second: 0.1,
            burst: 10.0,
        },
    ),
    (
        "*",
        Limit {
            per_second: 5000.0,
            burst: 10000.0,
        },
    ),
];

pub fn default_rate_limits() -> HashMap<String, Limit> {
    DEFAULT_RATE_LIMITS
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: f64,
}

/// Token bucket per operation, the same arithmetic as the TS `RateLimiter`.
#[derive(Debug)]
pub struct RateLimiter {
    limits: HashMap<String, Limit>,
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn new(limits: HashMap<String, Limit>) -> Self {
        Self {
            limits,
            buckets: HashMap::new(),
        }
    }

    /// `now_ms` is wall-clock milliseconds, as `Date.now()`.
    pub fn take(&mut self, op: &str, now_ms: f64) -> bool {
        let Some(cfg) = self
            .limits
            .get(op)
            .or_else(|| self.limits.get("*"))
            .copied()
        else {
            return true;
        };
        let mut b = self.buckets.get(op).copied().unwrap_or(Bucket {
            tokens: cfg.burst,
            at: now_ms,
        });
        b.tokens = cfg
            .burst
            .min(b.tokens + ((now_ms - b.at) / 1000.0) * cfg.per_second);
        b.at = now_ms;
        let ok = b.tokens >= 1.0;
        if ok {
            b.tokens -= 1.0;
        }
        self.buckets.insert(op.to_owned(), b);
        ok
    }
}

/// Parse a rate-limit table in the TS option shape: `{"op": {"perSecond": n, "burst": n}}`.
pub fn parse_rate_limits(json: &str) -> KeydResult<HashMap<String, Limit>> {
    let bad = || {
        KeydError::new(
            ErrorCode::BadRequest,
            "rate limits must be {op: {perSecond, burst}}",
        )
    };
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| bad())?;
    let obj = v.as_object().ok_or_else(bad)?;
    let mut out = HashMap::new();
    for (k, l) in obj {
        let per_second = l
            .get("perSecond")
            .and_then(serde_json::Value::as_f64)
            .ok_or_else(bad)?;
        let burst = l
            .get("burst")
            .and_then(serde_json::Value::as_f64)
            .ok_or_else(bad)?;
        if !(per_second.is_finite() && burst.is_finite() && per_second >= 0.0 && burst >= 0.0) {
            return Err(bad());
        }
        out.insert(k.clone(), Limit { per_second, burst });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const PUB: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    fn ok(m: &str) -> String {
        check_sign(m.as_bytes(), PUB, BOX_SIGN_PURPOSES).unwrap()
    }
    fn denied(m: &[u8]) {
        assert!(
            check_sign(m, PUB, BOX_SIGN_PURPOSES).is_err(),
            "{:?}",
            String::from_utf8_lossy(m)
        );
    }

    #[test]
    fn claim_receipts_name_the_box_and_one_transcript() {
        let ml = "cd".repeat(1952);
        let receipt = |mode: &str, stk: &str, transcript: &str, extra: &str| {
            format!(
                "flagship/box-claim-receipt/v1|{mode}|home.alice.flagship.services|retail-serial-0001|{stk}||Mini PC N100|0.4.0|{transcript}|1790000000000{extra}"
            )
        };
        let own = format!("{PUB}{ml}");
        let good = receipt("open", &own, &"0f".repeat(64), "");
        assert_eq!(
            check_sign_with(good.as_bytes(), PUB, BOX_SIGN_PURPOSES, Some(&ml)).unwrap(),
            "flagship/box-claim-receipt/v1"
        );
        assert!(check_sign(good.as_bytes(), PUB, BOX_SIGN_PURPOSES).is_err());
        for bad in [
            receipt(
                "open",
                &format!("{}{ml}", "ef".repeat(32)),
                &"0f".repeat(64),
                "",
            ),
            receipt("other", &own, &"0f".repeat(64), ""),
            receipt("open", &own, &"0f".repeat(63), ""),
            receipt("open", &own, &"0f".repeat(64), "|more"),
        ] {
            assert!(
                check_sign_with(bad.as_bytes(), PUB, BOX_SIGN_PURPOSES, Some(&ml)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn disk_rekey_keys() {
        let key = "ab".repeat(64);
        assert!(is_disk_rekey_key(
            format!("flagship/disk-rekey-key/v1|home.alice.flagship.services|2|{key}").as_bytes()
        ));
        for bad in [
            format!("flagship/disk-rekey-key/v1|home.alice.flagship.services|02|{key}"),
            format!("flagship/disk-rekey-key/v1|Home|2|{key}"),
            format!("flagship/disk-rekey-key/v1|home|2|{}", "ab".repeat(8)),
            format!("flagship/disk-rekey-key/v1|home|2|{key}|x"),
            format!("flagship/disk-rekey-key/v2|home|2|{key}"),
            format!("flagship/disk-rekey-key/v1|home|2|{}", "AB".repeat(64)),
        ] {
            assert!(!is_disk_rekey_key(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn service_ids_and_pairing_orders() {
        for id in ["alice--chess", "habit-tracker", "a--b-", "x"] {
            assert!(is_service_id(id), "{id}");
        }
        let long = "a".repeat(64);
        for id in [
            "Alice--chess",
            "a--b--c",
            "a---b",
            "--b",
            "a--",
            "-a",
            "a b",
            "a.b",
            "",
            long.as_str(),
        ] {
            assert!(!is_service_id(id), "{id}");
        }
        assert!(is_pairing_order(
            br#"{"request":{"type":"add-paired-session"},"signature":"aa"}"#
        ));
        for bad in [
            &br#"{"request":{"type":"x"},"signature":"aa"}"#[..],
            br#"{"request":{"type":"add-paired-session"},"signature":1}"#,
            br#"[{"request":{"type":"add-paired-session"},"signature":"aa"}]"#,
            b"\xef\xbb\xbf{}",
            &[0x11u8; 32],
        ] {
            assert!(!is_pairing_order(bad));
        }
    }

    #[test]
    fn signs_the_health_timers_report() {
        // healthReporter.ts asks keyd (`sign-health`) so a strict installation keeps the box's health.
        assert_eq!(
            check_sign_with(
                br#"flagship/box-health/v1|{"v":1}"#,
                PUB,
                BOX_SIGN_PURPOSES,
                Some("ab")
            )
            .unwrap(),
            "flagship/box-health/v1"
        );
        assert_eq!(
            ok(r#"flagship/box-health/v1|{"v":1}"#),
            "flagship/box-health/v1"
        );
    }

    #[test]
    fn signs_the_box_purposes() {
        assert_eq!(
            ok("flagship/secret-request/v1|a|b"),
            "flagship/secret-request/v1"
        );
        assert_eq!(
            ok("flagship/inject/v1|app|user|member|1"),
            "flagship/inject/v1"
        );
        assert_eq!(ok("pb-put|a|1|2|peer"), "pb-put");
        assert_eq!(
            ok("\u{feff}flagship/inject/v1|x|anonymous|anonymous|1"),
            "flagship/inject/v1"
        );
        assert_eq!(
            ok("flagship/app-release/v1|app|1"),
            "flagship/app-release/v1"
        );
        for t in [
            "pb-checkin",
            "pb-directory",
            "pb-tokens",
            "pb-redeem",
            "pb-filler-fetch",
            "pb-filler-proof",
            "pb-root-deposit",
        ] {
            let tag = format!("flagship/{t}/v1");
            assert_eq!(ok(&format!("{tag}|home.a.flagship.services|1")), tag);
        }
    }

    #[test]
    fn refuses_authority_untagged_and_binary() {
        for m in [
            "flagship/root-entitlement/v1|x",
            "flagship/server-update/v1|x",
            "flagship/order/power-off/v1|x",
            "flagship/account-self-delete/v1|x",
            "flagship/membership/v1|x",
            "flagship/service-grant/v1|x",
            "flagship/app-rank/v1|x",
            "flagship/debug-access/v2|x",
            "flagship/server-share/v1|x",
            "flagship/re-pair-veto/v1|x",
            "no-separator",
            "|leading",
            "random bytes",
            "flagship/inject/v1",
            "flagship/inject/v1 |x",
            "FLAGSHIP/inject/v1|x",
        ] {
            denied(m.as_bytes());
        }
        denied(&[0xff, 0xfe, 0x7c, 1]);
        denied(&[]);
        let mut big = b"flagship/inject/v1|".to_vec();
        big.resize(MAX_SIGN_BYTES + 1, b'a');
        assert_eq!(
            check_sign(&big, PUB, BOX_SIGN_PURPOSES).unwrap_err().code,
            ErrorCode::BadRequest
        );
        // A multi-byte character cut by the 256-byte head window is not text, as in TS.
        let mut cut = vec![b'a'; 255];
        cut.extend_from_slice("é|x".as_bytes());
        denied(&cut);
    }

    #[test]
    fn only_a_suspend_as_the_box() {
        let s = |signer: &str, action: &str, seq: &str| {
            format!(
                "flagship/boot-suspension/v1|home.a.flagship.services|2|{seq}|{action}|dead-man|{signer}|1760000000000"
            )
        };
        assert_eq!(ok(&s("box", "suspend", "1")), "flagship/boot-suspension/v1");
        assert_eq!(
            ok(&s("box", "suspend", " 0x10 ")),
            "flagship/boot-suspension/v1"
        );
        denied(s("owner", "suspend", "1").as_bytes());
        denied(s("box", "resume", "1").as_bytes());
        denied(s("box", "suspend", "0").as_bytes());
        denied(s("box", "suspend", "").as_bytes());
        denied(s("box", "suspend", "abc").as_bytes());
        denied(b"flagship/boot-suspension/v1|x|1|1|suspend|r|box");
    }

    #[test]
    fn relay_attachments_only_for_this_box_and_at_most_30_minutes() {
        let a = |key: &str, issued: &str, not_after: &str| {
            format!(
                "flagship/relay-attachment/v1|home.a.flagship.services|{key}|1|iad1|1760000000000|{issued}|{not_after}"
            )
        };
        assert_eq!(
            ok(&a(PUB, "1760000000000", "1760001800000")),
            "flagship/relay-attachment/v1"
        );
        assert_eq!(
            ok(&a(PUB, "1760000000000", "1760000000001")),
            "flagship/relay-attachment/v1"
        );
        denied(a(&"00".repeat(32), "1760000000000", "1760001800000").as_bytes());
        denied(a(PUB, "1760000000000", "1760001800001").as_bytes());
        denied(a(PUB, "1760000000000", "1760000000000").as_bytes());
        denied(a(PUB, "1760000000000", "01760001800000").as_bytes());
        denied(a(PUB, "1760000000000", " 1760001800000").as_bytes());
        denied(
            format!("flagship/relay-attachment/v1|home.a.flagship.services|{PUB}|1|iad1|1|2")
                .as_bytes(),
        );
        denied(format!("{}|x", a(PUB, "1760000000000", "1760001800000")).as_bytes());
    }

    #[test]
    fn boot_requests_only_as_the_box_with_its_own_key() {
        let a = |role: &str, key: &str| {
            format!(
                "flagship/boot-auth/v1|{role}|home.a.flagship.services|GET|/api/boot/x|{key}|aabb|1760000000000"
            )
        };
        assert_eq!(ok(&a("box", PUB)), "flagship/boot-auth/v1");
        denied(a("owner", PUB).as_bytes());
        denied(a("box", &"00".repeat(32)).as_bytes());
    }

    #[test]
    fn js_number_matches_to_number() {
        for (s, v) in [
            ("1", 1.0),
            (" 2 ", 2.0),
            ("+5", 5.0),
            ("-5", -5.0),
            ("1e3", 1000.0),
            (".5", 0.5),
            ("5.", 5.0),
            ("0x1f", 31.0),
            ("0b11", 3.0),
            ("0o7", 7.0),
            ("", 0.0),
            ("\u{a0}3\n", 3.0),
        ] {
            assert!((js_number(s) - v).abs() < f64::EPSILON, "{s}");
        }
        assert!(js_number("Infinity").is_infinite());
        for s in [
            "abc", "1_0", "inf", "NaN", "0x", "-0x1", "1e", "e3", ".", "infinity", "1 2",
        ] {
            assert!(js_number(s).is_nan(), "{s}");
        }
    }

    #[test]
    fn rate_limiter_spends_refills_and_is_per_op() {
        let mut limits = HashMap::new();
        limits.insert(
            "sign".to_owned(),
            Limit {
                per_second: 1.0,
                burst: 2.0,
            },
        );
        limits.insert(
            "*".to_owned(),
            Limit {
                per_second: 100.0,
                burst: 100.0,
            },
        );
        let mut l = RateLimiter::new(limits);
        assert_eq!(
            [
                l.take("sign", 0.0),
                l.take("sign", 0.0),
                l.take("sign", 0.0)
            ],
            [true, true, false]
        );
        assert!(l.take("other", 0.0));
        assert!(l.take("sign", 1000.0));
    }

    #[test]
    fn js_slice_counts_utf16_units() {
        assert_eq!(js_slice("abc", 2), "ab");
        assert_eq!(js_slice("a\u{1F600}b", 2), "a");
        assert_eq!(js_slice("a\u{1F600}b", 3), "a\u{1F600}");
    }

    #[test]
    fn identity_assertions_match_the_shared_vectors() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../packages/protocol/test-vectors/identity-assertion/vectors.json"
        ))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let cases = v.get("cases").and_then(|c| c.as_array()).unwrap();
        assert!(cases.len() > 20);
        for c in cases {
            let msg = c.get("msg").and_then(|m| m.as_str()).unwrap();
            let want = c.get("expect").and_then(|e| e.as_str());
            assert_eq!(identity_assertion_refusal(msg), want, "{msg}");
        }
    }

    #[test]
    fn master_evidence_matches_the_shared_vectors() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../packages/protocol/test-vectors/identity-assertion/master-evidence.json"
        ))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let s = |x: &serde_json::Value| x.as_str().unwrap().to_owned();
        let swk: [u8; 32] = crate::crypto::from_hex(&s(&v["swk"]))
            .unwrap()
            .try_into()
            .unwrap();
        for id in v["stableIds"].as_array().unwrap() {
            let p: [u8; 32] = crate::crypto::from_hex(&s(&id["identityPubHex"]))
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(
                crate::crypto::member_stable_id(&swk, &s(&id["app"]), &p),
                s(&id["stableId"])
            );
        }
        let now = v["now"].as_i64().unwrap();
        let verify = |sig: &str, m: &[u8], pk: &str| -> bool {
            let k: [u8; 32] = crate::crypto::from_hex(pk).unwrap().try_into().unwrap();
            let g: [u8; 64] = crate::crypto::from_hex(sig).unwrap().try_into().unwrap();
            ed25519_dalek::VerifyingKey::from_bytes(&k)
                .unwrap()
                .verify_strict(m, &ed25519_dalek::Signature::from_bytes(&g))
                .is_ok()
        };
        let stable = |app: &str, p: &[u8; 32]| crate::crypto::member_stable_id(&swk, app, p);
        for c in v["cases"].as_array().unwrap() {
            let ev = &c["ev"];
            let (app, idp, st, sig) = (
                s(&ev["appId"]),
                s(&ev["identityPubHex"]),
                s(&ev["statement"]),
                s(&ev["signatureHex"]),
            );
            let e = MasterEvidence {
                app_id: &app,
                identity_pub_hex: &idp,
                sign_in_pub_hex: None,
                statement: &st,
                signature_hex: &sig,
            };
            let root = c["anchors"]["adminRootPubHex"].as_str();
            let held = c
                .get("held")
                .map(|h| crate::revocations::HeldRevocations::from_value(h).unwrap())
                .unwrap_or_default();
            let got = check_master_evidence(
                &s(&c["msg"]),
                &e,
                &s(&c["anchors"]["irkPubHex"]),
                root,
                now,
                &stable,
                &verify,
                &held,
            );
            assert_eq!(
                got.unwrap_or("ok"),
                c["expect"].as_str().unwrap(),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn plain_sign_refuses_master() {
        let pk = "ab".repeat(32);
        let m = b"flagship/inject/v1|john--chess|0123456789abcdef0123456789abcdef|master|1";
        assert!(check_sign(m, &pk, BOX_SIGN_PURPOSES).is_err());
        assert!(check_sign_master(m, &pk, BOX_SIGN_PURPOSES).is_ok());
        let mgr = b"flagship/inject/v1|john--chess|0123456789abcdef0123456789abcdef|manager|1";
        assert!(check_sign(mgr, &pk, BOX_SIGN_PURPOSES).is_ok());
        assert!(check_sign_master(mgr, &pk, BOX_SIGN_PURPOSES).is_err());
    }
}
