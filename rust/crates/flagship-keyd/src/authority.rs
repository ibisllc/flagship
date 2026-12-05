//! keyd's `/boot` unlock projection (pq-suites.md §30.3, §28.6, §32.3; q01-plan-v2 P05). Port of
//! `packages/keyd/src/authority.ts`: same pin file (`authority.json`), same rule, same codes.
//!
//! keyd signs the projection with the STK, so it decides the content from evidence it checks
//! itself: the account and genesis pinned with the boot ceremony's token, the whole chain from
//! genesis verified hop by hop, never below the head it last projected, a `recovery-replace` only
//! after keyd's own 72 h from its first sight of the proposal, always for this box's own serverId.

use flagship_crypto::auth_state::{self, AuthState};
use serde_json::{Map, Value};

pub const AUTHORITY_PIN_FILE: &str = "authority.json";

/// A refusal: `malformed` (bad request) or a §26.5 code (forbidden), and a pin to save anyway
/// when a recovery proposal was seen for the first time.
#[derive(Debug)]
pub struct AuthorityError {
    pub code: String,
    pub message: String,
    pub pin: Option<Box<AuthorityPin>>,
}

fn err(code: &str, message: &str) -> AuthorityError {
    AuthorityError {
        code: code.to_owned(),
        message: message.to_owned(),
        pin: None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityPin {
    pub account_id: String,
    pub genesis_hash: String,
    pub head: Option<(u64, String)>,
    /// (hash, firstSeenAt, retry): keyd treats a proposal that follows a different, unapplied one within
    /// 30 days as a retry (7-day delay); it never sees cancels (TS `AuthorityPin.proposal`).
    pub proposal: Option<(String, u64, bool)>,
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes.saturating_mul(2)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn pos_int(v: Option<&Value>) -> Option<u64> {
    let n = v?.as_u64()?;
    (1..=9_007_199_254_740_991).contains(&n).then_some(n)
}

fn time(v: Option<&Value>) -> Option<u64> {
    let n = v?.as_u64()?;
    (n <= 9_007_199_254_740_991).then_some(n)
}

/// Parses `authority.json` (TS `checkAuthorityPin`).
///
/// # Errors
/// `malformed` for anything that is not a pin.
pub fn check_pin(x: &Value) -> Result<AuthorityPin, AuthorityError> {
    let o = x
        .as_object()
        .ok_or_else(|| err("malformed", "not an authority pin"))?;
    if o.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(err("malformed", "not an authority pin"));
    }
    let account_id = o
        .get("accountId")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 16))
        .ok_or_else(|| err("malformed", "bad accountId"))?;
    let genesis_hash = o
        .get("genesisHash")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 32))
        .ok_or_else(|| err("malformed", "bad genesisHash"))?;
    let head = match o.get("head") {
        None => None,
        Some(h) => {
            let v = pos_int(h.get("version")).ok_or_else(|| err("malformed", "bad head"))?;
            let s = h
                .get("stateHash")
                .and_then(Value::as_str)
                .filter(|s| is_hex(s, 32))
                .ok_or_else(|| err("malformed", "bad head"))?;
            Some((v, s.to_owned()))
        }
    };
    let proposal = match o.get("proposal") {
        None => None,
        Some(p) => {
            let h = p
                .get("hash")
                .and_then(Value::as_str)
                .filter(|s| is_hex(s, 32))
                .ok_or_else(|| err("malformed", "bad proposal"))?;
            let t = time(p.get("firstSeenAt")).ok_or_else(|| err("malformed", "bad proposal"))?;
            let r = p
                .get("retry")
                .and_then(Value::as_bool)
                .ok_or_else(|| err("malformed", "bad proposal"))?;
            Some((h.to_owned(), t, r))
        }
    };
    Ok(AuthorityPin {
        account_id: account_id.to_owned(),
        genesis_hash: genesis_hash.to_owned(),
        head,
        proposal,
    })
}

/// The pin as stored (same field order as the TS `JSON.stringify`).
#[must_use]
pub fn pin_json(p: &AuthorityPin) -> String {
    let mut o = Map::new();
    o.insert("v".into(), Value::from(1));
    o.insert("accountId".into(), Value::from(p.account_id.clone()));
    o.insert("genesisHash".into(), Value::from(p.genesis_hash.clone()));
    if let Some((v, h)) = &p.head {
        let mut m = Map::new();
        m.insert("version".into(), Value::from(*v));
        m.insert("stateHash".into(), Value::from(h.clone()));
        o.insert("head".into(), Value::Object(m));
    }
    if let Some((h, t, r)) = &p.proposal {
        let mut m = Map::new();
        m.insert("hash".into(), Value::from(h.clone()));
        m.insert("firstSeenAt".into(), Value::from(*t));
        m.insert("retry".into(), Value::from(*r));
        o.insert("proposal".into(), Value::Object(m));
    }
    Value::Object(o).to_string()
}

/// A proposal seen for the first time; a retry when it follows a different, unapplied one within
/// 30 days (TS `sighting`).
fn sighting(
    prev: Option<&(String, u64, bool)>,
    hash: &str,
    issued_at: u64,
    now: u64,
) -> (String, u64, bool) {
    let retry = prev.is_some_and(|(h, first, _)| {
        h != hash && issued_at.saturating_sub(*first) < auth_state::RECOVERY_RETRY_WINDOW_MS
    });
    (hash.to_owned(), now, retry)
}

/// The box's rule (§32.3): max(firstSeenAt + delay, cancelBy + R + SKEW), cancelBy = issuedAt + delay.
fn keyd_effect_at(first_seen: u64, retry: bool, issued_at: u64, normal_delay_ms: u64) -> u64 {
    let delay = if retry {
        auth_state::RECOVERY_RETRY_DELAY_MS
    } else {
        normal_delay_ms
    };
    first_seen.saturating_add(delay).max(
        issued_at
            .saturating_add(delay)
            .saturating_add(COMMAND_WINDOW_R)
            .saturating_add(auth_state::AUTH_SKEW_MS),
    )
}

/// The `recovery.cancel` command's window R (pq-suites §29.5), as `commandOps.ts`.
const COMMAND_WINDOW_R: u64 = 600_000;

fn refusal(r: &auth_state::Refusal, what: &str) -> AuthorityError {
    err(r.code, &format!("{what} refused: {}", r.code))
}

/// `authority.project` without the signature (TS `projectForKeyd`): the projection body and the
/// pin to save.
///
/// # Errors
/// As the TS function: `malformed`, a hop's §26.5 code, `auth-state-chain`, `recovery-pending`,
/// `auth-state-rollback`, `auth-state-fork`, `wrong-server`.
pub fn project_for_keyd(
    pin: &AuthorityPin,
    server_id: &str,
    args: &Map<String, Value>,
    now: u64,
) -> Result<(Value, AuthorityPin), AuthorityError> {
    let chain = args
        .get("chain")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .ok_or_else(|| err("malformed", "the chain must be a non-empty list of hops"))?;
    let share_gen =
        pos_int(args.get("shareGen")).ok_or_else(|| err("malformed", "bad shareGen or shareId"))?;
    let share_id = args
        .get("shareId")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 16))
        .ok_or_else(|| err("malformed", "bad shareGen or shareId"))?;
    let mut state: Option<AuthState> = None;
    let mut seen: Vec<(u64, String)> = Vec::new();
    let mut next = pin.clone();
    for raw in chain {
        let s = auth_state::verify_hop(
            state.as_ref(),
            raw,
            state.as_ref().map(|p| &p.records),
            now,
            false,
        )
        .map_err(|r| refusal(&r, "hop"))?;
        let version = s.body.get("version").and_then(Value::as_u64).unwrap_or(0);
        if state.is_none() {
            let acct = s
                .body
                .get("accountId")
                .and_then(Value::as_str)
                .unwrap_or("");
            if acct != pin.account_id || s.state_hash != pin.genesis_hash {
                return Err(err(
                    "auth-state-chain",
                    "the chain does not start at the pinned genesis",
                ));
            }
        }
        let transition = s
            .body
            .get("transition")
            .and_then(Value::as_str)
            .unwrap_or("");
        if transition == "recovery-replace" && version > pin.head.as_ref().map_or(0, |h| h.0) {
            let delay_ms = state
                .as_ref()
                .and_then(|p| p.body.get("recoveryDelaySec"))
                .and_then(Value::as_u64)
                .unwrap_or(auth_state::RECOVERY_DELAY_SEC)
                .saturating_mul(1000);
            let issued = s.body.get("issuedAt").and_then(Value::as_u64).unwrap_or(0);
            match &pin.proposal {
                Some((h, first, retry)) if *h == s.state_hash => {
                    if now < keyd_effect_at(*first, *retry, issued, delay_ms) {
                        return Err(err(
                            "recovery-pending",
                            "keyd has not seen this account recovery for its full delay yet",
                        ));
                    }
                    next.proposal = None;
                }
                _ => {
                    let mut seen_now = pin.clone();
                    seen_now.proposal =
                        Some(sighting(pin.proposal.as_ref(), &s.state_hash, issued, now));
                    return Err(AuthorityError {
                        pin: Some(Box::new(seen_now)),
                        ..err(
                            "recovery-pending",
                            "keyd has not seen this account recovery for its full delay yet",
                        )
                    });
                }
            }
        }
        seen.push((version, s.state_hash.clone()));
        state = Some(s);
    }
    let head =
        state.ok_or_else(|| err("malformed", "the chain must be a non-empty list of hops"))?;
    let head_version = head
        .body
        .get("version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if let Some((v, h)) = &pin.head {
        if head_version < *v {
            return Err(err(
                "auth-state-rollback",
                "the chain ends below the head keyd projected",
            ));
        }
        if !seen.iter().any(|(sv, sh)| sv == v && sh == h) {
            return Err(err(
                "auth-state-fork",
                "the chain forks from the head keyd projected",
            ));
        }
    }
    if let Some(p) = args.get("proposal") {
        let r = auth_state::verify_hop(Some(&head), p, Some(&head.records), now, false)
            .map_err(|r| refusal(&r, "proposal"))?;
        if r.body.get("transition").and_then(Value::as_str) != Some("recovery-replace") {
            return Err(err(
                "bad-encoding",
                "the proposal is not a recovery-replace",
            ));
        }
        if next.proposal.as_ref().map(|x| x.0.as_str()) != Some(r.state_hash.as_str()) {
            let issued = r.body.get("issuedAt").and_then(Value::as_u64).unwrap_or(0);
            next.proposal = Some(sighting(next.proposal.as_ref(), &r.state_hash, issued, now));
        }
    }
    let body = auth_state::unlock_projection(&head, server_id, share_gen, share_id, now)
        .map_err(|code| err(code, "this box is not in the account's server set"))?;
    next.head = Some((head_version, head.state_hash.clone()));
    Ok((body, next))
}
