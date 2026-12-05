//! keyd's `/boot` unlock projection (pq-suites.md §30.3, §28.6, §32.3; q01-plan-v2 P05). Port of
//! `packages/keyd/src/authority.ts`: same pin file (`authority.json`), same rule, same codes.
//!
//! keyd signs the projection with the STK, so it decides the content from evidence it checks
//! itself: the account and genesis pinned with the boot ceremony's token, the whole chain from
//! genesis walked to its effective head (§28.10, the box holder rule), never below the head it last
//! projected, a `recovery-replace` effect entry only after keyd's own delay from its first sight of
//! the proposal, always for this box's own serverId. Interim until P05R/P46, as in TS: an effect
//! entry's decision is checked for its fields only (`decision_fields`) and keyd's wait runs on its
//! trusted clock.

use std::collections::{BTreeMap, BTreeSet};

use flagship_crypto::auth_state::{self, ChainHolder, EffectiveHeadContext};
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
    /// (proposalHash, firstSeenAt on keyd's clock): the recovery-replace keyd has seen (TS `AuthorityPin.proposal`).
    pub proposal: Option<(String, u64)>,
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
            Some((h.to_owned(), t))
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
    if let Some((h, t)) = &p.proposal {
        let mut m = Map::new();
        m.insert("hash".into(), Value::from(h.clone()));
        m.insert("firstSeenAt".into(), Value::from(*t));
        o.insert("proposal".into(), Value::Object(m));
    }
    Value::Object(o).to_string()
}

fn refusal(r: &auth_state::Refusal, what: &str) -> AuthorityError {
    err(r.code, &format!("{what} refused: {}", r.code))
}

const PENDING: &str = "keyd has not seen this account recovery for its full delay yet";

/// The proposalHash of a delta keyd is shown (§32.2), after parsing it as a `recovery-replace`.
fn delta_hash(delta: &Value, what: &str) -> Result<String, AuthorityError> {
    auth_state::parse_proposal(delta).map_err(|r| refusal(&r, what))?;
    auth_state::proposal_hash(delta).map_err(|r| refusal(&r, what))
}

/// The check `authority.project` and `unlock.wraps` share (TS `verifyChainForKeyd`): every hop from the pinned
/// genesis, keyd's own recovery delay, and the rollback/fork rule against the head keyd last accepted. Returns the
/// verified head and the pin to save.
///
/// # Errors
/// `malformed`, an entry's §26.5 code, `auth-state-chain`, `recovery-pending`, `authority-pending`,
/// `auth-state-rollback`, `auth-state-fork`.
pub fn verify_chain_for_keyd(
    pin: &AuthorityPin,
    args: &Map<String, Value>,
    now: u64,
) -> Result<(auth_state::AuthState, AuthorityPin), AuthorityError> {
    let chain = args
        .get("chain")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .ok_or_else(|| err("malformed", "the chain must be a non-empty list of hops"))?;
    let mut next = pin.clone();
    // An effect entry keyd has not seen as a proposal starts keyd's own wait now (§32.3 "Boxes").
    // Entry i yields version i + 1; an effect at or below the head keyd already projected passed its
    // wait then (the fork check below confirms the chain reaches that head unchanged).
    let pinned_version = pin.head.as_ref().map_or(0, |h| h.0);
    let mut applied: BTreeSet<String> = BTreeSet::new();
    for (i, e) in chain.iter().enumerate() {
        if !auth_state::is_effect_entry(e) {
            continue;
        }
        let h = delta_hash(e.get("delta").unwrap_or(&Value::Null), "effect")?;
        if u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1) <= pinned_version {
            applied.insert(h);
            continue;
        }
        if next.proposal.as_ref().map(|p| p.0.as_str()) != Some(h.as_str()) {
            let mut seen_now = pin.clone();
            seen_now.proposal = Some((h, now));
            return Err(AuthorityError {
                pin: Some(Box::new(seen_now)),
                ..err("recovery-pending", PENDING)
            });
        }
    }
    // The account's delay (72 h; a gym build may shorten it) is fixed at genesis; the walk verifies it.
    let delay_ms = chain
        .first()
        .and_then(|g| g.get("body"))
        .and_then(|b| b.get("recoveryDelaySec"))
        .and_then(Value::as_u64)
        .map_or(9_007_199_254_740_991, |d| d.saturating_mul(1000));
    let mut seen: BTreeMap<u64, String> = BTreeMap::new();
    let mut genesis_hash: Option<String> = None;
    let wait_passed = |h: &str| {
        applied.contains(h)
            || next
                .proposal
                .as_ref()
                .is_some_and(|(ph, first)| ph == h && now >= first.saturating_add(delay_ms))
    };
    let verifier = |d: &Value| auth_state::decision_fields(d);
    let mut on_state = |st: &auth_state::AuthState| {
        if genesis_hash.is_none() {
            genesis_hash = Some(st.state_hash.clone());
        }
        let v = st.body.get("version").and_then(Value::as_u64).unwrap_or(0);
        seen.insert(v, st.state_hash.clone());
    };
    let mut ctx = EffectiveHeadContext {
        now,
        holder: ChainHolder::Box,
        gym: false,
        verify_decision: Some(&verifier),
        wait_passed: Some(&wait_passed),
        receipt_version: None,
        on_state: Some(&mut on_state),
    };
    let walked =
        auth_state::effective_head(chain, &mut ctx).map_err(|(r, _)| refusal(&r, "hop"))?;
    let head = walked.head;
    let head_version = head
        .body
        .get("version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let acct = head
        .body
        .get("accountId")
        .and_then(Value::as_str)
        .unwrap_or("");
    if acct != pin.account_id || genesis_hash.as_deref() != Some(pin.genesis_hash.as_str()) {
        return Err(err(
            "auth-state-chain",
            "the chain does not start at the pinned genesis",
        ));
    }
    if walked.stop == Some("wait") {
        return Err(err("recovery-pending", PENDING));
    }
    if walked.pending > 0 {
        return Err(err(
            "authority-pending",
            "the chain goes past its effective head",
        ));
    }
    if let Some((v, h)) = &pin.head {
        if head_version < *v {
            return Err(err(
                "auth-state-rollback",
                "the chain ends below the head keyd accepted",
            ));
        }
        if seen.get(v) != Some(h) {
            return Err(err(
                "auth-state-fork",
                "the chain forks from the head keyd accepted",
            ));
        }
    }
    if let Some((ph, _)) = &next.proposal {
        let applied = chain.iter().any(|e| {
            auth_state::is_effect_entry(e)
                && e.get("delta")
                    .and_then(|d| delta_hash(d, "effect").ok())
                    .is_some_and(|h| h == *ph)
        });
        if applied {
            next.proposal = None;
        }
    }
    if let Some(p) = args.get("proposal") {
        let h = delta_hash(p, "proposal")?;
        if next.proposal.as_ref().map(|x| x.0.as_str()) != Some(h.as_str()) {
            next.proposal = Some((h, now));
        }
    }
    next.head = Some((head_version, head.state_hash.clone()));
    Ok((head, next))
}

/// `authority.project` without the signature (TS `projectForKeyd`): the projection body for the share keyd holds
/// now, and the pin to save.
///
/// # Errors
/// As [`verify_chain_for_keyd`], and `wrong-server`.
pub fn project_for_keyd(
    pin: &AuthorityPin,
    server_id: &str,
    args: &Map<String, Value>,
    share: (u64, &str),
    now: u64,
) -> Result<(Value, AuthorityPin), AuthorityError> {
    let (head, next) = verify_chain_for_keyd(pin, args, now)?;
    let body = auth_state::unlock_projection(&head, server_id, share.0, share.1, now)
        .map_err(|code| err(code, "this box is not in the account's server set"))?;
    Ok((body, next))
}
