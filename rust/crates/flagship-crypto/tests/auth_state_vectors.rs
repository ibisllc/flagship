//! `flagship_crypto::auth_state` against packages/protocol/test-vectors/auth-state
//! (pq-suites.md §28, §30.3, §32.3): every kind, the projection included (keyd writes it).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use flagship_crypto::auth_state::{
    AuthState, RecoveryEvent, RecoveryHolder, RecoveryRecord, can_cancel_recovery_in,
    canonical_json, freshness, freshness_detail, holder_check, is_sensitive, recovery_step,
    state_hash, unlock_projection, verify_hop, verify_hop_text, verify_unlock_projection,
};
use serde_json::{Value, json};

const V: &str = include_str!("../../../../packages/protocol/test-vectors/auth-state/vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hop<'a>(v: &'a Value, h: &'a Value) -> &'a Value {
    h.as_str().map_or(h, |n| &v["fixtures"]["hops"][n])
}

fn chain(v: &Value, names: &Value, now: u64) -> Option<AuthState> {
    let mut st: Option<AuthState> = None;
    for n in names.as_array().unwrap() {
        st = Some(
            verify_hop(
                st.as_ref(),
                &v["fixtures"]["hops"][n.as_str().unwrap()],
                None,
                now,
                false,
            )
            .unwrap(),
        );
    }
    st
}

fn record_of(v: &Value, r: &Value) -> RecoveryRecord {
    RecoveryRecord {
        proposal_hash: r["proposalHash"].as_str().unwrap().to_owned(),
        base_version: r["baseVersion"].as_u64().unwrap(),
        base_hash: r["baseHash"].as_str().unwrap().to_owned(),
        hop: hop(v, &r["hop"]).clone(),
        first_seen_at: r["firstSeenAt"].as_u64().unwrap(),
        cancel_by: r["cancelBy"].as_u64().unwrap(),
        effect_at: r["effectAt"].as_u64().unwrap(),
        retry: r["retry"].as_bool().unwrap(),
        state: r["state"].as_str().unwrap().to_owned(),
        cancelled_at: r["cancelledAt"].as_u64(),
    }
}

#[test]
fn auth_state_vectors() {
    let v: Value = serde_json::from_str(V).unwrap();
    let now = v["now"].as_u64().unwrap();
    for (n, h) in v["fixtures"]["stateHashes"].as_object().unwrap() {
        assert_eq!(
            state_hash(&v["fixtures"]["hops"][n]["body"]).unwrap(),
            h.as_str().unwrap(),
            "{n}"
        );
    }
    let mut seen = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let expect = c["expect"].as_str().unwrap();
        let input = &c["input"];
        match c["kind"].as_str().unwrap() {
            "hop" => {
                let prev = chain(&v, &input["chain"], now);
                let r = match input.get("hopJson").and_then(Value::as_str) {
                    Some(t) => verify_hop_text(prev.as_ref(), t, None, now, false),
                    None => verify_hop(prev.as_ref(), hop(&v, &input["hop"]), None, now, false),
                };
                match r {
                    Ok(st) => {
                        assert_eq!("ok", expect, "{name}");
                        assert_eq!(
                            json!({ "version": st.body["version"], "stateHash": st.state_hash }),
                            c["output"],
                            "{name}"
                        );
                    }
                    Err(e) => {
                        assert_eq!(e.code, expect, "{name}");
                        assert_eq!(e.got.is_some(), e.code == "unsupported-version", "{name}");
                    }
                }
            }
            "freshness" => {
                let head = chain(&v, &input["head"], now).unwrap();
                let cmd = input.get("command").map(|x| {
                    (
                        x["signer"].as_str().unwrap(),
                        x["issuedAt"].as_u64().unwrap(),
                    )
                });
                let cps = input["checkpoints"].as_array().unwrap();
                let d = freshness_detail(&head, cps, now, cmd);
                assert_eq!(if d == "fresh" { "ok" } else { d }, expect, "{name}");
                let f = freshness(&head, cps, now, cmd);
                assert_eq!(
                    f,
                    if d == "fresh" || d == "needs-fetch" {
                        d
                    } else {
                        "auth-state-stale"
                    },
                    "{name}"
                );
            }
            "recovery" => {
                let head = chain(&v, &input["head"], now).unwrap();
                let rec = input["record"]
                    .as_object()
                    .map(|_| record_of(&v, &input["record"]));
                let at = input["now"].as_u64().unwrap_or(now);
                let e = &input["event"];
                let qualified = || can_cancel_recovery_in(&head, e["signer"].as_str().unwrap(), at);
                let ev = match e["type"].as_str().unwrap() {
                    "proposal" => RecoveryEvent::Proposal(hop(&v, &e["hop"]).clone()),
                    "cancel" => RecoveryEvent::Cancel {
                        proposal_hash: e["proposalHash"].as_str().unwrap().to_owned(),
                        issued_at: e["issuedAt"].as_u64().unwrap(),
                        qualified: qualified(),
                    },
                    "hop" => RecoveryEvent::Hop {
                        qualified: qualified(),
                    },
                    _ => RecoveryEvent::Tick {
                        com_head: e["comHead"].as_bool() == Some(true),
                    },
                };
                let holder = if input["holder"] == "com" {
                    RecoveryHolder::Com
                } else {
                    RecoveryHolder::Box
                };
                match recovery_step(rec.as_ref(), &head, &ev, at, holder) {
                    Ok((r, accept)) => {
                        assert_eq!("ok", expect, "{name}");
                        let out = r.map(|r| {
                            let h = v["fixtures"]["hops"]
                                .as_object()
                                .unwrap()
                                .iter()
                                .find(|(_, x)| **x == r.hop)
                                .map_or("?", |(k, _)| k.as_str());
                            let mut o = json!({ "proposalHash": r.proposal_hash, "baseVersion": r.base_version, "baseHash": r.base_hash, "hop": h,
                                    "firstSeenAt": r.first_seen_at, "cancelBy": r.cancel_by, "effectAt": r.effect_at, "retry": r.retry, "state": r.state });
                            if let Some(c) = r.cancelled_at {
                                o["cancelledAt"] = json!(c);
                            }
                            o
                        });
                        assert_eq!(
                            json!({ "record": out, "accept": accept }),
                            c["output"],
                            "{name}"
                        );
                    }
                    Err(code) => assert_eq!(code, expect, "{name}"),
                }
            }
            "holder" => {
                let floor = input["floor"].as_object().map(|f| {
                    (
                        f["version"].as_u64().unwrap(),
                        f["stateHash"].as_str().unwrap(),
                    )
                });
                let off = (
                    input["offered"]["version"].as_u64().unwrap(),
                    input["offered"]["stateHash"].as_str().unwrap(),
                );
                let acc: BTreeMap<u64, String> = input
                    .get("accepted")
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.iter()
                            .map(|(k, x)| (k.parse().unwrap(), x.as_str().unwrap().to_owned()))
                            .collect()
                    })
                    .unwrap_or_default();
                match holder_check(floor, off, &acc) {
                    Ok(r) => {
                        assert_eq!("ok", expect, "{name}");
                        assert_eq!(json!({ "result": r }), c["output"], "{name}");
                    }
                    Err(code) => assert_eq!(code, expect, "{name}"),
                }
            }
            "projection" => {
                let r = verify_unlock_projection(
                    &input["file"],
                    &unhex(input["stkPub"].as_str().unwrap()),
                    input["floor"].as_u64().unwrap(),
                );
                match r {
                    Ok(body) => {
                        assert_eq!("ok", expect, "{name}");
                        let head = chain(&v, &input["head"], now).unwrap();
                        let derived = unlock_projection(
                            &head,
                            input["serverId"].as_str().unwrap(),
                            input["shareGen"].as_u64().unwrap(),
                            input["shareId"].as_str().unwrap(),
                            input["issuedAt"].as_u64().unwrap(),
                        )
                        .unwrap();
                        assert_eq!(
                            canonical_json(&derived).unwrap(),
                            canonical_json(&c["output"]["body"]).unwrap(),
                            "{name}"
                        );
                        assert_eq!(
                            canonical_json(&body).unwrap(),
                            canonical_json(&c["output"]["body"]).unwrap(),
                            "{name}"
                        );
                    }
                    Err(e) => assert_eq!(e.code, expect, "{name}"),
                }
            }
            k => panic!("unknown kind {k}"),
        }
        seen += 1;
    }
    assert_eq!(seen, v["cases"].as_array().unwrap().len());
}

#[test]
fn sensitivity_reads_the_op_table() {
    assert!(is_sensitive("admin") && is_sensitive("restore-to:*"));
    assert!(!is_sensitive("order:apps") && !is_sensitive("wallet"));
    assert!(!is_sensitive("server.backup-now"));
    assert!(is_sensitive("members.rank"));
}
