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
    AuthState, ChainHolder, EffectiveHeadContext, RecoveryEvent, RecoveryHolder, RecoveryProposal,
    RecoveryRecord, VerifiedHeadReceipt, active_unlockers, canonical_json, decision_fields,
    effective_head, holder_check, hop_touches_person, is_sensitive, receipt_freshness,
    recovery_step, require_effective, state_hash, unlock_projection, verify_chain, verify_hop,
    verify_hop_text, verify_proposal, verify_recovery_cancel, verify_unlock_projection,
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

fn opt_u64(v: &Value) -> Option<u64> {
    v.as_u64()
}

fn opt_val(v: &Value) -> Option<Value> {
    (!v.is_null()).then(|| v.clone())
}

fn record_of(v: &Value, r: &Value) -> RecoveryRecord {
    RecoveryRecord {
        proposal_hash: r["proposalHash"].as_str().unwrap().to_owned(),
        person: r["person"].as_str().unwrap().to_owned(),
        base_version: r["baseVersion"].as_u64().unwrap(),
        base_hash: r["baseHash"].as_str().unwrap().to_owned(),
        hop: hop(v, &r["hop"]).clone(),
        cancel_by: r["cancelBy"].as_u64().unwrap(),
        first_seen_at: r["firstSeenAt"].as_u64().unwrap(),
        first_seen_elapsed: opt_u64(&r["firstSeenElapsed"]),
        state: r["state"].as_str().unwrap().to_owned(),
        decision: opt_val(&r["decision"]),
    }
}

fn proposal_of(v: &Value, p: &Value) -> RecoveryProposal {
    RecoveryProposal {
        hop: hop(v, &p["hop"]).clone(),
        proposal_hash: p["proposalHash"].as_str().unwrap().to_owned(),
        person: p["person"].as_str().unwrap().to_owned(),
        base_version: p["baseVersion"].as_u64().unwrap(),
        base_hash: p["baseHash"].as_str().unwrap().to_owned(),
        cancel_by: p["cancelBy"].as_u64().unwrap(),
    }
}

fn record_json(v: &Value, r: &RecoveryRecord) -> Value {
    let name = v["fixtures"]["hops"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, x)| **x == r.hop)
        .map_or("?", |(k, _)| k.as_str());
    let mut o = json!({ "proposalHash": r.proposal_hash, "person": r.person, "baseVersion": r.base_version,
        "baseHash": r.base_hash, "hop": name, "cancelBy": r.cancel_by, "firstSeenAt": r.first_seen_at, "state": r.state });
    if let Some(e) = r.first_seen_elapsed {
        o["firstSeenElapsed"] = json!(e);
    }
    if let Some(d) = &r.decision {
        o["decision"] = d.clone();
    }
    o
}

fn i(v: &Value) -> i64 {
    v.as_i64().unwrap()
}

#[test]
fn auth_state_vectors() {
    let v: Value = serde_json::from_str(V).unwrap();
    let now = v["now"].as_u64().unwrap();
    // `effect` names the state an effect entry produces (checked by the effective cases), not a hop.
    for (n, h) in v["fixtures"]["stateHashes"].as_object().unwrap() {
        if v["fixtures"]["hops"].get(n).is_none() {
            continue;
        }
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
            "proposal" => {
                let base = chain(&v, &input["base"], now).unwrap();
                match verify_proposal(&base, hop(&v, &input["hop"]), now) {
                    Ok(p) => {
                        assert_eq!("ok", expect, "{name}");
                        assert_eq!(
                            json!({ "proposalHash": p.proposal_hash, "person": p.person, "cancelBy": p.cancel_by }),
                            c["output"],
                            "{name}"
                        );
                    }
                    Err(e) => assert_eq!(e.code, expect, "{name}"),
                }
            }
            "effective" => {
                let entries: Vec<Value> = input["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| hop(&v, e).clone())
                    .collect();
                let verifier = |d: &Value| decision_fields(d);
                let wait = input["waitPassed"] == json!(true);
                let wait_passed = move |_: &str| wait;
                let mut ctx = EffectiveHeadContext {
                    now,
                    holder: match input["holder"].as_str() {
                        Some("box") => ChainHolder::Box,
                        Some("com") => ChainHolder::Com,
                        _ => ChainHolder::Client,
                    },
                    gym: false,
                    verify_decision: if input["decisions"] == json!(false) {
                        None
                    } else {
                        Some(&verifier)
                    },
                    wait_passed: Some(&wait_passed),
                    receipt_version: input["receiptVersion"].as_u64(),
                    on_state: None,
                };
                match effective_head(&entries, &mut ctx) {
                    Ok(r) => {
                        assert_eq!("ok", expect, "{name}");
                        let mut out = json!({ "version": r.head.body["version"], "stateHash": r.head.state_hash, "at": r.at, "pending": r.pending });
                        if let Some(stop) = r.stop {
                            out["stop"] = json!(stop);
                        }
                        assert_eq!(out, c["output"], "{name}");
                    }
                    Err((e, _)) => assert_eq!(e.code, expect, "{name}"),
                }
            }
            "cancel" => {
                let base = chain(&v, &input["base"], now).unwrap();
                let p = verify_proposal(
                    &base,
                    &v["fixtures"]["hops"][input["proposal"].as_str().unwrap()],
                    now,
                )
                .unwrap();
                let head = input.get("head").map(|h| chain(&v, h, now).unwrap());
                match verify_recovery_cancel(&base, &p, &input["cancel"], head.as_ref(), now, false)
                {
                    Ok((cancel, retired)) => {
                        assert_eq!("ok", expect, "{name}");
                        let mut out = json!({ "canceller": cancel["canceller"] });
                        if let Some(r) = retired {
                            out["retiredHash"] = json!(r.state_hash);
                        }
                        assert_eq!(out, c["output"], "{name}");
                    }
                    Err(e) => assert_eq!(e.code, expect, "{name}"),
                }
            }
            "recovery" => {
                let head = chain(&v, &input["head"], now).unwrap();
                let rec = input["record"]
                    .as_object()
                    .map(|_| record_of(&v, &input["record"]));
                let at = input["now"].as_u64().unwrap_or(now);
                let e = &input["event"];
                let grant = e["grant"] == json!(true);
                let ev = match e["type"].as_str().unwrap() {
                    "proposal" => RecoveryEvent::Proposal {
                        proposal: proposal_of(&v, &e["proposal"]),
                        grant,
                        elapsed: opt_u64(&e["elapsed"]),
                    },
                    "cancel" => RecoveryEvent::Cancel {
                        proposal_hash: e["proposalHash"].as_str().unwrap().to_owned(),
                        issued_at: e["issuedAt"].as_u64().unwrap(),
                        grant,
                        decision: opt_val(&e["decision"]),
                    },
                    "hop" => RecoveryEvent::Hop {
                        touches: e["touches"] == json!(true),
                    },
                    _ => RecoveryEvent::Tick {
                        elapsed: opt_u64(&e["elapsed"]),
                        decision: opt_val(&e["decision"]),
                        receipt_covers: e["receiptCovers"] == json!(true),
                    },
                };
                let holder = if input["holder"] == "com" {
                    RecoveryHolder::Com
                } else {
                    RecoveryHolder::Box
                };
                match recovery_step(rec.as_ref(), &head, &ev, at, holder) {
                    Ok(r) => {
                        let got = r.record.as_ref().map_or("ok", |x| x.state.as_str());
                        assert_eq!(got, expect, "{name}");
                        let out = r.record.as_ref().map(|x| record_json(&v, x));
                        assert_eq!(
                            json!({ "record": out, "effect": r.effect, "retire": r.retire }),
                            c["output"],
                            "{name}"
                        );
                    }
                    Err(code) => assert_eq!(code, expect, "{name}"),
                }
            }
            "touches" => {
                let prev = chain(&v, &input["chain"], now).unwrap();
                let body = &v["fixtures"]["hops"][input["hop"].as_str().unwrap()]["body"];
                let t = hop_touches_person(&prev.body, body, input["person"].as_str().unwrap());
                assert_eq!(json!({ "touches": t }), c["output"], "{name}");
            }
            "freshness" => {
                let h = &input["head"];
                let receipts: Vec<VerifiedHeadReceipt> = input["receipts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| VerifiedHeadReceipt {
                        account_id: r["accountId"].as_str().unwrap().to_owned(),
                        version: r["version"].as_u64().unwrap(),
                        state_hash: r["stateHash"].as_str().unwrap().to_owned(),
                        pending: r["pending"].as_str().unwrap_or("").to_owned(),
                        issued_at: i(&r["issuedAt"]),
                        first_verified_at: i(&r["firstVerifiedAt"]),
                        elapsed_since_verify_ms: i(&r["elapsedSinceVerifyMs"]),
                        verified_this_boot: r["verifiedThisBoot"].as_bool(),
                    })
                    .collect();
                let f = receipt_freshness(
                    h["accountId"].as_str().unwrap(),
                    h["version"].as_u64().unwrap(),
                    h["stateHash"].as_str().unwrap(),
                    &receipts,
                );
                assert_eq!(f, expect, "{name}");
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
                        let active: Vec<String> =
                            active_unlockers(&body, input["bootNow"].as_u64().unwrap())
                                .iter()
                                .map(|u| {
                                    format!(
                                        "{}:{}",
                                        u["id"].as_str().unwrap(),
                                        u["perm"].as_str().unwrap()
                                    )
                                })
                                .collect();
                        assert_eq!(json!(active), c["output"]["activeAtBootNow"], "{name}");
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
    assert!(!is_sensitive("order:apps") && !is_sensitive("wallet") && !is_sensitive("use:apps"));
    assert!(!is_sensitive("server.backup-now"));
    assert!(is_sensitive("members.rank"));
}

#[test]
fn chain_helpers_and_effective_check() {
    let v: Value = serde_json::from_str(V).unwrap();
    let now = v["now"].as_u64().unwrap();
    let hops = &v["fixtures"]["hops"];
    let ok = verify_chain(
        &[hops["g1"].clone(), hops["g2"].clone(), hops["g3"].clone()],
        now,
        false,
    )
    .unwrap();
    assert_eq!(
        ok.state_hash,
        v["fixtures"]["stateHashes"]["g3"].as_str().unwrap()
    );
    let bad = verify_chain(
        &[hops["g1"].clone(), hops["g2"].clone(), hops["g2"].clone()],
        now,
        false,
    )
    .unwrap_err();
    assert_eq!((bad.0.code, bad.1), ("bad-encoding", 2));
    let h = "aa".repeat(32);
    let o = "bb".repeat(32);
    assert_eq!(require_effective((4, &h), (4, &h)), "ok");
    assert_eq!(require_effective((4, &h), (5, &o)), "authority-pending");
    assert_eq!(require_effective((4, &h), (4, &o)), "auth-state-fork");
    assert_eq!(require_effective((4, &h), (3, &o)), "auth-state-stale");
    let head = chain(&v, &json!(["g1", "g2"]), now).unwrap();
    assert_eq!(
        unlock_projection(&head, &"00".repeat(32), 1, &"00".repeat(16), now),
        Err("wrong-server")
    );
    let mut g = hops["g1"].clone();
    g["body"]["recoveryDelaySec"] = json!(60);
    assert!(verify_hop(None, &g, None, now, false).is_err());
    assert_eq!(
        verify_hop(None, &g, None, now, true)
            .map(|_| ())
            .err()
            .map(|e| e.code),
        Some("bad-signature")
    );
}
