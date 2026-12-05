//! `flagship_crypto::head_receipt` against packages/protocol/test-vectors/head-receipt (pq-suites.md §26.7, §32.3):
//! every kind, replayed as `headReceiptVectors.test.ts` does.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use flagship_crypto::auth_state::DecisionVerifier;
use flagship_crypto::head_receipt::{
    CrossCheck, FreshnessClock, HeadReceiptFields, HeldReceipt, ReceiptKey, cross_check,
    decision_verifier, equivocation_proof_id, freshness, receipt_key_cert_statement,
    receipt_key_from_secret, receipt_keys_from, sign_head_receipt, sign_receipt_key_cert,
    sign_recovery_decision, verify_equivocation_proof, verify_equivocation_proof_text,
    verify_head_receipt, verify_head_receipt_text, verify_receipt_key_cert,
    verify_receipt_key_cert_text, verify_recovery_decision, verify_recovery_decision_text,
};
use serde_json::{Value, json};

const V: &str =
    include_str!("../../../../packages/protocol/test-vectors/head-receipt/vectors.json");

fn vectors() -> Value {
    serde_json::from_str(V).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn pin(v: &Value) -> Vec<String> {
    v["fixtures"]["caPin"]["keyIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

fn certs(v: &Value) -> Vec<Value> {
    v["fixtures"]["certs"].as_array().unwrap().clone()
}

fn keys(v: &Value) -> Vec<ReceiptKey> {
    receipt_keys_from(&certs(v), &pin(v), v["now"].as_u64().unwrap())
}

fn held(h: &Value) -> HeldReceipt {
    HeldReceipt {
        receipt: h["receipt"].clone(),
        first_verified_at: h["firstVerifiedAt"].as_i64().unwrap(),
        first_verified_elapsed_ms: h["firstVerifiedElapsedMs"].as_i64().unwrap(),
        verified_this_boot: h["verifiedThisBoot"].as_bool(),
    }
}

struct Got {
    got: String,
    output: Option<Value>,
    reason: Option<String>,
}

fn got(code: &str) -> Got {
    Got {
        got: code.to_owned(),
        output: None,
        reason: None,
    }
}

fn ok(output: Value) -> Got {
    Got {
        got: "ok".to_owned(),
        output: Some(output),
        reason: None,
    }
}

fn run(v: &Value, c: &Value) -> Got {
    let i = &c["input"];
    let now = v["now"].as_u64().unwrap();
    let pin = pin(v);
    let keys = keys(v);
    match c["kind"].as_str().unwrap() {
        "cert" => match verify_receipt_key_cert(&i["cert"], &pin, i["now"].as_u64().unwrap_or(now))
        {
            Ok(k) => {
                ok(json!({ "keyId": k.key_id, "notBefore": k.not_before, "notAfter": k.not_after }))
            }
            Err(e) => got(e),
        },
        "receipt" => {
            let cs = i
                .get("certs")
                .map_or_else(|| certs(v), |c| c.as_array().unwrap().clone());
            match verify_head_receipt(&i["receipt"], &receipt_keys_from(&cs, &pin, now)) {
                Ok(r) => ok(r.to_json()),
                Err(e) => got(e),
            }
        }
        "decision" => match verify_recovery_decision(&i["decision"], &keys) {
            Ok(d) => ok(d),
            Err(e) => got(e),
        },
        "freshness" => {
            let head = &i["head"];
            let held: Vec<HeldReceipt> = i["held"].as_array().unwrap().iter().map(held).collect();
            let clock = FreshnessClock {
                trusted_now: i["clock"]["trustedNow"].as_u64(),
                elapsed_ms: i["clock"]["elapsedMs"].as_i64().unwrap(),
                keys: &keys,
            };
            let f = freshness(
                head["accountId"].as_str().unwrap(),
                head["version"].as_u64().unwrap(),
                head["stateHash"].as_str().unwrap(),
                &held,
                &clock,
            );
            if f == "auth-state-stale" {
                got(f)
            } else {
                Got {
                    got: f.to_owned(),
                    output: Some(json!({ "freshness": f })),
                    reason: None,
                }
            }
        }
        "crosscheck" => match cross_check(&i["a"], &i["b"], &keys) {
            Ok(CrossCheck::Consistent) => ok(json!({ "consistent": true })),
            Ok(CrossCheck::Equivocation(p)) => Got {
                got: "equivocation".to_owned(),
                output: None,
                reason: Some(p.reason.as_str().to_owned()),
            },
            Err(e) => got(e),
        },
        "proof" => match verify_equivocation_proof(&i["proof"], &keys) {
            Ok(p) => {
                ok(json!({ "reason": p.reason.as_str(), "id": equivocation_proof_id(&p).unwrap() }))
            }
            Err(e) => got(e),
        },
        k => panic!("unknown kind {k}"),
    }
}

#[test]
fn has_every_kind() {
    let v = vectors();
    let kinds: BTreeSet<&str> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str().unwrap())
        .collect();
    let want: BTreeSet<&str> = [
        "cert",
        "receipt",
        "decision",
        "freshness",
        "crosscheck",
        "proof",
    ]
    .into_iter()
    .collect();
    assert_eq!(kinds, want);
}

#[test]
fn every_case() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let r = run(&v, c);
        assert_eq!(r.got, c["expect"].as_str().unwrap(), "{name}");
        if let Some(o) = c.get("output").filter(|o| !o.is_null()) {
            assert_eq!(r.output.as_ref(), Some(o), "{name}");
        }
        if let Some(reason) = c.get("reason").and_then(Value::as_str) {
            assert_eq!(r.reason.as_deref(), Some(reason), "{name}");
        }
    }
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
}

fn receipt_secret(v: &Value, which: &str) -> Vec<u8> {
    let k = &v["fixtures"][which];
    let mut s = unhex(k["edSeed"].as_str().unwrap());
    s.extend(unhex(k["mldsaXi"].as_str().unwrap()));
    s
}

#[test]
fn signs_with_the_key_from_head_receipt_key_and_the_certified_key_verifies_it() {
    let v = vectors();
    let keys = keys(&v);
    let k = receipt_key_from_secret(&receipt_secret(&v, "receiptKey")).unwrap();
    let fields = HeadReceiptFields {
        account_id: v["fixtures"]["accountId"].as_str().unwrap().to_owned(),
        version: 9,
        state_hash: "ab".repeat(32),
        pending: "none".to_owned(),
        issued_at: v["now"].as_u64().unwrap(),
    };
    let r = sign_head_receipt(&fields, &k, false).unwrap();
    assert_eq!(r["sig"]["key"], v["fixtures"]["receiptKey"]["keyId"]);
    assert_eq!(verify_head_receipt(&r, &keys).unwrap(), fields);
}

#[test]
fn deterministic_signatures_match_the_vectors() {
    let v = vectors();
    let k = receipt_key_from_secret(&receipt_secret(&v, "receiptKey")).unwrap();
    let w = &case(&v, "receipt-ok")["input"]["receipt"];
    let f = verify_head_receipt(w, &keys(&v)).unwrap();
    let again = sign_head_receipt(&f, &k, true).unwrap();
    let d = &case(&v, "decision-effective")["input"]["decision"];
    let fields = verify_recovery_decision(d, &keys(&v)).unwrap();
    let d_again = sign_recovery_decision(&fields, &k, true).unwrap();
    assert!(verify_recovery_decision(&d_again, &keys(&v)).is_ok());
    assert_eq!(again, *w);
    assert_eq!(d_again, *d);
}

#[test]
fn decision_verifier_refuses_a_receipt_signature_in_the_decision_role() {
    let v = vectors();
    let keys = keys(&v);
    let d = case(&v, "decision-effective")["input"]["decision"].clone();
    let verify = decision_verifier(&keys);
    let f = verify(&d).unwrap();
    assert_eq!(f["outcome"], "effective");
    assert_eq!(f["cancelDigest"], "none");
    let mut swapped = d;
    swapped["sig"]["role"] = json!("head-receipt");
    assert_eq!(verify(&swapped), Err("receipt-bad"));
    let hook: DecisionVerifier<'_> = &verify;
    assert!(hook(&case(&v, "decision-cancelled")["input"]["decision"]).is_ok());
}

#[test]
fn no_receipt_key_verifies_without_the_pin_naming_its_ca() {
    let v = vectors();
    let none: [&str; 0] = [];
    assert!(receipt_keys_from(&certs(&v), &none, v["now"].as_u64().unwrap()).is_empty());
    let upper: Vec<String> = pin(&v).iter().map(|k| k.to_ascii_uppercase()).collect();
    assert_eq!(
        receipt_keys_from(&certs(&v), &upper, v["now"].as_u64().unwrap()).len(),
        keys(&v).len()
    );
}

#[test]
fn a_fresh_certificate_signed_with_seeds_verifies() {
    let v = vectors();
    let now = v["now"].as_u64().unwrap();
    let k = receipt_key_from_secret(&receipt_secret(&v, "receiptKey2")).unwrap();
    let st = receipt_key_cert_statement(k.verifying_key().as_bytes(), now - 1000, now + 86_400_000)
        .unwrap();
    let ca = [7u8; 32];
    let cert = sign_receipt_key_cert(&st, &ca, &[9u8; 32], true).unwrap();
    assert_eq!(
        verify_receipt_key_cert(&cert, &pin(&v), now).unwrap_err(),
        "receipt-bad"
    );
    let ca_id = flagship_crypto::head_receipt::receipt_key_id(
        &[
            unhex(cert["ca"]["edPub"].as_str().unwrap()),
            unhex(cert["ca"]["mldsaPub"].as_str().unwrap()),
        ]
        .concat(),
    );
    let got = verify_receipt_key_cert(&cert, &[ca_id], now).unwrap();
    assert_eq!(got.key_id, st.key_id);
    assert!(
        receipt_key_cert_statement(k.verifying_key().as_bytes(), now, now + 91 * 86_400_000)
            .is_err()
    );
}

fn with_duplicate(w: &Value, member: &str) -> String {
    let text = serde_json::to_string(w).unwrap();
    let dup = format!(
        "\"{member}\":{},",
        serde_json::to_string(&w[member]).unwrap()
    );
    format!("{{{dup}{}", &text[1..])
}

#[test]
fn wire_text_with_a_duplicate_member_is_bad_encoding() {
    let v = vectors();
    let now = v["now"].as_u64().unwrap();
    let keys = keys(&v);
    let cert = &certs(&v)[0];
    assert!(verify_receipt_key_cert_text(&cert.to_string(), &pin(&v), now).is_ok());
    assert_eq!(
        verify_receipt_key_cert_text(&with_duplicate(cert, "keyId"), &pin(&v), now).unwrap_err(),
        "bad-encoding"
    );

    let r = &case(&v, "receipt-ok")["input"]["receipt"];
    assert!(verify_head_receipt_text(&r.to_string(), &keys).is_ok());
    assert_eq!(
        verify_head_receipt_text(&with_duplicate(r, "version"), &keys).unwrap_err(),
        "bad-encoding"
    );

    let d = &case(&v, "decision-effective")["input"]["decision"];
    assert!(verify_recovery_decision_text(&d.to_string(), &keys).is_ok());
    assert_eq!(
        verify_recovery_decision_text(&with_duplicate(d, "outcome"), &keys).unwrap_err(),
        "bad-encoding"
    );

    let p = &case(&v, "proof-ok")["input"]["proof"];
    assert!(verify_equivocation_proof_text(&p.to_string(), &keys).is_ok());
    assert_eq!(
        verify_equivocation_proof_text(&with_duplicate(p, "reason"), &keys).unwrap_err(),
        "bad-encoding"
    );
    assert_eq!(
        verify_equivocation_proof_text("{not json", &keys).unwrap_err(),
        "bad-encoding"
    );
}
