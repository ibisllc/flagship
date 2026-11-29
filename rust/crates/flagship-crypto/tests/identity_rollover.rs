#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use flagship_crypto::server_share::{
    AppAidRollover, ShareMemberRollover, app_aid_rollover_canonical, member_rollover_canonical,
    verify_app_aid_rollover, verify_member_rollover,
};
use serde_json::Value;

const V: &str =
    include_str!("../../../../packages/protocol/test-vectors/identity-rollover/vectors.json");

fn rollover(f: &Value) -> ShareMemberRollover {
    let s = |k: &str| f[k].as_str().unwrap().to_owned();
    ShareMemberRollover {
        server_domain: s("serverDomain"),
        share_id: s("shareId"),
        old_member_pub_hex: s("oldMemberPubHex"),
        new_member_pub_hex: s("newMemberPubHex"),
        rollover_key_pub_hex: s("rolloverKeyPubHex"),
        issued_at: f["issuedAt"].as_u64().unwrap_or(u64::MAX),
    }
}

#[test]
fn share_member_rollover_vectors() {
    let v: Value = serde_json::from_str(V).unwrap();
    let c = &v["share"];
    let r = rollover(&c["fields"]);
    assert_eq!(
        member_rollover_canonical(&r).unwrap(),
        c["canonical"].as_str().unwrap()
    );
    let (o, n, k) = (
        c["oldSignature"].as_str().unwrap(),
        c["newSignature"].as_str().unwrap(),
        c["rolloverSignature"].as_str().unwrap(),
    );
    assert!(verify_member_rollover(&r, o, n, k));
    // Signed by one side only, or without the rollover key.
    assert!(!verify_member_rollover(&r, o, o, k));
    assert!(!verify_member_rollover(&r, n, n, k));
    assert!(!verify_member_rollover(&r, o, n, n));
    let mut later = r.clone();
    later.issued_at += 1;
    assert!(!verify_member_rollover(&later, o, n, k));
    for case in v["refuse"].as_array().unwrap() {
        if case["kind"] == "share" && case["fields"]["issuedAt"].as_i64().unwrap_or(0) >= 0 {
            let f = &case["fields"];
            let bad = rollover(f);
            let name = case["name"].as_str().unwrap();
            assert!(member_rollover_canonical(&bad).is_err(), "{name}");
        }
    }
}

#[test]
fn app_aid_rollover_vectors() {
    let v: Value = serde_json::from_str(V).unwrap();
    let c = &v["app"];
    let f = &c["fields"];
    let s = |k: &str| f[k].as_str().unwrap().to_owned();
    let r = AppAidRollover {
        account_zone: s("accountZone"),
        app_ref: s("appRef"),
        old_aid_pub_hex: s("oldAidPubHex"),
        new_aid_pub_hex: s("newAidPubHex"),
        rollover_key_pub_hex: s("rolloverKeyPubHex"),
        issued_at: f["issuedAt"].as_u64().unwrap(),
    };
    assert_eq!(
        app_aid_rollover_canonical(&r).unwrap(),
        c["canonical"].as_str().unwrap()
    );
    let (o, n, k) = (
        c["oldSignature"].as_str().unwrap(),
        c["newSignature"].as_str().unwrap(),
        c["rolloverSignature"].as_str().unwrap(),
    );
    assert!(verify_app_aid_rollover(&r, o, n, k));
    assert!(!verify_app_aid_rollover(&r, o, o, k));
    assert!(!verify_app_aid_rollover(&r, n, n, k));
    assert!(!verify_app_aid_rollover(&r, o, n, o));
}
