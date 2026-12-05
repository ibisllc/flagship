//! `flagship_crypto::disk_unlock_wrap` against packages/protocol/test-vectors/disk-unlock-wrap (pq-suites.md
//! §30.1-§30.2): share id, S, holders, rotation, deterministic seal, open refusals and the deposit check.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use flagship_crypto::disk_unlock_wrap::{
    UnlockHolder, WrapFields, boot_share_id, needs_share_rotation, open_unlock_wrap,
    seal_unlock_wrap, unlock_holders_from, verify_unlock_wraps_deposit, xor_share,
};
use serde_json::{Value, json};

const V: &str =
    include_str!("../../../../packages/protocol/test-vectors/disk-unlock-wrap/vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn st(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn run(c: &Value) -> Result<Value, &'static str> {
    let i = &c["input"];
    match st(&c["kind"]) {
        "share-id" => Ok(
            json!({ "shareId": boot_share_id(i["shareGen"].as_u64().unwrap(), &unhex(st(&i["kBoot"])))? }),
        ),
        "share" => {
            let k = unhex(st(&i["kBoot"]));
            let s = xor_share(&unhex(st(&i["P"])), &k)?;
            let p = xor_share(s.as_slice(), &k)?;
            Ok(json!({ "S": hex(s.as_slice()), "PfromS": hex(p.as_slice()) }))
        }
        "holders" => {
            let records: BTreeMap<String, Value> = i["records"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let hs = unlock_holders_from(
                i["credentials"].as_array().unwrap(),
                &records,
                st(&i["serverId"]),
                i["now"].as_u64().unwrap(),
            );
            Ok(json!({ "holders": hs.iter().map(UnlockHolder::to_json).collect::<Vec<_>>() }))
        }
        "rotate" => {
            let wrapped: Vec<String> = i["wrapped"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| st(x).to_owned())
                .collect();
            let hs: Vec<UnlockHolder> = i["holders"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| UnlockHolder {
                    id: st(&h["id"]).to_owned(),
                    record_hash: st(&h["recordHash"]).to_owned(),
                    kem_unlock_pub: st(&h["kemUnlockPub"]).to_owned(),
                })
                .collect();
            Ok(json!({ "rotate": needs_share_rotation(&wrapped, &hs) }))
        }
        "seal" => {
            let f = WrapFields {
                account_id: st(&i["accountId"]),
                server_id: st(&i["serverId"]),
                cred_id: st(&i["credId"]),
                share_gen: i["shareGen"].as_u64().unwrap(),
                share_id: st(&i["shareId"]),
                auth_version: i["authVersion"].as_u64().unwrap(),
            };
            let eseed: [u8; 64] = unhex(st(&i["eseed"])).try_into().unwrap();
            let wire = seal_unlock_wrap(
                &f,
                st(&i["kemUnlockPub"]),
                &unhex(st(&i["share"])),
                i["issuedAt"].as_u64().unwrap(),
                Some(&eseed),
            )?;
            let seed: [u8; 32] = unhex(st(&i["kemUnlockSeed"])).try_into().unwrap();
            let s = open_unlock_wrap(&seed, &wire, f.account_id, f.server_id, f.cred_id)?;
            assert_eq!(hex(&s), st(&i["share"]));
            Ok(json!({ "wire": wire }))
        }
        "open" => {
            let seed: [u8; 32] = unhex(st(&i["kemUnlockSeed"])).try_into().unwrap();
            let e = &i["expect"];
            let s = open_unlock_wrap(
                &seed,
                &i["wire"],
                st(&e["accountId"]),
                st(&e["serverId"]),
                st(&e["credId"]),
            )?;
            Ok(json!({ "share": hex(&s) }))
        }
        "deposit" => Ok(
            json!({ "wraps": verify_unlock_wraps_deposit(&i["deposit"], &unhex(st(&i["stkPub"])), st(&i["serverId"]))? }),
        ),
        k => panic!("unknown kind {k}"),
    }
}

#[test]
fn every_case() {
    let v: Value = serde_json::from_str(V).unwrap();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = st(&c["name"]);
        let got = run(c);
        if c["expect"] == "ok" {
            assert_eq!(got.as_ref().ok(), Some(&c["output"]), "{name}: {got:?}");
        } else {
            assert_eq!(got.err(), c["expect"].as_str(), "{name}");
        }
        n += 1;
    }
    assert_eq!(n, 36);
}
