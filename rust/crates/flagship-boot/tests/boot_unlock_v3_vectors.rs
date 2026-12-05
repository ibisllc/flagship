//! Unlock v3 against the shared vectors (`test-vectors/boot-unlock-v3/vectors.json`), plus the live request's claim
//! and the lease use store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use flagship_boot::v3::{self, FileUseStore, LeaseInput, ReplyCheck, UseStore, V3Error};
use serde_json::Value;
use std::collections::HashMap;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/protocol/test-vectors/boot-unlock-v3/vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("json")
}

fn h(x: &Value) -> Vec<u8> {
    flagship_boot::gohex::decode(x.as_str().expect("hex string").as_bytes()).expect("hex")
}

fn seed(x: &Value) -> [u8; 32] {
    h(x).try_into().expect("32 bytes")
}

struct MapStore(HashMap<String, u64>);

impl UseStore for MapStore {
    fn uses(&mut self, id: &str, _expires_at: u64) -> Result<u64, V3Error> {
        Ok(*self.0.get(id).unwrap_or(&0))
    }
    fn consume(&mut self, id: &str, _expires_at: u64) -> Result<(), V3Error> {
        *self.0.entry(id.to_owned()).or_insert(0) += 1;
        Ok(())
    }
}

fn request_of(v: &Value) -> v3::Request {
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    let n = |k: &str| v[k].as_u64().unwrap();
    v3::Request {
        server_domain: s("serverDomain"),
        boot_pub_hex: s("bootPubHex"),
        boot_key_id: s("bootKeyId"),
        nonce: s("nonce"),
        reply_kem_pub: s("replyKemPub"),
        issued_at: n("issuedAt"),
        expires_at: n("expiresAt"),
        proj_version: n("projVersion"),
        proj_hash: s("projHash"),
        share_gen: n("shareGen"),
    }
}

#[test]
fn every_reply_and_lease_case() {
    let v = vectors();
    let f = &v["fixtures"];
    let stk = h(&f["stkPub"]);
    let k_boot = h(&f["kBoot"]);
    let reply_seed = seed(&f["live"]["replyKemSeed"]);
    let lease_seed = seed(&f["leaseKemSeed"]);
    let mut ran = 0;
    for c in v["cases"].as_array().unwrap() {
        let kind = c["kind"].as_str().unwrap();
        if kind == "request" {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let i = &c["input"];
        let proj = f["projections"][i["projection"].as_str().unwrap()].to_string();
        let floor = i["floor"].as_u64().unwrap();
        let boot_now = i["bootNow"].as_u64().unwrap();
        let got: Result<Value, V3Error> = match kind {
            "reply" if i["consumed"].as_bool() == Some(true) => Err(V3Error::Refused("replayed")),
            "reply" => {
                let reply = i["reply"].to_string();
                let check = ReplyCheck {
                    reply: reply.as_bytes(),
                    projection: proj.as_bytes(),
                    stk_pub: &stk,
                    floor,
                    boot_now,
                    nonce: f["live"]["nonce"].as_str().unwrap(),
                    boot_key_id: f["live"]["bootKeyId"].as_str().unwrap(),
                    reply_kem_pub: &[],
                };
                v3::open_reply(&check, &reply_seed, Some(&k_boot))
                    .map(|(p, _)| serde_json::json!({ "P": flagship_boot::gohex::encode(&p) }))
            }
            "lease" => {
                let lease = i["lease"].to_string();
                let id = i["lease"]["leaseId"].as_str().unwrap().to_owned();
                let mut store =
                    MapStore(HashMap::from([(id.clone(), i["uses"].as_u64().unwrap())]));
                let x = LeaseInput {
                    lease: lease.as_bytes(),
                    projection: proj.as_bytes(),
                    stk_pub: &stk,
                    floor,
                    boot_now,
                    lease_kem_seed: &lease_seed,
                    k_boot: &k_boot,
                };
                v3::open_lease(&x, &mut store).map(|(p, _)| {
                    serde_json::json!({ "P": flagship_boot::gohex::encode(&p), "usesAfter": store.0[&id] })
                })
            }
            other => panic!("unknown kind {other}"),
        };
        let code = got.as_ref().map_or_else(V3Error::code, |_| "ok");
        assert_eq!(code, c["expect"].as_str().unwrap(), "{name}: {got:?}");
        if let (Ok(out), Some(want)) = (&got, c.get("output")) {
            assert_eq!(out, want, "{name}");
        }
        ran += 1;
    }
    assert!(ran >= 40, "{ran}");
}

#[test]
fn signs_request_ok_byte_for_byte() {
    let v = vectors();
    let b = &v["fixtures"]["bootSign"];
    let r = request_of(&b["request"]);
    let wire = v3::sign_request(&r, &seed(&b["edSeed"]), &seed(&b["mldsaXi"]), true).unwrap();
    let ok = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "request-ok")
        .unwrap();
    let got: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(got, ok["input"]["wire"]);
    assert_eq!(v3::parse_request(wire.as_bytes()).unwrap(), r);
}

#[test]
fn a_claim_is_atomic_and_single_use_and_expiry_erases() {
    let v = vectors();
    let b = &v["fixtures"]["bootSign"];
    let r = request_of(&b["request"]);
    let wire = v3::sign_request(&r, &seed(&b["edSeed"]), &seed(&b["mldsaXi"]), true).unwrap();
    let dir = std::env::temp_dir().join(format!("flagship-boot-v3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let reply_seed = seed(&v["fixtures"]["live"]["replyKemSeed"]);
    v3::write_live(&dir, &wire, &r.nonce, &reply_seed).unwrap();
    assert!(
        v3::write_live(&dir, &wire, &r.nonce, &reply_seed).is_err(),
        "a second live request with one nonce"
    );
    assert!(!v3::expire(&dir, &r.nonce, r.expires_at - 1).unwrap());
    let got = v3::claim(&dir, &r.nonce).unwrap();
    assert_eq!(*got, reply_seed);
    assert_eq!(v3::claim(&dir, &r.nonce), Err(V3Error::Refused("replayed")));
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(
        left,
        [format!("{}.req", r.nonce), format!("{}.used", r.nonce)]
    );

    let other = "cd".repeat(32);
    let r2 = v3::Request {
        nonce: other.clone(),
        ..r.clone()
    };
    v3::write_live(&dir, &v3::request_wire(&r2, "00"), &other, &reply_seed).unwrap();
    assert!(v3::expire(&dir, &other, r2.expires_at).unwrap());
    assert!(!dir.join(format!("{other}.key")).exists());
    assert_eq!(v3::claim(&dir, &other), Err(V3Error::Refused("replayed")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_file_store_counts_durably_and_fails_closed() {
    let v = vectors();
    let f = &v["fixtures"];
    let ok = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "lease-ok")
        .unwrap();
    let dir = std::env::temp_dir().join(format!("flagship-boot-uses-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = FileUseStore { dir: dir.clone() };
    let lease = ok["input"]["lease"].to_string();
    let proj = f["projections"]["main"].to_string();
    let (stk, k_boot, lease_seed) = (h(&f["stkPub"]), h(&f["kBoot"]), seed(&f["leaseKemSeed"]));
    let x = LeaseInput {
        lease: lease.as_bytes(),
        projection: proj.as_bytes(),
        stk_pub: &stk,
        floor: 7,
        boot_now: ok["input"]["bootNow"].as_u64().unwrap(),
        lease_kem_seed: &lease_seed,
        k_boot: &k_boot,
    };
    let max = ok["input"]["lease"]["maxUses"].as_u64().unwrap();
    for _ in 0..max {
        v3::open_lease(&x, &mut store).unwrap();
    }
    assert_eq!(
        v3::open_lease(&x, &mut store).unwrap_err(),
        V3Error::Refused("lease-exhausted")
    );
    let id = ok["input"]["lease"]["leaseId"].as_str().unwrap();
    std::fs::write(dir.join(id), "x").unwrap();
    assert_eq!(v3::open_lease(&x, &mut store).unwrap_err().code(), "io");
    let _ = std::fs::remove_dir_all(&dir);
}
