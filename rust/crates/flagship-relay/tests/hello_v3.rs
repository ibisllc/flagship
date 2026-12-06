#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! Hello v3 at the relay (pq-suites.md §35): the registered STK, its committed binding digest and a hybrid signature.
//! The valid hello is the first case of packages/protocol/test-vectors/tunnel-hello-v3.

use std::collections::HashSet;
use std::path::PathBuf;

use flagship_relay::authority::{AccountKeys, BoxFut, Directory, DirectoryAuthority};
use flagship_relay::hello::{HelloAuthority, parse_hello};
use serde_json::{Value, json};

struct Dir {
    stk: String,
    digest: Option<String>,
}

impl Directory for Dir {
    fn account<'a>(&'a self, _u: &'a str) -> BoxFut<'a, Option<AccountKeys>> {
        Box::pin(async { None })
    }
    fn revoked<'a>(&'a self, _u: &'a str) -> BoxFut<'a, Option<HashSet<String>>> {
        Box::pin(async { Some(HashSet::new()) })
    }
    fn stk<'a>(&'a self, _s: &'a str, _p: &'a str) -> BoxFut<'a, Option<String>> {
        Box::pin(async { Some(self.stk.clone()) })
    }
    fn retired<'a>(&'a self, _p: &'a str, _k: &'a str) -> BoxFut<'a, bool> {
        Box::pin(async { false })
    }
    fn stk_binding_digest<'a>(&'a self, _s: &'a str) -> BoxFut<'a, Option<String>> {
        Box::pin(async { self.digest.clone() })
    }
}

fn valid() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../packages/protocol/test-vectors/tunnel-hello-v3/vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    v["cases"][0].clone()
}

fn hello_of(c: &Value) -> Value {
    json!({
        "version": 3, "serverId": c["serverId"], "issuedAt": c["issuedAt"], "nonce": c["nonceHex"],
        "signature": c["signature"], "binding": c["bindingWire"],
    })
}

async fn run(dir: Dir, payload: &Value, now: f64) -> Result<(), String> {
    let mut h = parse_hello(payload.to_string().as_bytes()).map_err(str::to_owned)?;
    // The hub fills these from the name and the carried binding before the authority runs.
    h.root_entitlement.username = "alice".into();
    if let Some(k) = payload["binding"]["ed25519PubHex"].as_str() {
        h.root_entitlement.pod_pub_key_hex = k.into();
    }
    DirectoryAuthority::new(dir)
        .authenticate(&h, now)
        .await
        .map(|_| ())
        .map_err(|e| e.reason)
}

fn dir_for(c: &Value) -> Dir {
    Dir {
        stk: c["stkPubHex"].as_str().unwrap().into(),
        digest: c["digestHex"].as_str().map(str::to_owned),
    }
}

#[tokio::test]
async fn a_hybrid_hello_is_admitted() {
    let c = valid();
    let now = c["now"].as_f64().unwrap();
    assert_eq!(run(dir_for(&c), &hello_of(&c), now).await, Ok(()));
}

#[tokio::test]
async fn a_forged_stale_or_unbound_hello_is_refused() {
    let c = valid();
    let now = c["now"].as_f64().unwrap();
    let refused = |r: Result<(), String>| r.unwrap_err();

    let mut tampered = hello_of(&c);
    tampered["nonce"] = json!("52".repeat(32));
    assert!(refused(run(dir_for(&c), &tampered, now).await).contains("hello-signature"));

    assert!(refused(run(dir_for(&c), &hello_of(&c), now + 600_000.0).await).contains("hello-"));

    let mut no_digest = dir_for(&c);
    no_digest.digest = None;
    assert!(refused(run(no_digest, &hello_of(&c), now).await).contains("no hybrid binding on file"));

    let mut other = dir_for(&c);
    other.digest = Some("00".repeat(32));
    assert!(refused(run(other, &hello_of(&c), now).await).contains("hello-binding"));

    let mut other_stk = dir_for(&c);
    other_stk.stk = "11".repeat(32);
    assert!(refused(run(other_stk, &hello_of(&c), now).await).contains("mismatches"));

    let mut short = hello_of(&c);
    short["signature"] = json!("ab".repeat(64));
    assert!(refused(run(dir_for(&c), &short, now).await).contains("hybrid signature"));
}

#[tokio::test]
async fn a_v2_hello_is_refused_once_a_binding_is_on_file() {
    let c = valid();
    let hex64 = "aa".repeat(32);
    let v2 = json!({
        "version": 2, "serverId": c["serverId"], "issuedAt": c["issuedAt"], "nonce": c["nonceHex"],
        "signature": "bb".repeat(64),
        "rootEntitlement": {"username": "alice", "podPubKey": hex64, "podCanonical": c["serverId"], "issuedAt": c["issuedAt"]},
        "rootEntitlementSig": "cc".repeat(64), "rootEntitlementCertId": hex64,
    });
    let err = run(dir_for(&c), &v2, c["now"].as_f64().unwrap()).await.unwrap_err();
    assert_eq!(err, "hybrid-required");
}
