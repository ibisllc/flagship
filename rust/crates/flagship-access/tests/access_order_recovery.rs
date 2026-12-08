#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use flagship_access::state::AccessState;
use flagship_access::store::Store;
use flagship_access::writes::{WritePaths, handle_store_mutate};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

const META: &str = "__access_orders_v1";
struct Fixture {
    dir: PathBuf,
    paths: WritePaths,
}
impl Fixture {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "access-recovery-{}-{nonce}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = WritePaths::new(
            dir.join("state.json"),
            dir.join("journal.json"),
            dir.join("book.json"),
            dir.join("revocations.json"),
            dir.join("shares.json"),
        );
        Self { dir, paths }
    }
    fn mutate(&self, method: &str, args: Value) -> Result<Value, String> {
        handle_store_mutate(&self.paths, &json!({"method": method, "args": args}))
    }
    fn disk(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(&self.paths.state).unwrap()).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// Opaque proof fixtures test retention and exact mutation binding, never signature authorization.
fn entry(kind: &str, at: u64, payload: Value) -> Value {
    let op = match kind {
        "mode" => "members.access-mode",
        "remove" => "members.remove",
        _ => "members.rank",
    };
    let mut payload = payload;
    payload["opId"] = json!(format!("{at:032x}"));
    let signer = "cc".repeat(32);
    json!({"kind": kind, "command": {"v": 1, "op": op, "accountId": "aa".repeat(16), "serverId": "bb".repeat(32), "signer": signer, "authVersion": 3, "stateHash": "dd".repeat(32), "nonce": format!("{at:032x}"), "issuedAt": at, "expiresAt": at + 600_000, "payload": payload, "sig": {"cred": signer, "ed": "aa".repeat(64), "mldsa": "99".repeat(32)}}, "receipt": {}})
}

#[test]
fn effects_and_original_order_survive_reopen_and_local_uninstall_together() {
    let f = Fixture::new();
    let mode = entry("mode", 1, json!({"ref": "app", "mode": "members"}));
    let result = f
        .mutate(
            "applyModeOrder",
            json!({"serviceRef": "app", "mode": "restricted", "issuedAt": 1, "replication": mode}),
        )
        .unwrap();
    assert_eq!(result["result"], "ok");
    let disk = f.disk();
    assert_eq!(disk["app"]["mode"], "restricted");
    assert_eq!(disk[META]["orders"]["app"], json!([mode]));
    assert_eq!(
        Store::parse(Some(&disk.to_string())).unwrap().to_json(),
        disk
    );
    let read_only = AccessState::parse(Some(&disk.to_string()));
    assert!(!read_only.services.contains_key(META));
    assert!(!read_only.failed_closed);
    f.mutate("forget", json!({"serviceRef": "app"})).unwrap();
    assert!(f.disk().get("app").is_none());
    assert_eq!(f.disk()[META]["orders"]["app"], json!([mode]));
}

#[test]
fn rejects_mismatched_evidence_without_writing_either_effect_or_marker() {
    let f = Fixture::new();
    f.mutate(
        "setMode",
        json!({"serviceRef": "app", "mode": "restricted"}),
    )
    .unwrap();
    let before = f.disk();
    let mode = entry("mode", 1, json!({"ref": "other", "mode": "open"}));
    assert!(
        f.mutate(
            "applyModeOrder",
            json!({"serviceRef": "app", "mode": "open", "issuedAt": 1, "replication": mode})
        )
        .is_err()
    );
    assert_eq!(f.disk(), before);
    let mode = entry("mode", 1, json!({"ref": "app", "mode": "members"}));
    assert!(
        f.mutate(
            "applyModeOrder",
            json!({"serviceRef": "app", "mode": "open", "issuedAt": 1, "replication": mode})
        )
        .is_err()
    );
    assert_eq!(f.disk(), before);
}

#[test]
fn late_ack_cannot_remove_a_newer_order_and_exact_ack_prunes_only_its_proof() {
    let f = Fixture::new();
    let first = entry("mode", 1, json!({"ref": "app", "mode": "members"}));
    let next = entry("mode", 2, json!({"ref": "app", "mode": "open"}));
    f.mutate(
        "applyModeOrder",
        json!({"serviceRef": "app", "mode": "restricted", "issuedAt": 1, "replication": first}),
    )
    .unwrap();
    f.mutate(
        "applyModeOrder",
        json!({"serviceRef": "app", "mode": "open", "issuedAt": 2, "replication": next}),
    )
    .unwrap();
    assert_eq!(
        f.mutate(
            "ackRecordedOrder",
            json!({"serviceRef": "app", "entry": first})
        )
        .unwrap()["result"],
        false
    );
    assert_eq!(f.disk()[META]["orders"]["app"], json!([next]));
    assert_eq!(
        f.mutate(
            "ackRecordedOrder",
            json!({"serviceRef": "app", "entry": next})
        )
        .unwrap()["result"],
        true
    );
    assert!(f.disk().get(META).is_none());
    assert_eq!(f.disk()["app"]["mode"], "open");
}

#[test]
fn all_order_mutations_retain_their_exact_proof_and_corrupt_recovery_state_fails_closed() {
    let f = Fixture::new();
    let aid = "aa".repeat(32);
    let cases = [
        (
            "setRole",
            entry(
                "rank",
                1,
                json!({"ref": "app", "target": format!("aid:{aid}"), "rank": "master"}),
            ),
            json!({"serviceRef": "app", "target": {"kind": "aid", "aid": aid}, "targetKey": format!("aid:{aid}"), "role": "master", "issuedAt": 1}),
        ),
        (
            "setAccountRank",
            entry(
                "rank",
                2,
                json!({"ref": "app", "target": format!("device:{aid}"), "rank": "refused"}),
            ),
            json!({"serviceRef": "app", "targetKey": format!("device:{aid}"), "rank": "refused", "issuedAt": 2}),
        ),
        (
            "applyRemoveOrder",
            entry("remove", 3, json!({"ref": "app", "target": aid})),
            json!({"serviceRef": "app", "aid": aid, "issuedAt": 3}),
        ),
    ];
    for (method, proof, mut args) in cases {
        args["replication"] = proof;
        f.mutate(method, args).unwrap();
    }
    let disk = f.disk();
    assert_eq!(disk[META]["orders"]["app"].as_array().unwrap().len(), 3);
    let mut corrupt = disk;
    let duplicate = corrupt[META]["orders"]["app"][0].clone();
    corrupt[META]["orders"]["app"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    assert!(Store::parse(Some(&corrupt.to_string())).is_err());
    assert!(AccessState::parse(Some(&corrupt.to_string())).failed_closed);
}
