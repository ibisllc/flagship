//! Recheck a sibling's signed execution record before the Rust access authority uses it.

use flagship_crypto::HybridVerifyingKey;
use flagship_crypto::access_execution::{access_execution_state, verify_access_execution_receipt};
use flagship_crypto::access_orders::{AppRankOrder, app_rank_canonical};
use flagship_crypto::auth_state::{
    ChainHolder, EffectiveHeadContext, decision_fields, effective_head,
};
use flagship_crypto::ca_time::CaLeasePqPin;
use flagship_crypto::command::{Command, Context, Freshness, parse_command};
use flagship_protocol::parse::parse_lower_hex;
use serde_json::Value;
use std::path::Path;

pub(crate) fn rank_order(command: &Command) -> Option<AppRankOrder> {
    let order = AppRankOrder {
        service_ref: command.payload.get("ref")?.as_str()?.to_owned(),
        target: command.payload.get("target")?.as_str()?.to_owned(),
        rank: command.payload.get("rank")?.as_str()?.to_owned(),
        issued_at: command.issued_at,
    };
    app_rank_canonical(&order).ok()?;
    Some(order)
}

pub(crate) fn verify_order(
    entry: &Value,
    chain_path: &Path,
    pin: &Value,
    service_ref: &str,
    now: u64,
) -> Option<Command> {
    verify_order_with_ca(
        entry,
        chain_path,
        pin,
        service_ref,
        now,
        &CaLeasePqPin::baked().key_ids,
    )
}

fn verify_order_with_ca(
    entry: &Value,
    chain_path: &Path,
    pin: &Value,
    service_ref: &str,
    now: u64,
    ca_ids: &[String],
) -> Option<Command> {
    let wire = entry.get("command")?;
    let receipt = entry.get("receipt")?;
    let parsed = parse_command(wire).ok()?.0;
    if parsed.payload.get("ref")?.as_str()? != service_ref {
        return None;
    }
    let account_id = pin.get("accountId")?.as_str()?;
    let genesis_hash = pin.get("genesisHash")?.as_str()?;
    let chain: Vec<Value> = serde_json::from_reader(std::fs::File::open(chain_path).ok()?).ok()?;
    if chain.len() > 4096 || parsed.account_id != account_id {
        return None;
    }
    let mut genesis_matches = false;
    let mut head_pin_matches = pin.get("headVersion").is_none();
    let mut historical = None;
    let mut on_state = |state: &flagship_crypto::auth_state::AuthState| {
        let version = state.body.get("version").and_then(Value::as_u64);
        if version == Some(1) {
            genesis_matches = state.state_hash == genesis_hash;
        }
        if version.is_some() && version == pin.get("headVersion").and_then(Value::as_u64) {
            head_pin_matches =
                pin.get("headHash").and_then(Value::as_str) == Some(&state.state_hash);
        }
        if version == Some(parsed.auth_version) && state.state_hash == parsed.state_hash {
            historical = Some(state.clone());
        }
    };
    // The file contains only adopted hops. The receipt must independently certify the same historical state.
    let result = effective_head(
        &chain,
        &mut EffectiveHeadContext {
            now,
            holder: ChainHolder::Box,
            gym: false,
            verify_decision: Some(&decision_fields),
            wait_passed: Some(&|_| true),
            receipt_version: None,
            on_state: Some(&mut on_state),
        },
    )
    .ok()?;
    if !genesis_matches || !head_pin_matches || result.pending != 0 {
        return None;
    }
    let historical = historical?;
    let server = historical
        .body
        .get("servers")?
        .as_array()?
        .iter()
        .find(|server| server.get("serverId").and_then(Value::as_str) == Some(&parsed.server_id))?;
    let mut key = parse_lower_hex(server.get("stkEd")?.as_str()?, 32, 32).ok()?;
    key.extend(parse_lower_hex(server.get("stkMldsa")?.as_str()?, 1952, 1952).ok()?);
    let stk = HybridVerifyingKey::from_bytes(&key).ok()?;
    let (head, records) = access_execution_state(&historical)?;
    let context = Context {
        head: &head,
        records: &records,
        server_id: Some(&parsed.server_id),
        now,
        freshness: &|_| Freshness::Stale,
    };
    let command = verify_access_execution_receipt(wire, receipt, &context, &stk, ca_ids)?;
    if command.op == "members.rank" {
        rank_order(&command)?;
    }
    Some(command)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use flagship_crypto::HybridSigningKey;
    use flagship_crypto::access_execution::{TAG_ACCESS_EXECUTION, access_execution_bytes};
    use flagship_crypto::command::{TAG_COMMAND_V1, command_canonical};
    use flagship_crypto::head_receipt::{
        HeadReceiptFields, receipt_key_cert_statement, receipt_key_id, sign_head_receipt,
        sign_receipt_key_cert,
    };
    use flagship_crypto::trust::hex;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn signing_key(name: &str) -> HybridSigningKey {
        let seeds =
            |label| Sha256::digest(format!("flagship/q01-fixture/v1|{name}/{label}")).into();
        HybridSigningKey::from_seeds(&seeds("ed"), &seeds("mldsa")).unwrap()
    }

    #[test]
    fn validates_the_receipt_against_the_pinned_box_history() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../packages/protocol/test-vectors/auth-state/vectors.json"
        ))
        .unwrap();
        let fixtures = &vectors["fixtures"];
        let genesis = &fixtures["hops"]["g1"];
        let account = &genesis["body"]["accountId"];
        let head_hash = &fixtures["stateHashes"]["g1"];
        let home = &fixtures["servers"]["home"]["serverId"];
        let admin = &fixtures["credentials"]["admin-phone"]["id"];
        let at = vectors["now"].as_u64().unwrap();
        let mut command = json!({
            "v": 1, "op": "members.access-mode", "accountId": account, "serverId": home, "signer": admin,
            "authVersion": 1, "stateHash": head_hash, "nonce": "11".repeat(16), "issuedAt": at,
            "expiresAt": at + 60_000, "payload": { "ref": "notes", "mode": "open", "opId": format!("{at:016x}abababababababab") },
        });
        let parsed = parse_command(&command).unwrap().0;
        let text = command_canonical(&parsed).unwrap();
        let signed = signing_key("admin-phone")
            .sign_deterministic(TAG_COMMAND_V1, text.as_bytes())
            .unwrap();
        command["sig"] =
            json!({ "cred": admin, "ed": hex(&signed[..64]), "mldsa": hex(&signed[64..]) });
        let parsed = parse_command(&command).unwrap().0;
        let ca = HybridSigningKey::from_seeds(&[10; 32], &[11; 32]).unwrap();
        let ca_ids = [receipt_key_id(ca.verifying_key().as_bytes())];
        let receipt_key = signing_key("receipt");
        let statement = receipt_key_cert_statement(
            receipt_key.verifying_key().as_bytes(),
            at - 1000,
            at + 60_000,
        )
        .unwrap();
        let proof = sign_head_receipt(
            &HeadReceiptFields {
                account_id: account.as_str().unwrap().into(),
                version: 1,
                state_hash: head_hash.as_str().unwrap().into(),
                pending: "none".into(),
                issued_at: at,
            },
            &receipt_key,
            true,
        )
        .unwrap();
        let mut receipt = json!({ "v": 1, "executedAt": at + 1, "headReceipt": proof, "receiptKey": sign_receipt_key_cert(&statement, &[10; 32], &[11; 32], true).unwrap() });
        let stk_seed =
            |label| Sha256::digest(format!("flagship/q01-fixture/v1|home/stk-{label}")).into();
        let stk = HybridSigningKey::from_seeds(&stk_seed("ed"), &stk_seed("mldsa")).unwrap();
        let message = access_execution_bytes(&parsed, &receipt).unwrap();
        receipt["signature"] = json!(hex(&stk
            .sign_deterministic(TAG_ACCESS_EXECUTION, &message)
            .unwrap()));
        let entry = json!({ "kind": "mode", "command": command, "receipt": receipt });
        let path = std::env::temp_dir().join(format!(
            "flagship-access-history-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, json!([genesis]).to_string()).unwrap();
        let pin = json!({ "accountId": account, "genesisHash": head_hash });
        let check = |entry: &Value, pin: &Value, name: &str| {
            verify_order_with_ca(entry, &path, pin, name, at + 100 * 86_400_000, &ca_ids)
        };
        assert!(check(&entry, &pin, "notes").is_some());
        assert!(check(&entry, &pin, "other").is_none());
        assert!(
            check(
                &entry,
                &json!({ "accountId": account, "genesisHash": "00".repeat(32) }),
                "notes"
            )
            .is_none()
        );
        let mut altered = entry;
        altered["receipt"]["executedAt"] = json!(at + 2);
        assert!(check(&altered, &pin, "notes").is_none());
        std::fs::remove_file(&path).unwrap();
    }
}
