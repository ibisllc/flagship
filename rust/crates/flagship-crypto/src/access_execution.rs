//! Private box-to-box proof of access-journal command acceptance.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::HybridVerifyingKey;
use crate::auth_state::{AUTH_SKEW_MS, AuthState, RECEIPT_MAX_AGE_MS};
use crate::command::{
    Command, Context, CredentialEntry, Freshness, Head, RecordKeys, canonical_json, command_hash,
    op_id_expired, verify_command,
};
use crate::head_receipt::{unhex, verify_head_receipt, verify_receipt_key_cert};
use crate::sig::{ED25519_SIG_LEN, MLDSA65_SIG_LEN};
use crate::trust::hex;

pub const TAG_ACCESS_EXECUTION: &str = "flagship/access-execution/v1";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

pub fn access_execution_bytes(command: &Command, receipt: &Value) -> Option<Vec<u8>> {
    let hash = command_hash(command)?;
    let executed_at = receipt.get("executedAt")?.as_u64()?;
    let head_receipt = canonical_json(receipt.get("headReceipt")?)?;
    let digest = hex(&Sha256::digest(head_receipt.as_bytes()));
    Some(
        format!(
            "{TAG_ACCESS_EXECUTION}|{hash}|{}|{executed_at}|{digest}",
            command.server_id
        )
        .into_bytes(),
    )
}

/// Verify authority under the certified head effective at the time of acceptance.
pub fn access_execution_verdict<S: AsRef<str>>(
    input: &Value,
    receipt: &Value,
    context: &Context<'_>,
    ca_pin: &[S],
) -> Option<Command> {
    if receipt.get("v")?.as_u64()? != 1 {
        return None;
    }
    let executed_at = receipt.get("executedAt")?.as_u64()?;
    if executed_at > MAX_SAFE_INTEGER {
        return None;
    }
    let key = verify_receipt_key_cert(receipt.get("receiptKey")?, ca_pin, executed_at).ok()?;
    let proof = verify_head_receipt(receipt.get("headReceipt")?, &[key]).ok()?;
    let head = context.head;
    let server_id = context.server_id?;
    if proof.account_id != head.account_id
        || proof.version != head.version
        || proof.state_hash != head.state_hash
        || proof.pending != "none"
        || proof.issued_at > executed_at.saturating_add(AUTH_SKEW_MS)
        || executed_at.saturating_sub(proof.issued_at) > RECEIPT_MAX_AGE_MS
        || !head.servers.iter().any(|server| server == server_id)
    {
        return None;
    }
    let verified = verify_command(
        input,
        &Context {
            head,
            records: context.records,
            server_id: Some(server_id),
            now: executed_at,
            freshness: &|_| Freshness::Fresh,
        },
    )
    .ok()?;
    let op_id = verified.command.payload.get("opId")?.as_str()?;
    (!op_id_expired(op_id, verified.spec, executed_at)
        && matches!(
            verified.command.op.as_str(),
            "members.rank"
                | "members.access-mode"
                | "members.remove"
                | "members.invite-withdraw"
        ))
    .then_some(verified.command)
}

/// Project the signing credentials exclusively from a verified account state.
pub fn access_execution_state(state: &AuthState) -> Option<(Head, BTreeMap<String, RecordKeys>)> {
    fn text(value: &Value, key: &str) -> Option<String> {
        Some(value.get(key)?.as_str()?.to_owned())
    }
    fn texts(value: &Value) -> Option<Vec<String>> {
        value
            .as_array()?
            .iter()
            .map(|v| Some(v.as_str()?.to_owned()))
            .collect()
    }
    let credentials = state
        .body
        .get("credentials")?
        .as_array()?
        .iter()
        .map(|entry| {
            Some(CredentialEntry {
                id: text(entry, "id")?,
                kind: text(entry, "kind")?,
                record_hash: text(entry, "recordHash")?,
                permissions: texts(entry.get("permissions")?)?,
                custody: text(entry, "custody")?,
                servers: entry
                    .get("servers")
                    .map_or_else(|| Some(Vec::new()), texts)?,
                expires_at: entry.get("expiresAt").and_then(Value::as_u64),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let head = Head {
        account_id: text(&state.body, "accountId")?,
        version: state.body.get("version")?.as_u64()?,
        state_hash: state.state_hash.clone(),
        credentials,
        servers: state
            .body
            .get("servers")?
            .as_array()?
            .iter()
            .map(|entry| text(entry, "serverId"))
            .collect::<Option<Vec<_>>>()?,
    };
    let records = state
        .records
        .iter()
        .map(|(hash, record)| {
            Some((
                hash.clone(),
                RecordKeys {
                    ed_pub: text(record, "edPub")?,
                    mldsa_pub: text(record, "mldsaPub")?,
                },
            ))
        })
        .collect::<Option<_>>()?;
    Some((head, records))
}

pub fn verify_access_execution_receipt<S: AsRef<str>>(
    input: &Value,
    receipt: &Value,
    context: &Context<'_>,
    stk: &HybridVerifyingKey,
    ca_pin: &[S],
) -> Option<Command> {
    let fields = receipt.as_object()?;
    let signature = fields.get("signature")?.as_str()?;
    if fields.len() != 5
        || signature.len() != (ED25519_SIG_LEN + MLDSA65_SIG_LEN) * 2
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || fields.get("executedAt")?.as_u64()? > context.now.saturating_add(AUTH_SKEW_MS)
    {
        return None;
    }
    let command = access_execution_verdict(input, receipt, context, ca_pin)?;
    if hex(&stk.key_id()) != command.server_id {
        return None;
    }
    let bytes = access_execution_bytes(&command, receipt)?;
    let signature = unhex(signature);
    stk.verify(TAG_ACCESS_EXECUTION, &bytes, &signature).ok()?;
    Some(command)
}
