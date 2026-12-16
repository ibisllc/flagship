use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::access_journal::{AccessEntry, JOURNAL_CAP, entry_hash, entry_key, parse_entry};

pub const ORDERS_ROW: &str = "__access_orders_v1";
const MAX_ORDER_BYTES: usize = 256 * 1024;
pub type RecordedOrders = BTreeMap<String, BTreeMap<String, AccessEntry>>;

fn recorded_order(value: &Value, reference: &str) -> Result<AccessEntry, String> {
    let entry = parse_entry(value).ok_or("access-order-recovery: malformed")?;
    let at = value.pointer("/command/issuedAt").and_then(Value::as_f64);
    if !matches!(entry.kind(), "rank" | "mode" | "remove" | "withdraw-order")
        || !value.get("receipt").is_some_and(Value::is_object)
        || value
            .pointer("/command/payload/ref")
            .and_then(Value::as_str)
            != Some(reference)
        || !at.is_some_and(|n| {
            n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= 9_007_199_254_740_991.0
        })
        || value.to_string().len() > MAX_ORDER_BYTES
    {
        return Err("access-order-recovery: malformed".into());
    }
    Ok(entry)
}

/// Shape and exact mutation intent only; journal consumers still verify the command and keyd receipt.
pub fn mutation_order(method: &str, args: &Value) -> Result<Option<AccessEntry>, String> {
    let Some(value) = args.get("replication") else {
        return Ok(None);
    };
    let reference = args
        .get("serviceRef")
        .and_then(Value::as_str)
        .ok_or("access-order-recovery: binding")?;
    let entry = recorded_order(value, reference)?;
    let field = |name: &str| args.get(name).and_then(Value::as_str);
    let payload = value
        .pointer("/command/payload")
        .ok_or("access-order-recovery: binding")?;
    let target = payload.get("target").and_then(Value::as_str);
    let at = value.pointer("/command/issuedAt").and_then(Value::as_f64);
    let matches = at == args.get("issuedAt").and_then(Value::as_f64)
        && match method {
            "applyModeOrder" if entry.kind() == "mode" => match field("mode") {
                Some("restricted") => {
                    payload.get("mode").and_then(Value::as_str) == Some("members")
                }
                Some("open") => payload.get("mode").and_then(Value::as_str) == Some("open"),
                _ => false,
            },
            "applyRemoveOrder" if entry.kind() == "remove" => target == field("aid"),
            "noteWithdrawn" if entry.kind() == "withdraw-order" => {
                payload.get("inviteId").and_then(Value::as_str) == field("inviteId")
            }
            "setRole" if entry.kind() == "rank" => {
                target == field("targetKey")
                    && payload.get("rank").and_then(Value::as_str) == field("role")
            }
            "setAccountRank" if entry.kind() == "rank" => {
                target == field("targetKey")
                    && payload.get("rank").and_then(Value::as_str) == field("rank")
            }
            _ => false,
        };
    if !matches {
        return Err("access-order-recovery: binding".into());
    }
    Ok(Some(entry))
}

pub fn retain(
    orders: &mut RecordedOrders,
    reference: &str,
    entry: AccessEntry,
) -> Result<(), String> {
    let accepted = recorded_order(entry.as_json(), reference)?;
    let key = entry_key(&accepted);
    let held = orders.entry(reference.to_owned()).or_default();
    if !held.contains_key(&key) && held.len() >= JOURNAL_CAP {
        return Err("access-order-recovery: capacity".into());
    }
    if let Some(previous) = held.get(&key) {
        if entry_hash(previous) == entry_hash(&accepted) {
            return Ok(());
        }
        if accepted
            .as_json()
            .pointer("/command/issuedAt")
            .and_then(Value::as_f64)
            <= previous
                .as_json()
                .pointer("/command/issuedAt")
                .and_then(Value::as_f64)
        {
            return Err("access-order-recovery: stale".into());
        }
    }
    held.insert(key, accepted);
    Ok(())
}

pub fn read(value: Option<&Value>) -> Result<RecordedOrders, String> {
    let mut result = RecordedOrders::new();
    let Some(value) = value else {
        return Ok(result);
    };
    let rows = value
        .as_object()
        .ok_or("access-order-recovery: malformed")?;
    for (reference, entries) in rows {
        let entries = entries
            .as_array()
            .filter(|v| v.len() <= JOURNAL_CAP)
            .ok_or("access-order-recovery: malformed")?;
        for value in entries {
            let entry = recorded_order(value, reference)?;
            if result
                .get(reference)
                .is_some_and(|held| held.contains_key(&entry_key(&entry)))
            {
                return Err("access-order-recovery: duplicate".into());
            }
            retain(&mut result, reference, entry)?;
        }
    }
    Ok(result)
}

pub fn as_json(orders: &RecordedOrders) -> Value {
    Value::Object(
        orders
            .iter()
            .map(|(reference, entries)| {
                (
                    reference.clone(),
                    json!(
                        entries
                            .values()
                            .map(AccessEntry::as_json)
                            .collect::<Vec<_>>()
                    ),
                )
            })
            .collect(),
    )
}
