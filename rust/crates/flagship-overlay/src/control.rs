//! The daemon's line protocol (one JSON object per line on stdin; answers and events on stdout). The daemon checks
//! every candidate and every caller before it asks anything here (packages/server-daemon/src/transport/overlayUdp.ts);
//! this process only does what it is told on the socket it owns.
//!
//!   → {"id":1,"op":"reflect","servers":["149.248.216.86:3478", …],"timeoutMs":1500}
//!   ← {"id":1,"ok":true,"answers":[{"server":"…","address":"…","port":…}]}
//!   → {"id":2,"op":"punch","nonce":"<32 hex>","targets":["ip:port", …],"allow":["ip", …],"windowMs":3000}
//!   ← {"id":2,"ok":true}
//!   → {"id":3,"op":"dial","targets":["ip:port", …],"spkiSha256":"<64 hex>","windowMs":3000}
//!   ← {"id":3,"ok":true,"localPort":…,"remote":"ip:port"}  |  {"id":3,"ok":false,"error":"…"}
//!   ← {"ev":"ready","port":…,"spkiSha256":"…"}   once, at start

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::quic::{Overlay, forward};
use crate::socket::Reflector;
use crate::{PUNCH_WINDOW_MS, punch};

static NULL: Value = Value::Null;

fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&NULL)
}

fn addrs(v: &Value) -> Vec<SocketAddr> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str()?.parse().ok())
                .take(8)
                .collect()
        })
        .unwrap_or_default()
}

fn window(v: &Value) -> Duration {
    Duration::from_millis(v.as_u64().unwrap_or(PUNCH_WINDOW_MS).min(PUNCH_WINDOW_MS))
}

fn nonce(v: &Value) -> Option<[u8; 16]> {
    let s = v.as_str()?;
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        let at = i.checked_mul(2)?;
        *b = u8::from_str_radix(s.get(at..at.checked_add(2)?)?, 16).ok()?;
    }
    Some(out)
}

/// One request line to its answer line.
pub async fn handle(line: &str, overlay: &Overlay, reflector: &Arc<Reflector>) -> Value {
    let Ok(req) = serde_json::from_str::<Value>(line) else {
        return json!({"ok": false, "error": "not JSON"});
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let fail = |e: &str| json!({"id": id, "ok": false, "error": e});
    match op {
        "reflect" => {
            let servers = addrs(field(&req, "servers"));
            let timeout =
                Duration::from_millis(field(&req, "timeoutMs").as_u64().unwrap_or(1500).min(5000));
            let answers: Vec<Value> = reflector
                .reflect(&servers, timeout)
                .await
                .into_iter()
                .map(|r| json!({"server": r.server.to_string(), "address": r.mapped.ip().to_string(), "port": r.mapped.port()}))
                .collect();
            json!({"id": id, "ok": true, "answers": answers})
        }
        "punch" => {
            let Some(n) = nonce(field(&req, "nonce")) else {
                return fail("bad nonce");
            };
            let allow: Vec<IpAddr> = field(&req, "allow")
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str()?.parse().ok())
                        .take(16)
                        .collect()
                })
                .unwrap_or_default();
            overlay.allowed.allow(&allow, Instant::now());
            punch::start(
                Arc::clone(&overlay.socket),
                addrs(field(&req, "targets")),
                n,
                window(field(&req, "windowMs")),
            );
            json!({"id": id, "ok": true})
        }
        "dial" => {
            let Some(spki) = field(&req, "spkiSha256")
                .as_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            else {
                return fail("bad key");
            };
            let targets = addrs(field(&req, "targets"));
            match overlay
                .dial(&targets, spki, window(field(&req, "windowMs")))
                .await
            {
                Ok(conn) => {
                    let remote = conn.remote_address().to_string();
                    match forward(conn).await {
                        Ok(port) => {
                            json!({"id": id, "ok": true, "localPort": port, "remote": remote})
                        }
                        Err(e) => fail(&e.to_string()),
                    }
                }
                Err(e) => fail(&e),
            }
        }
        _ => fail("unknown op"),
    }
}
