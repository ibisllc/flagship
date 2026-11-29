//! The STUN Binding codec against `packages/protocol/test-vectors/overlay/punch.json` (docs/overlay-network.md §9.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use flagship_protocol::parse::encode_lower_hex;
use flagship_protocol::stun;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

fn punch() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../packages/protocol/test-vectors/overlay/punch.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("json")
}

fn unhex(h: &str) -> Vec<u8> {
    flagship_protocol::parse::parse_lower_hex(h, 0, 4096).unwrap()
}

fn tx(h: &str) -> [u8; 12] {
    unhex(h).try_into().unwrap()
}

fn mapped(v: &Value) -> Option<SocketAddr> {
    if v.is_null() {
        return None;
    }
    let ip: IpAddr = v["address"].as_str().unwrap().parse().unwrap();
    Some(SocketAddr::new(
        ip,
        u16::try_from(v["port"].as_u64().unwrap()).unwrap(),
    ))
}

#[test]
fn requests_and_responses_match_the_vectors() {
    let v = punch();
    let s = &v["stun"];
    let id = tx(s["request"]["transactionIdHex"].as_str().unwrap());
    assert_eq!(
        encode_lower_hex(&stun::binding_request(&id)),
        s["request"]["packetHex"].as_str().unwrap()
    );
    for r in s["responses"].as_array().unwrap() {
        let ip: IpAddr = r["address"].as_str().unwrap().parse().unwrap();
        let seen = SocketAddr::new(ip, u16::try_from(r["port"].as_u64().unwrap()).unwrap());
        let packet = stun::binding_response(&id, seen);
        assert_eq!(encode_lower_hex(&packet), r["packetHex"].as_str().unwrap());
        assert_eq!(
            stun::parse_binding_response(&packet, &id),
            mapped(&r["mapped"])
        );
    }
    for c in s["requestChecks"].as_array().unwrap() {
        let got = stun::request_transaction_id(&unhex(c["packetHex"].as_str().unwrap()));
        assert_eq!(
            got.map(|t| encode_lower_hex(&t)),
            c["transactionIdHex"].as_str().map(str::to_owned),
            "{}",
            c["name"]
        );
    }
    for c in s["responseChecks"].as_array().unwrap() {
        let got = stun::parse_binding_response(
            &unhex(c["packetHex"].as_str().unwrap()),
            &tx(c["transactionIdHex"].as_str().unwrap()),
        );
        assert_eq!(got, mapped(&c["mapped"]), "{}", c["name"]);
    }
}

#[test]
fn junk_never_parses() {
    let id = [0u8; 12];
    for n in 0..64u8 {
        let junk: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37).wrapping_add(n)).collect();
        assert_eq!(stun::parse_binding_response(&junk, &id), None);
        assert_eq!(stun::request_transaction_id(&junk), None);
    }
}
