//! The boot client's CA-signed time (`flow::signed_time`): `POST /api/time` with a fresh nonce, checked against the
//! ca-track snapshot on `/boot` under the pins, on the shared boot-ca-time vectors.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use common::{SeqRandom, TempDir};
use flagship_boot::unlock::flow::{TimePins, signed_time};
use flagship_boot::unlock::policy::EndpointPolicy;
use flagship_boot::unlock::transport::{HttpResponse, Method, Transport};
use flagship_crypto::ca_time::{BOOT_CA_TRUST_FILE, CaLeasePqPin};
use serde_json::Value;
use std::cell::RefCell;

const VECTORS: &str =
    include_str!("../../../../packages/protocol/test-vectors/boot-ca-time/vectors.json");

/// (url, authorization, body) of each request.
type Seen = Vec<(String, Option<String>, Option<String>)>;

struct TimeServer {
    status: u16,
    body: String,
    seen: RefCell<Seen>,
}

impl Transport for TimeServer {
    fn send(
        &self,
        m: Method,
        url: &str,
        auth: Option<&str>,
        body: Option<&str>,
    ) -> Result<HttpResponse, String> {
        assert_eq!(m, Method::Post);
        self.seen.borrow_mut().push((
            url.to_owned(),
            auth.map(str::to_owned),
            body.map(str::to_owned),
        ));
        Ok(HttpResponse {
            status: self.status,
            body: self.body.clone().into_bytes(),
        })
    }
}

fn case(doc: &Value, name: &str) -> Value {
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

fn run(wire: &Value, status: u16, bundle: Option<&Value>) -> (Option<u64>, String, TimeServer) {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let good = case(&doc, "the answer to this nonce, hybrid, under a live lease");
    let dir = TempDir::new("ca-time");
    if let Some(b) = bundle {
        std::fs::write(dir.0.join(BOOT_CA_TRUST_FILE), b.to_string()).unwrap();
    }
    let server = TimeServer {
        status,
        body: wire.to_string(),
        seen: RefCell::new(Vec::new()),
    };
    let endpoint = EndpointPolicy::default()
        .resolve("https://boot.flagshipserver.com")
        .unwrap();
    let random = SeqRandom::new(&[[0x5a; 32]]);
    let pins = TimePins {
        mandate: good["mandatePin"].as_str().unwrap().to_owned(),
        ca_lease_pq: CaLeasePqPin::from_value(&good["caLeasePqPin"]).unwrap(),
    };
    let mut log = Vec::new();
    let t = signed_time(&server, &endpoint, &random, &dir.0, &pins, &mut log);
    (t, String::from_utf8(log).unwrap(), server)
}

#[test]
fn takes_a_verified_answer_to_its_own_nonce() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let good = case(&doc, "the answer to this nonce, hybrid, under a live lease");
    let (t, log, server) = run(&good["wire"], 200, Some(&doc["bundle"]));
    assert_eq!(t, Some(good["expect"]["timeMs"].as_u64().unwrap()), "{log}");
    let seen = server.seen.borrow();
    assert_eq!(seen[0].0, "https://boot.flagshipserver.com/api/time");
    assert_eq!(seen[0].1, None);
    assert_eq!(
        seen[0].2.as_deref(),
        Some(format!("{{\"nonce\":\"{}\"}}", "5a".repeat(32)).as_str())
    );
}

#[test]
fn falls_back_to_the_clock_on_a_refused_or_missing_answer() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let classical = case(&doc, "a classical-only answer");
    let (t, log, _) = run(&classical["wire"], 200, Some(&doc["bundle"]));
    assert_eq!(t, None);
    assert!(log.contains("refused (pq-required)"), "{log}");
    let good = case(&doc, "the answer to this nonce, hybrid, under a live lease");
    let (t, log, _) = run(&good["wire"], 503, Some(&doc["bundle"]));
    assert_eq!(t, None);
    assert!(log.contains("HTTP 503"), "{log}");
    let (t, log, server) = run(&good["wire"], 200, None);
    assert_eq!(t, None);
    assert!(log.contains("no ca-track snapshot"), "{log}");
    assert!(server.seen.borrow().is_empty());
}

#[test]
fn the_baked_pins_are_the_typescript_ones() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let baked = TimePins::baked();
    assert_eq!(baked.mandate, doc["bakedPins"]["mandate"].as_str().unwrap());
    assert_eq!(
        baked.ca_lease_pq,
        CaLeasePqPin::from_value(&doc["bakedPins"]["caLeasePq"]).unwrap()
    );
}
