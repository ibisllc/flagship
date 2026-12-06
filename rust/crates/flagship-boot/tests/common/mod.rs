//! Test doubles for the unlock flow on unlock v3: the shared vectors' box (boot key, projection, `K_boot`, lease
//! key), an in-process boot worker (the request POST carries no box-auth header and is checked as a v3 request;
//! the lease and reply GETs are checked under the boot key's box-auth envelope), a fake clock and scripted
//! randomness.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    missing_debug_implementations
)]

use flagship_boot::canonical;
use flagship_boot::gohex;
use flagship_boot::identity::BoxIdentity;
use flagship_boot::unlock::flow::{BootV3, Clock, Custody, Random, TpmFloor, Wake};
use flagship_boot::unlock::transport::{HttpResponse, Method, Transport};
use flagship_boot::v3;
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::Zeroizing;

pub fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/protocol/test-vectors/boot-unlock-v3/vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

pub fn h(x: &Value) -> Vec<u8> {
    gohex::decode(x.as_str().unwrap().as_bytes()).unwrap()
}

pub fn seed(x: &Value) -> [u8; 32] {
    h(x).try_into().unwrap()
}

pub fn case(v: &Value, name: &str) -> Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

/// The vectors' box.
pub struct Fixture {
    pub v: Value,
    pub domain: String,
    pub ed_seed: [u8; 32],
    pub mldsa_seed: [u8; 32],
    pub stk_pub: Vec<u8>,
    pub k_boot: Vec<u8>,
    pub lease_seed: [u8; 32],
    pub nonce: [u8; 32],
    pub reply_seed: [u8; 32],
    pub boot_now: u64,
    pub floor: u64,
}

impl Fixture {
    pub fn new() -> Self {
        let v = vectors();
        let f = v["fixtures"].clone();
        let ok = case(&v, "reply-unlock-ok");
        Self {
            domain: f["bootSign"]["request"]["serverDomain"]
                .as_str()
                .unwrap()
                .to_owned(),
            ed_seed: seed(&f["bootSign"]["edSeed"]),
            mldsa_seed: seed(&f["bootSign"]["mldsaXi"]),
            stk_pub: h(&f["stkPub"]),
            k_boot: h(&f["kBoot"]),
            lease_seed: seed(&f["leaseKemSeed"]),
            nonce: seed(&f["live"]["nonce"]),
            reply_seed: seed(&f["live"]["replyKemSeed"]),
            boot_now: ok["input"]["bootNow"].as_u64().unwrap(),
            floor: ok["input"]["floor"].as_u64().unwrap(),
            v,
        }
    }

    pub fn identity(&self) -> BoxIdentity {
        BoxIdentity::from_seed(&self.ed_seed)
    }

    pub fn boot_hybrid_pub(&self) -> Vec<u8> {
        flagship_crypto::HybridSigningKey::from_seeds(&self.ed_seed, &self.mldsa_seed)
            .unwrap()
            .verifying_key()
            .as_bytes()
            .to_vec()
    }

    pub fn projection(&self, name: &str) -> Vec<u8> {
        self.v["fixtures"]["projections"][name]
            .to_string()
            .into_bytes()
    }

    /// The body a case's reply or lease input holds, as `.com` returns it.
    pub fn body(&self, name: &str, field: &str) -> Vec<u8> {
        case(&self.v, name)["input"][field].to_string().into_bytes()
    }

    pub fn expected_p(&self, name: &str) -> Vec<u8> {
        h(&case(&self.v, name)["output"]["P"])
    }

    /// Writes the vectors' software custody files into `dir` and returns the verified authority.
    pub fn boot(&self, dir: &Path, projection: &str, live: bool, tpm_floor: TpmFloor) -> BootV3 {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("flagship-boot-share.key"),
            format!(
                "{{\"v\":1,\"shares\":[{{\"gen\":1,\"key\":\"{}\"}}]}}",
                gohex::encode(&self.k_boot)
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("flagship-lease-kem.key"),
            format!("{}\n", gohex::encode(&self.lease_seed)),
        )
        .unwrap();
        let projection = self.projection(projection);
        let proj = v3::verify_projection(&projection, &self.stk_pub, self.floor).unwrap();
        BootV3 {
            boot_dir: dir.to_path_buf(),
            live,
            run_dir: dir.join("run"),
            mldsa_seed: Zeroizing::new(self.mldsa_seed),
            stk_pub: self.stk_pub.clone(),
            projection,
            floor: self.floor,
            proj,
            tpm_floor,
        }
    }
}

/// A fresh directory under the system temp dir, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("flagship-boot-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What GET /api/boot/unlock/reply returns on the next polls.
#[derive(Clone)]
pub enum Poll {
    Pending,
    Reply(Vec<u8>),
    TransportError,
}

pub struct Worker {
    pub now: Rc<Cell<u64>>,
    pub domain: String,
    pub boot_pub_hex: String,
    pub boot_hybrid_pub: Vec<u8>,
    pub expect: (u64, String, u64),
    pub lease: Option<(u16, Vec<u8>)>,
    pub refuse_posts: u32,
    pub polls: VecDeque<Poll>,
    pub calls: Vec<(Method, String, bool)>,
    pub posted: Vec<String>,
    pub refusals: Vec<String>,
}

impl Worker {
    pub fn new(fx: &Fixture, now: Rc<Cell<u64>>) -> Self {
        let p = v3::verify_projection(&fx.projection("main"), &fx.stk_pub, fx.floor).unwrap();
        Self {
            now,
            domain: fx.domain.clone(),
            boot_pub_hex: fx.identity().pub_hex().to_owned(),
            boot_hybrid_pub: fx.boot_hybrid_pub(),
            expect: (p.version, p.state_hash, p.share_gen),
            lease: None,
            refuse_posts: 0,
            polls: VecDeque::new(),
            calls: Vec::new(),
            posted: Vec::new(),
            refusals: Vec::new(),
        }
    }

    fn reply(status: u16, body: &str) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status,
            body: body.as_bytes().to_vec(),
        })
    }

    /// The request a POST carries: §30.4's shape, signed by the box's boot key, bound to the projection.
    pub fn check_request(&self, body: &str) -> Result<v3::Request, String> {
        let v: Value = serde_json::from_str(body).map_err(|_| "not JSON")?;
        let wire = v.get("request").ok_or("no request")?.to_string();
        let r = v3::parse_request(wire.as_bytes()).map_err(|e| e.to_string())?;
        let sig = h(&v["request"]["sig"]);
        let stmt = v3::canonical_request(&r).map_err(|e| e.to_string())?;
        flagship_crypto::sig::HybridVerifyingKey::from_bytes(&self.boot_hybrid_pub)
            .unwrap()
            .verify(v3::TAG_SECRET_REQUEST, stmt.as_bytes(), &sig)
            .map_err(|_| "bad request signature")?;
        if r.server_domain != self.domain || r.boot_pub_hex != self.boot_pub_hex {
            return Err("another box".into());
        }
        if (r.proj_version, r.proj_hash.clone(), r.share_gen) != self.expect {
            return Err("not bound to the projection".into());
        }
        Ok(r)
    }
}

pub struct MockTransport(pub RefCell<Worker>);

impl Transport for MockTransport {
    fn send(
        &self,
        method: Method,
        url: &str,
        authorization: Option<&str>,
        json_body: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let mut w = self.0.borrow_mut();
        let path = url
            .strip_prefix("https://boot.flagshipserver.com")
            .unwrap()
            .to_owned();
        w.calls
            .push((method, path.clone(), authorization.is_some()));
        if method == Method::Post {
            assert_eq!(path, "/api/boot/unlock/request");
            let body = json_body.unwrap().to_owned();
            if let Err(e) = w.check_request(&body) {
                w.refusals.push(e.clone());
                return Worker::reply(400, &e);
            }
            w.posted.push(body);
            if w.refuse_posts > 0 {
                w.refuse_posts -= 1;
                return Worker::reply(503, "{\"error\":\"busy\"}");
            }
            return Worker::reply(200, "{}");
        }
        let auth = authorization.ok_or("no auth")?;
        if let Err(e) =
            canonical::verify_box_auth(auth, &w.boot_pub_hex, &w.domain, "GET", &path, w.now.get())
        {
            w.refusals.push(format!("{e:?}"));
            return Worker::reply(401, "{\"error\":\"auth\"}");
        }
        if path.starts_with("/api/boot/unlock/lease/") {
            return match &w.lease {
                Some((s, b)) => Ok(HttpResponse {
                    status: *s,
                    body: b.clone(),
                }),
                None => Worker::reply(404, "{\"error\":\"no lease\"}"),
            };
        }
        assert!(path.starts_with("/api/boot/unlock/reply/"), "{path}");
        match w.polls.pop_front().unwrap_or(Poll::Pending) {
            Poll::Pending => Worker::reply(404, "{\"error\":\"pending\"}"),
            Poll::Reply(b) => Ok(HttpResponse {
                status: 200,
                body: b,
            }),
            Poll::TransportError => Err("connection reset".into()),
        }
    }
}

/// Epoch ms shared with the worker; `wait` advances it.
pub struct FakeClock {
    pub now: Rc<Cell<u64>>,
    pub waits: RefCell<Vec<u64>>,
    pub manual_after: Cell<Option<usize>>,
}

impl FakeClock {
    pub fn new(now: Rc<Cell<u64>>) -> Self {
        Self {
            now,
            waits: RefCell::new(Vec::new()),
            manual_after: Cell::new(None),
        }
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.get()
    }
    fn now_secs(&self) -> u64 {
        self.now.get() / 1000
    }
    fn wait(&self, secs: u64) -> Wake {
        let mut w = self.waits.borrow_mut();
        w.push(secs);
        if self.manual_after.get() == Some(w.len()) {
            return Wake::Manual;
        }
        self.now.set(self.now.get() + secs * 1000);
        Wake::Elapsed
    }
}

/// Scripted values first, then distinct counter bytes.
pub struct SeqRandom {
    pub queue: RefCell<VecDeque<[u8; 32]>>,
    pub n: Cell<u8>,
}

impl SeqRandom {
    pub fn new(first: &[[u8; 32]]) -> Self {
        Self {
            queue: RefCell::new(first.iter().copied().collect()),
            n: Cell::new(0x90),
        }
    }
}

impl Random for SeqRandom {
    fn nonce32(&self) -> Result<[u8; 32], String> {
        if let Some(v) = self.queue.borrow_mut().pop_front() {
            return Ok(v);
        }
        let n = self.n.get().wrapping_add(1);
        self.n.set(n);
        Ok([n; 32])
    }
}

/// Custody that runs a hook (a concurrent helper, say) before it hands out `K_boot`.
pub struct HookCustody {
    pub inner: flagship_boot::unlock::BootCustody,
    pub before_k_boot: Box<dyn Fn()>,
}

impl Custody for HookCustody {
    fn k_boot(&self, gen_: u64) -> Result<Zeroizing<Vec<u8>>, String> {
        (self.before_k_boot)();
        self.inner.k_boot(gen_)
    }
    fn lease_seed(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        self.inner.lease_seed()
    }
}
