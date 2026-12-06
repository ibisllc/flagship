//! The unlock flow on unlock v3 against an in-process worker and the shared vectors: the lease path's gates
//! (projection mode, live partition, TPM counter) and its durable use, the relay's v3 request, a refused reply that
//! leaves the request live, a claim lost to another helper, expiry and fresh requests, heartbeat, backoff, window
//! and the console fallback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use common::*;
use flagship_boot::gohex;
use flagship_boot::unlock::BootCustody;
use flagship_boot::unlock::flow::{
    BootV3, Custody, Mode, RelayTiming, TpmFloor, UnlockError, Unlocker,
};
use flagship_boot::unlock::policy::EndpointPolicy;
use flagship_boot::unlock::transport::Method;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

struct Run {
    fx: Fixture,
    _dir: TempDir,
    boot: BootV3,
    worker: MockTransport,
    clock: FakeClock,
    random: SeqRandom,
    custody: Option<Box<dyn Custody>>,
    log: Vec<u8>,
}

impl Run {
    fn new(projection: &str, live: bool, tpm: TpmFloor) -> Self {
        let fx = Fixture::new();
        let dir = TempDir::new("flow");
        let boot = fx.boot(&dir.0, projection, live, tpm);
        let now = Rc::new(Cell::new(fx.boot_now));
        let worker = MockTransport(RefCell::new(Worker::new(&fx, now.clone())));
        let random = SeqRandom::new(&[fx.nonce, fx.reply_seed]);
        Self {
            fx,
            _dir: dir,
            boot,
            worker,
            clock: FakeClock::new(now),
            random,
            custody: None,
            log: Vec::new(),
        }
    }

    fn relay() -> Self {
        Self::new("main", true, TpmFloor::None)
    }

    fn w(&self) -> std::cell::RefMut<'_, Worker> {
        self.worker.0.borrow_mut()
    }

    fn unlock(&mut self, mode: Mode, timing: RelayTiming) -> Result<Vec<u8>, UnlockError> {
        let id = self.fx.identity();
        let endpoint = EndpointPolicy::default()
            .resolve("https://boot.flagshipserver.com")
            .unwrap();
        let files = BootCustody {
            dir: self.boot.boot_dir.clone(),
        };
        let custody: &dyn Custody = match &self.custody {
            Some(c) => c.as_ref(),
            None => &files,
        };
        let mut u = Unlocker {
            server_domain: &self.fx.domain,
            identity: &id,
            boot: &self.boot,
            custody,
            endpoint: &endpoint,
            transport: &self.worker,
            clock: &self.clock,
            random: &self.random,
            timing,
            console_hint: false,
            log: &mut self.log,
        };
        u.unlock(mode).map(|k| k.to_vec())
    }

    fn calls(&self) -> Vec<(Method, String, bool)> {
        self.worker.0.borrow().calls.clone()
    }

    fn polls_of(&self, nonce: &str) -> usize {
        self.calls()
            .iter()
            .filter(|(_, p, _)| p.ends_with(nonce))
            .count()
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.log).into_owned()
    }

    fn run_file(&self, name: &str) -> std::path::PathBuf {
        self.boot.run_dir.join(name)
    }

    fn uses(&self, lease: &str) -> Option<String> {
        let id = serde_json::from_slice::<serde_json::Value>(&self.fx.body(lease, "lease"))
            .unwrap()["leaseId"]
            .as_str()
            .unwrap()
            .to_owned();
        std::fs::read_to_string(self.boot.boot_dir.join("flagship-lease-uses").join(id)).ok()
    }
}

fn nonce_hex(fx: &Fixture) -> String {
    gohex::encode(&fx.nonce)
}

fn short() -> RelayTiming {
    RelayTiming {
        window_secs: 120,
        heartbeat_secs: 60,
        request_lifetime_secs: 21_600,
    }
}

fn lease_paths(r: &Run) -> usize {
    r.calls()
        .iter()
        .filter(|(_, p, _)| p.starts_with("/api/boot/unlock/lease/"))
        .count()
}

#[test]
fn auto_opens_the_lease_and_spends_one_use_first() {
    let mut r = Run::relay();
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let key = r.unlock(Mode::Auto, short()).unwrap();
    assert_eq!(key, r.fx.expected_p("lease-ok"));
    assert_eq!(r.uses("lease-ok").as_deref(), Some("1\n"));
    let calls = r.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].2, "the lease GET carries the box-auth header");
    assert!(r.log().contains("unlocked from the unattended lease"));
}

#[test]
fn an_exhausted_lease_is_refused_before_it_opens() {
    let mut r = Run::relay();
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let dir = r.boot.boot_dir.join("flagship-lease-uses");
    std::fs::create_dir_all(&dir).unwrap();
    let id = serde_json::from_slice::<serde_json::Value>(&r.fx.body("lease-ok", "lease")).unwrap()
        ["leaseId"]
        .as_str()
        .unwrap()
        .to_owned();
    let max = serde_json::from_slice::<serde_json::Value>(&r.fx.body("lease-ok", "lease")).unwrap()
        ["maxUses"]
        .as_u64()
        .unwrap();
    std::fs::write(dir.join(&id), format!("{max}\n")).unwrap();
    r.random = SeqRandom::new(&[[1; 32], r.fx.nonce, r.fx.reply_seed]);
    let err = r.unlock(Mode::Auto, short()).unwrap_err();
    assert_eq!(err, UnlockError::WindowElapsed(120));
    assert!(
        r.log().contains("lease refused or did not open the disk"),
        "{}",
        r.log()
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(&id)).unwrap(),
        format!("{max}\n"),
        "a refused lease spends nothing"
    );
}

#[test]
fn an_unreadable_use_count_fails_closed() {
    let mut r = Run::relay();
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let id = serde_json::from_slice::<serde_json::Value>(&r.fx.body("lease-ok", "lease")).unwrap()
        ["leaseId"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = r.boot.boot_dir.join("flagship-lease-uses");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(id), "lots\n").unwrap();
    r.random = SeqRandom::new(&[[1; 32], r.fx.nonce, r.fx.reply_seed]);
    assert!(r.unlock(Mode::Auto, short()).is_err());
    assert!(r.log().contains("lease use count"), "{}", r.log());
}

#[test]
fn a_lease_for_another_box_asks_the_phone() {
    let mut r = Run::relay();
    let body = r.fx.body("lease-wrong-server", "lease");
    r.w().lease = Some((200, body));
    let reply = r.fx.body("reply-unlock-ok", "reply");
    r.w().polls.push_back(Poll::Reply(reply));
    r.random = SeqRandom::new(&[[1; 32], r.fx.nonce, r.fx.reply_seed]);
    let key = r.unlock(Mode::Auto, short()).unwrap();
    assert_eq!(key, r.fx.expected_p("reply-unlock-ok"));
    assert!(r.log().contains("wrong-server"), "{}", r.log());
}

#[test]
fn no_lease_is_read_unless_the_projection_says_lease() {
    let mut r = Run::new("approve", true, TpmFloor::None);
    let _ = r.unlock(Mode::Auto, short());
    assert_eq!(lease_paths(&r), 0);
    assert!(r.log().contains("does not allow unattended start-up"));
}

#[test]
fn no_lease_is_read_without_the_live_boot_partition() {
    let mut r = Run::new("main", false, TpmFloor::None);
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let _ = r.unlock(Mode::Auto, short());
    assert_eq!(lease_paths(&r), 0);
    assert!(r.log().contains("cannot be counted"));
}

#[test]
fn no_lease_is_read_when_the_tpm_counter_cannot_be_read() {
    let mut r = Run::new("main", true, TpmFloor::Unreadable);
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let _ = r.unlock(Mode::Auto, short());
    assert_eq!(lease_paths(&r), 0);
    assert!(r.log().contains("TPM counter could not be read"));
}

#[test]
fn approve_never_reads_a_lease() {
    let mut r = Run::relay();
    let body = r.fx.body("lease-ok", "lease");
    r.w().lease = Some((200, body));
    let reply = r.fx.body("reply-unlock-ok", "reply");
    r.w().polls.push_back(Poll::Reply(reply));
    r.unlock(Mode::Approve, short()).unwrap();
    assert_eq!(lease_paths(&r), 0);
}

#[test]
fn a_404_lease_asks_the_phone() {
    let mut r = Run::relay();
    let reply = r.fx.body("reply-unlock-ok", "reply");
    r.w().polls.push_back(Poll::Reply(reply));
    r.random = SeqRandom::new(&[[1; 32], r.fx.nonce, r.fx.reply_seed]);
    r.unlock(Mode::Auto, short()).unwrap();
    assert!(r.log().contains("no usable lease (HTTP 404)"));
}

#[test]
fn the_relay_posts_a_self_signed_v3_request_and_opens_the_reply() {
    let mut r = Run::relay();
    let reply = r.fx.body("reply-unlock-ok", "reply");
    {
        let mut w = r.w();
        w.polls.push_back(Poll::Pending);
        w.polls.push_back(Poll::Reply(reply));
    }
    let key = r.unlock(Mode::Approve, short()).unwrap();
    assert_eq!(key, r.fx.expected_p("reply-unlock-ok"));
    let calls = r.calls();
    assert_eq!(
        calls[0],
        (Method::Post, "/api/boot/unlock/request".into(), false)
    );
    assert!(calls[1..].iter().all(|c| c.0 == Method::Get && c.2));
    let w = r.worker.0.borrow();
    assert!(w.refusals.is_empty(), "{:?}", w.refusals);
    let req = w.check_request(&w.posted[0]).unwrap();
    assert_eq!(req.nonce, nonce_hex(&r.fx));
    assert_eq!(req.expires_at - req.issued_at, 6 * 3_600_000);
    assert_eq!(req.issued_at, r.fx.boot_now);
    let n = nonce_hex(&r.fx);
    assert!(r.run_file(&format!("{n}.used")).exists());
    assert!(
        !r.run_file(&format!("{n}.key")).exists(),
        "the reply key is erased"
    );
}

#[test]
fn a_refused_reply_leaves_the_request_live() {
    let mut r = Run::relay();
    let bad = r.fx.body("reply-wrong-signer", "reply");
    let other = r.fx.body("reply-other-state-hash", "reply");
    let good = r.fx.body("reply-unlock-ok", "reply");
    {
        let mut w = r.w();
        w.polls.push_back(Poll::Reply(bad));
        w.polls.push_back(Poll::Reply(other));
        w.polls.push_back(Poll::Reply(good));
    }
    let key = r.unlock(Mode::Approve, short()).unwrap();
    assert_eq!(key, r.fx.expected_p("reply-unlock-ok"));
    assert_eq!(r.worker.0.borrow().posted.len(), 1, "no fresh request");
    let log = r.log();
    assert!(
        log.contains("a reply was refused, the request stays open: boot-unlock-v3: signer-unknown"),
        "{log}"
    );
}

#[test]
fn a_claim_lost_to_another_helper_starts_a_fresh_request() {
    let mut r = Run::relay();
    let good = r.fx.body("reply-unlock-ok", "reply");
    r.w().polls.push_back(Poll::Reply(good));
    let n = nonce_hex(&r.fx);
    let key = r.run_file(&format!("{n}.key"));
    let stolen = r.run_file(&format!("{n}.claimed.other"));
    r.custody = Some(Box::new(HookCustody {
        inner: BootCustody {
            dir: r.boot.boot_dir.clone(),
        },
        before_k_boot: Box::new(move || {
            let _ = std::fs::rename(&key, &stolen);
        }),
    }));
    let err = r.unlock(Mode::Approve, short()).unwrap_err();
    assert_eq!(err, UnlockError::WindowElapsed(120));
    let log = r.log();
    assert!(
        log.contains(
            "the reply was used and did not open the disk: boot-unlock-v3: request-claimed"
        ),
        "{log}"
    );
    let posted = r.worker.0.borrow().posted.clone();
    assert!(posted.len() >= 2, "a fresh request follows");
    let w = r.worker.0.borrow();
    assert_ne!(w.check_request(&posted[1]).unwrap().nonce, n);
}

#[test]
fn a_refused_announce_retires_the_request_and_retries_after_30_seconds() {
    let mut r = Run::relay();
    r.w().refuse_posts = 1;
    let _ = r.unlock(Mode::Approve, short());
    assert_eq!(r.clock.waits.borrow()[0], 30);
    let n = nonce_hex(&r.fx);
    assert!(r.run_file(&format!("{n}.used")).exists());
    assert!(!r.run_file(&format!("{n}.key")).exists());
    assert!(r.log().contains("unlock request refused (HTTP 503"));
}

#[test]
fn a_request_expires_and_a_fresh_one_is_signed() {
    let mut r = Run::relay();
    let timing = RelayTiming {
        window_secs: 200,
        heartbeat_secs: 600,
        request_lifetime_secs: 40,
    };
    let _ = r.unlock(Mode::Approve, timing);
    let n = nonce_hex(&r.fx);
    assert!(r.run_file(&format!("{n}.used")).exists());
    assert!(
        !r.run_file(&format!("{n}.key")).exists(),
        "an expired request's key is erased"
    );
    let w = r.worker.0.borrow();
    let nonces: Vec<String> = w
        .posted
        .iter()
        .map(|b| w.check_request(b).unwrap().nonce)
        .collect();
    assert!(nonces.len() >= 3, "{nonces:?}");
    let mut uniq = nonces.clone();
    uniq.dedup();
    assert_eq!(uniq.len(), nonces.len(), "every request has its own nonce");
    assert!(
        std::fs::read_dir(&r.boot.run_dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().ends_with(".key"))
    );
}

#[test]
fn the_heartbeat_re_announces_the_same_request_and_backs_off() {
    let mut r = Run::relay();
    let timing = RelayTiming {
        window_secs: 150,
        heartbeat_secs: 30,
        request_lifetime_secs: 21_600,
    };
    let _ = r.unlock(Mode::Approve, timing);
    let w = r.worker.0.borrow();
    assert!(w.posted.len() >= 3);
    assert!(
        w.posted.iter().all(|b| *b == w.posted[0]),
        "the same signed request"
    );
    assert_eq!(&r.clock.waits.borrow()[..7], &[3, 6, 9, 12, 15, 15, 15]);
    assert!(r.log().contains("heartbeat re-announced"));
    drop(w);
    assert!(r.polls_of(&nonce_hex(&r.fx)) > 5);
}

#[test]
fn transport_errors_while_polling_are_retried() {
    let mut r = Run::relay();
    let good = r.fx.body("reply-unlock-ok", "reply");
    {
        let mut w = r.w();
        w.polls.push_back(Poll::TransportError);
        w.polls.push_back(Poll::Reply(good));
    }
    r.unlock(Mode::Approve, short()).unwrap();
    assert!(r.log().contains("reply poll HTTP 000 (connection reset)"));
}

#[test]
fn the_window_bounds_the_wait() {
    let mut r = Run::relay();
    let err = r
        .unlock(
            Mode::Approve,
            RelayTiming {
                window_secs: 60,
                heartbeat_secs: 600,
                request_lifetime_secs: 21_600,
            },
        )
        .unwrap_err();
    assert_eq!(err, UnlockError::WindowElapsed(60));
    assert!(r.clock.now.get() / 1000 <= r.fx.boot_now / 1000 + 60 + 15);
}

#[test]
fn manual_on_the_console_stops_the_relay_and_retires_the_request() {
    let mut r = Run::relay();
    r.clock.manual_after.set(Some(2));
    let err = r.unlock(Mode::Approve, short()).unwrap_err();
    assert_eq!(err, UnlockError::ManualSelected);
    let n = nonce_hex(&r.fx);
    assert!(!r.run_file(&format!("{n}.key")).exists());
}

#[test]
fn timing_is_clamped_to_the_premount_bounds() {
    let t = RelayTiming {
        window_secs: 0,
        heartbeat_secs: 1,
        request_lifetime_secs: 1_000_000,
    }
    .clamped();
    assert_eq!(
        t,
        RelayTiming {
            window_secs: 1,
            heartbeat_secs: 10,
            request_lifetime_secs: 21_600,
        }
    );
    let t = RelayTiming {
        window_secs: u64::MAX,
        heartbeat_secs: 10_000,
        request_lifetime_secs: 0,
    }
    .clamped();
    assert_eq!(
        (t.window_secs, t.heartbeat_secs, t.request_lifetime_secs),
        (604_800, 600, 2)
    );
}

#[test]
fn the_boot_files_read_back_through_read_boot_v3() {
    let fx = Fixture::new();
    let dir = TempDir::new("readboot");
    let _ = fx.boot(&dir.0, "main", true, TpmFloor::None);
    std::fs::write(
        dir.0.join("flagship-stk-hybrid.pub"),
        format!("{}\n", gohex::encode(&fx.stk_pub)),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("flagship-unlock-authority"),
        fx.projection("main"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("flagship-boot-mldsa.key"),
        gohex::encode(&fx.mldsa_seed),
    )
    .unwrap();
    let run = dir.0.join("run");
    let never = || -> Result<u64, String> { panic!("no hint, no TPM read") };
    std::fs::write(
        dir.0.join("flagship-unlock-authority.floor"),
        format!("{}\n", fx.floor),
    )
    .unwrap();
    let b = flagship_boot::unlock::read_boot_v3(&dir.0, true, &run, &never).unwrap();
    assert_eq!(
        (b.proj.unlock_mode.as_str(), b.tpm_floor),
        ("lease", TpmFloor::None)
    );

    std::fs::write(dir.0.join("flagship-unlock-authority.tpm"), "{}").unwrap();
    let low = || -> Result<u64, String> { Ok(3) };
    let b = flagship_boot::unlock::read_boot_v3(&dir.0, true, &run, &low).unwrap();
    assert_eq!((b.tpm_floor, b.floor), (TpmFloor::Read(3), fx.floor));
    let high = || -> Result<u64, String> { Ok(fx.floor + 1) };
    let e = flagship_boot::unlock::read_boot_v3(&dir.0, true, &run, &high).unwrap_err();
    assert!(e.contains("not usable"), "{e}");
    let broken = || -> Result<u64, String> { Err("no TPM".into()) };
    let b = flagship_boot::unlock::read_boot_v3(&dir.0, true, &run, &broken).unwrap();
    assert_eq!(b.tpm_floor, TpmFloor::Unreadable);

    std::fs::write(dir.0.join("flagship-unlock-authority.floor"), "x\n").unwrap();
    assert!(flagship_boot::unlock::read_boot_v3(&dir.0, true, &run, &low).is_err());
}
