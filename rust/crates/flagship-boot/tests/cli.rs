//! `flagship-boot unlock` end to end: the real binary, the real HTTP client (over loopback HTTP, the only plain-HTTP
//! case the policy allows), the `/boot` files the premount reads (the shared vectors' box) and the in-process
//! worker. The binary runs on the real clock, which is past the vectors' signers, so a reply or lease opening is
//! covered by `tests/flow.rs` (fake clock) and the hand-off by `unlock::handoff`'s own tests; here: the wiring,
//! the self-signed request POST, the gates, the exits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use base64ct::{Base64, Encoding};
use common::*;
use flagship_boot::gohex;
use flagship_boot::unlock::transport::{Method, Transport};
use std::cell::{Cell, RefCell};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

type Seen = mpsc::Receiver<(Method, String, bool)>;

/// Serve the in-process worker over loopback HTTP; `redirect` answers lease GETs and request POSTs with a 302
/// instead. Returns the port and a log of (method, path, had an Authorization header).
fn serve(lease: bool, redirect: Option<String>) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let fx = Fixture::new();
        let now = Rc::new(Cell::new(now_ms()));
        let mut w = Worker::new(&fx, now.clone());
        if lease {
            w.lease = Some((200, fx.body("lease-ok", "lease")));
        }
        let t = MockTransport(RefCell::new(w));
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            now.set(now_ms());
            if handle(stream, &t, redirect.as_deref(), &tx).is_err() {
                return;
            }
        }
    });
    (port, rx)
}

fn handle(
    mut s: TcpStream,
    t: &MockTransport,
    redirect: Option<&str>,
    tx: &mpsc::Sender<(Method, String, bool)>,
) -> std::io::Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = if parts.next() == Some("POST") {
        Method::Post
    } else {
        Method::Get
    };
    let path = parts.next().unwrap_or("/").to_owned();
    let (mut auth, mut len) = (None, 0usize);
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        if h == "\r\n" || h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').unwrap();
        match k.to_ascii_lowercase().as_str() {
            "authorization" => auth = Some(v.trim().to_owned()),
            "content-length" => len = v.trim().parse().unwrap(),
            _ => {}
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    let _ = tx.send((method, path.clone(), auth.is_some()));
    let (status, extra, body) = if let (Some(loc), true) = (
        redirect,
        path.starts_with("/api/boot/unlock/lease") || path == "/api/boot/unlock/request",
    ) {
        (302, format!("Location: {loc}\r\n"), Vec::new())
    } else {
        let body_s = String::from_utf8(body).unwrap();
        let resp = t.send(
            method,
            &format!("https://boot.flagshipserver.com{path}"),
            auth.as_deref(),
            (method == Method::Post).then_some(body_s.as_str()),
        );
        match resp {
            Ok(r) => (r.status, String::new(), r.body),
            Err(_) => return Ok(()),
        }
    };
    write!(
        s,
        "HTTP/1.1 {status} X\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    s.write_all(&body)
}

/// The initrd's `/boot` (and, with `live`, a mounted boot partition under `<dir>/live` holding the unlock files).
fn boot_dir(name: &str, port: u16, mode: &str, live: bool) -> PathBuf {
    let fx = Fixture::new();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&fx.ed_seed);
    std::fs::write(
        dir.join("flagship-boot-key.pem"),
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&der)
        ),
    )
    .unwrap();
    std::fs::write(dir.join("server-domain"), format!("{}\n", fx.domain)).unwrap();
    std::fs::write(
        dir.join("flagship-boot-host"),
        format!("http://127.0.0.1:{port}/\n"),
    )
    .unwrap();
    std::fs::write(dir.join("flagship-boot-unlock-mode"), format!("{mode}\n")).unwrap();
    let unlock_files = if live { dir.join("live") } else { dir.clone() };
    let _ = fx.boot(
        &unlock_files,
        "main",
        live,
        flagship_boot::unlock::flow::TpmFloor::None,
    );
    std::fs::write(
        unlock_files.join("flagship-stk-hybrid.pub"),
        format!("{}\n", gohex::encode(&fx.stk_pub)),
    )
    .unwrap();
    std::fs::write(
        unlock_files.join("flagship-unlock-authority"),
        fx.projection("main"),
    )
    .unwrap();
    std::fs::write(
        unlock_files.join("flagship-unlock-authority.floor"),
        format!("{}\n", fx.floor),
    )
    .unwrap();
    std::fs::write(
        unlock_files.join("flagship-boot-mldsa.key"),
        format!("{}\n", gohex::encode(&fx.mldsa_seed)),
    )
    .unwrap();
    dir
}

fn unlock(dir: &Path, extra: &[&str]) -> Output {
    let live = dir.join("live");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_flagship-boot"));
    cmd.arg("unlock")
        .arg("--boot-dir")
        .arg(dir)
        .arg("--run-dir")
        .arg(dir.join("run"))
        .arg("--allow-loopback-http");
    if live.is_dir() {
        cmd.arg("--live-boot").arg(&live);
    }
    cmd.args(extra).stdin(Stdio::null()).output().unwrap()
}

fn log_of(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn approve_posts_a_self_signed_request_and_polls_with_box_auth() {
    let (port, seen) = serve(false, None);
    let dir = boot_dir("approve", port, "approve", false);
    let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "2"]);
    let log = log_of(&out);
    assert_eq!(out.status.code(), Some(75), "{log}");
    assert!(
        log.contains("asked the phone to approve (request 1)"),
        "{log}"
    );
    assert!(log.contains("no phone reply within 2s"), "{log}");
    let calls: Vec<_> = seen.try_iter().collect();
    assert_eq!(
        calls[0],
        (Method::Post, "/api/boot/unlock/request".into(), false)
    );
    assert!(
        calls[1].1.starts_with("/api/boot/unlock/reply/"),
        "{calls:?}"
    );
    assert!(calls[1].2, "the poll carries box auth");
    assert!(
        calls
            .iter()
            .all(|c| !c.1.starts_with("/api/boot/unlock/lease"))
    );
    assert!(out.stdout.is_empty());
    let run: Vec<String> = std::fs::read_dir(dir.join("run"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(run.iter().any(|n| n.ends_with(".used")), "{run:?}");
    assert!(
        !run.iter().any(|n| n.ends_with(".key")),
        "the reply key is erased: {run:?}"
    );
}

#[test]
fn auto_reads_the_lease_only_from_the_live_partition() {
    let (port, seen) = serve(true, None);
    let dir = boot_dir("auto-no-live", port, "auto", false);
    let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "1"]);
    let log = log_of(&out);
    assert_eq!(out.status.code(), Some(75), "{log}");
    assert!(log.contains("cannot be counted"), "{log}");
    assert!(
        seen.try_iter()
            .all(|c| !c.1.starts_with("/api/boot/unlock/lease"))
    );

    let (port, seen) = serve(true, None);
    let dir = boot_dir("auto-live", port, "auto", true);
    let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "1"]);
    let log = log_of(&out);
    assert_eq!(out.status.code(), Some(75), "{log}");
    assert!(
        log.contains("unlock projection version 7 generation 1 mode lease (TPM counter: none)"),
        "{log}"
    );
    assert!(
        log.contains("lease refused or did not open the disk"),
        "{log}"
    );
    let calls: Vec<_> = seen.try_iter().collect();
    assert_eq!(calls[0].0, Method::Get);
    assert!(
        calls[0].1.starts_with("/api/boot/unlock/lease/") && calls[0].2,
        "{calls:?}"
    );
}

#[test]
fn a_lock_once_marker_on_the_live_partition_forces_the_relay() {
    let (port, seen) = serve(true, None);
    let dir = boot_dir("lock-once", port, "auto", true);
    std::fs::write(dir.join("live/flagship-lock-once"), "").unwrap();
    let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "1"]);
    let log = log_of(&out);
    assert!(log.contains("one-shot lock marker present"), "{log}");
    assert!(
        log.contains("boot-unlock mode = approve (baseline=auto, lock-once=yes)"),
        "{log}"
    );
    assert!(
        seen.try_iter()
            .all(|c| !c.1.starts_with("/api/boot/unlock/lease"))
    );
}

#[test]
fn redirects_are_never_followed() {
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let loc = format!(
        "http://127.0.0.1:{}/api/boot/unlock/lease/x",
        elsewhere.local_addr().unwrap().port()
    );
    let (port, _seen) = serve(true, Some(loc));
    let dir = boot_dir("redirect", port, "auto", true);
    let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "1"]);
    let log = log_of(&out);
    assert_eq!(out.status.code(), Some(75), "{log}");
    assert!(log.contains("no usable lease (HTTP 302"), "{log}");
    assert!(log.contains("unlock request refused (HTTP 302"), "{log}");
    assert!(
        elsewhere.accept().is_err(),
        "the redirect target was contacted"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn an_unusable_projection_fails_before_any_request() {
    let dir = boot_dir("no-projection", 9, "auto", false);
    std::fs::remove_file(dir.join("flagship-unlock-authority")).unwrap();
    let out = unlock(&dir, &["--handoff", "stdout"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        log_of(&out).contains("flagship-unlock-authority"),
        "{}",
        log_of(&out)
    );

    let dir = boot_dir("high-floor", 9, "auto", false);
    std::fs::write(dir.join("flagship-unlock-authority.floor"), "99\n").unwrap();
    let out = unlock(&dir, &["--handoff", "stdout"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        log_of(&out).contains("the unlock projection on /boot is not usable"),
        "{}",
        log_of(&out)
    );
}

#[test]
fn an_unapproved_or_plain_worker_is_refused_before_any_request() {
    let dir = boot_dir("unapproved", 9, "auto", false);
    for (host, why) in [
        ("https://boot.example.org", "not an approved endpoint"),
        ("http://boot.flagshipserver.com", "must use https"),
        (
            "https://boot.flagshipserver.com:8443",
            "must not name a port",
        ),
    ] {
        let out = unlock(&dir, &["--handoff", "stdout", "--boot-host", host]);
        assert_eq!(out.status.code(), Some(1), "{host}");
        assert!(log_of(&out).contains(why), "{host}");
    }
    std::fs::remove_file(dir.join("flagship-boot-host")).unwrap();
    let out = unlock(&dir, &["--handoff", "stdout"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(log_of(&out).contains("is not a URL"));
}

#[test]
fn an_unknown_or_missing_mode_file_asks_the_phone() {
    for (name, mode) in [("mode-unknown", Some("Auto")), ("mode-missing", None)] {
        let (port, seen) = serve(true, None);
        let dir = boot_dir(name, port, mode.unwrap_or("auto"), true);
        if mode.is_none() {
            std::fs::remove_file(dir.join("flagship-boot-unlock-mode")).unwrap();
        }
        let out = unlock(&dir, &["--handoff", "stdout", "--relay-window-secs", "1"]);
        let log = log_of(&out);
        assert_eq!(out.status.code(), Some(75), "{log}");
        assert!(
            log.contains("unreadable or unknown; asking the phone"),
            "{log}"
        );
        assert!(
            seen.try_iter()
                .all(|c| !c.1.starts_with("/api/boot/unlock/lease"))
        );
    }
}

#[test]
fn the_console_fallback_needs_a_debug_burn() {
    let (port, _) = serve(false, None);
    let dir = boot_dir("console", port, "approve", false);
    let console = dir.join("console");
    std::fs::write(&console, "manual\n").unwrap();
    let c = console.to_str().unwrap();
    let out = unlock(
        &dir,
        &[
            "--handoff",
            "stdout",
            "--console",
            c,
            "--relay-window-secs",
            "1",
        ],
    );
    assert_eq!(out.status.code(), Some(75));
    assert!(log_of(&out).contains("ignoring --console"));
    std::fs::write(dir.join("flagship-debug-mode"), "").unwrap();
    let out = unlock(&dir, &["--handoff", "stdout", "--console", c]);
    let log = log_of(&out);
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert!(log.contains("manual unlock selected"), "{log}");
}

#[test]
fn usage_errors_exit_64() {
    let dir = boot_dir("usage", 9, "auto", false);
    assert_eq!(unlock(&dir, &[]).status.code(), Some(64));
    assert_eq!(
        unlock(&dir, &["--handoff", "cryptsetup"]).status.code(),
        Some(64)
    );
    assert_eq!(
        unlock(&dir, &["--handoff", "stdout", "--bogus", "1"])
            .status
            .code(),
        Some(64)
    );
    assert_eq!(
        unlock(
            &dir,
            &["--handoff", "stdout", "--relay-window-secs", "soon"]
        )
        .status
        .code(),
        Some(64)
    );
    for removed in [&["--owner-key", "x"][..], &["--policy", "compat"]] {
        let mut a = vec!["--handoff", "stdout"];
        a.extend_from_slice(removed);
        assert_eq!(unlock(&dir, &a).status.code(), Some(64), "{removed:?}");
    }
    assert_eq!(
        unlock(&dir, &["--handoff", "stdout", "--mode", "maybe"])
            .status
            .code(),
        Some(64)
    );
}

#[test]
fn a_missing_boot_key_fails_without_network() {
    let dir = boot_dir("no-boot-key", 9, "auto", false);
    std::fs::remove_file(dir.join("flagship-boot-key.pem")).unwrap();
    let out = unlock(&dir, &["--handoff", "stdout"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(log_of(&out).contains("flagship-boot-key.pem"));
}
