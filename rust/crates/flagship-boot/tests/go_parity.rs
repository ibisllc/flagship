//! Differential test against the Go helper itself: build installer/unseal-helper (unmodified) and run the same
//! argv, stdin and `/boot` + run-dir files through both binaries, comparing exit code, stdout, stderr and the files
//! left behind, byte for byte. Unlock v3 (pq-suites §30): every reply and lease case of
//! `test-vectors/boot-unlock-v3`, the claim and replay, request + expire, and the usage errors. Skipped when Go is
//! not installed, unless FLAGSHIP_REQUIRE_GO=1.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::print_stdout
)]

use base64ct::{Base64, Encoding};
use flagship_boot::{gohex, v3};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const VECTORS: &str =
    include_str!("../../../../packages/protocol/test-vectors/boot-unlock-v3/vectors.json");

fn find_go() -> Option<PathBuf> {
    [
        "go",
        "/opt/homebrew/bin/go",
        "/usr/local/go/bin/go",
        "/usr/local/bin/go",
        "/usr/bin/go",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|g| {
        Command::new(g)
            .arg("version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn build_go(dir: &Path) -> Option<PathBuf> {
    let Some(go) = find_go() else {
        assert!(
            std::env::var("FLAGSHIP_REQUIRE_GO").as_deref() != Ok("1"),
            "Go is required (FLAGSHIP_REQUIRE_GO=1)"
        );
        println!("go not found: skipping the Go differential test");
        return None;
    };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../installer/unseal-helper");
    let out = dir.join("flagship-unseal-go");
    let st = Command::new(go)
        .args(["build", "-mod=readonly", "-trimpath", "-o"])
        .arg(&out)
        .arg(".")
        .current_dir(src)
        .env("CGO_ENABLED", "0")
        .status()
        .unwrap();
    assert!(st.success(), "go build failed");
    Some(out)
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    files: Vec<(String, String)>,
}

/// Every file under `dir` (relative path, content), sorted; a claimed key's pid suffix is normalised.
fn snapshot(dir: &Path) -> Vec<(String, String)> {
    fn walk(base: &Path, d: &Path, out: &mut Vec<(String, String)>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                let rel = match rel.find(".claimed.") {
                    Some(i) => format!("{}.claimed.PID", &rel[..i]),
                    None => rel,
                };
                out.push((
                    rel,
                    String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn run(bin: &Path, args: &[&str], stdin: &[u8], cwd: &Path) -> Outcome {
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let o = child.wait_with_output().unwrap();
    Outcome {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        files: snapshot(cwd),
    }
}

fn put(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn seed(x: &Value) -> [u8; 32] {
    gohex::decode(x.as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The fixture box of the vectors under `<cwd>/boot`, as `cli_test.go` lays it out.
fn boot_dir(cwd: &Path, f: &Value, projection: &str, floor: u64) {
    let b = cwd.join("boot");
    put(
        &b,
        "flagship-unlock-authority",
        &f["projections"][projection].to_string(),
    );
    put(&b, "flagship-unlock-authority.floor", &format!("{floor}\n"));
    put(
        &b,
        "flagship-stk-hybrid.pub",
        &format!("{}\n", f["stkPub"].as_str().unwrap()),
    );
    put(
        &b,
        "flagship-boot-share.key",
        &format!(
            r#"{{"v":1,"shares":[{{"gen":1,"key":"{}"}}]}}"#,
            f["kBoot"].as_str().unwrap()
        ),
    );
    put(
        &b,
        "flagship-lease-kem.key",
        &format!("{}\n", f["leaseKemSeed"].as_str().unwrap()),
    );
    put(
        &b,
        "flagship-boot-mldsa.key",
        &format!("{}\n", f["bootSign"]["mldsaXi"].as_str().unwrap()),
    );
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend(seed(&f["bootSign"]["edSeed"]));
    put(
        &b,
        "flagship-boot-key.pem",
        &format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&der)
        ),
    );
}

fn request_of(v: &Value) -> v3::Request {
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    let n = |k: &str| v[k].as_u64().unwrap();
    v3::Request {
        server_domain: s("serverDomain"),
        boot_pub_hex: s("bootPubHex"),
        boot_key_id: s("bootKeyId"),
        nonce: s("nonce"),
        reply_kem_pub: s("replyKemPub"),
        issued_at: n("issuedAt"),
        expires_at: n("expiresAt"),
        proj_version: n("projVersion"),
        proj_hash: s("projHash"),
        share_gen: n("shareGen"),
    }
}

/// The fixture's live request under `<cwd>/run`.
fn live(cwd: &Path, f: &Value) {
    let b = &f["bootSign"];
    let wire = v3::sign_request(
        &request_of(&b["request"]),
        &seed(&b["edSeed"]),
        &seed(&b["mldsaXi"]),
        true,
    )
    .unwrap();
    v3::write_live(
        &cwd.join("run"),
        &wire,
        f["live"]["nonce"].as_str().unwrap(),
        &seed(&f["live"]["replyKemSeed"]),
    )
    .unwrap();
}

type Step<'a> = (&'a [&'a str], &'a [u8]);
type ErrorCase<'a> = (&'a str, &'a dyn Fn(&Path), &'a [&'a str], &'a [u8]);

struct Pair {
    go: PathBuf,
    rust: PathBuf,
    root: PathBuf,
    n: usize,
}

impl Pair {
    /// Two fresh, identical working directories (one per binary), set up by `setup`.
    fn dirs(&mut self, setup: &dyn Fn(&Path)) -> (PathBuf, PathBuf) {
        self.n += 1;
        let mk = |side: &str| {
            let d = self.root.join(format!("{}-{side}", self.n));
            std::fs::create_dir_all(&d).unwrap();
            setup(&d);
            d
        };
        (mk("go"), mk("rust"))
    }

    /// Runs `steps` in order on both sides, asserting every step agrees, and returns the last outcome.
    fn same(&mut self, name: &str, setup: &dyn Fn(&Path), steps: &[Step<'_>]) -> Outcome {
        let (gd, rd) = self.dirs(setup);
        let mut last = None;
        for (i, (args, stdin)) in steps.iter().enumerate() {
            let g = run(&self.go, args, stdin, &gd);
            let r = run(&self.rust, args, stdin, &rd);
            assert_eq!(r, g, "{name} step {i}: rust (left) vs go (right)");
            last = Some(r);
        }
        last.unwrap()
    }
}

fn refused(code: &str) -> String {
    format!("flagship-unseal: boot-unlock-v3: {code}\n")
}

fn check(name: &str, o: &Outcome, c: &Value) {
    let want = c["expect"].as_str().unwrap();
    if want == "ok" {
        let p = format!("{}\n", c["output"]["P"].as_str().unwrap());
        assert_eq!((o.code, o.stdout.as_str()), (Some(0), p.as_str()), "{name}");
    } else {
        assert_eq!(
            (o.code, o.stderr.as_str()),
            (Some(1), refused(want).as_str()),
            "{name}"
        );
    }
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
}

#[test]
fn the_rust_helper_matches_the_go_helper() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("go-parity-v3");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let Some(go) = build_go(&root) else { return };
    let mut p = Pair {
        go,
        rust: PathBuf::from(env!("CARGO_BIN_EXE_flagship-boot")),
        root,
        n: 0,
    };
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let f = &v["fixtures"];
    let nonce = f["live"]["nonce"].as_str().unwrap();

    // projection, the TPM floor, an unreadable floor file.
    let base = |d: &Path| boot_dir(d, f, "main", 7);
    let o = p.same(
        "projection",
        &base,
        &[(&["projection", "--boot-dir", "boot"], b"")],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert!(o.stdout.contains(r#""version":7"#), "{}", o.stdout);
    let o = p.same(
        "tpm-floor",
        &base,
        &[(
            &["projection", "--boot-dir", "boot", "--tpm-floor", "8"],
            b"",
        )],
    );
    assert_eq!(o.stderr, refused("unlock-below-floor"));
    let bad_floor = |d: &Path| {
        base(d);
        put(&d.join("boot"), "flagship-unlock-authority.floor", "seven");
    };
    let o = p.same(
        "bad-floor",
        &bad_floor,
        &[(&["projection", "--boot-dir", "boot"], b"")],
    );
    assert_eq!(o.code, Some(1));

    // Every reply case, through the live request; the replay case runs the good reply twice.
    for c in v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "reply")
    {
        let name = c["name"].as_str().unwrap();
        let i = &c["input"];
        let proj = i["projection"].as_str().unwrap().to_owned();
        let floor = i["floor"].as_u64().unwrap();
        let body = i["reply"].to_string();
        let setup = |d: &Path| {
            boot_dir(d, f, &proj, floor);
            live(d, f);
            put(d, "reply.json", &body);
        };
        let now = i["bootNow"].as_u64().unwrap().to_string();
        let args: &[&str] = &[
            "reply",
            "--boot-dir",
            "boot",
            "--run-dir",
            "run",
            "--nonce-hex",
            nonce,
            "--now-ms",
            &now,
            "--response-json",
            "reply.json",
        ];
        let once: Step<'_> = (args, b"");
        let steps = if i["consumed"].as_bool() == Some(true) {
            vec![once, once]
        } else {
            vec![once]
        };
        let o = p.same(name, &setup, &steps);
        check(name, &o, c);
        // A refused reply never spends the request; an opened one leaves only the used marker.
        let keyed = o
            .files
            .iter()
            .any(|(n, _)| n == &format!("run/{nonce}.key"));
        assert_eq!(
            keyed,
            o.code != Some(0) && c["expect"] != "replayed",
            "{name}: {:?}",
            o.files
        );
    }

    // The good reply through stdin.
    let ok = case(&v, "reply-unlock-ok");
    let body = ok["input"]["reply"].to_string();
    let with_live = |d: &Path| {
        base(d);
        live(d, f);
    };
    let args: &[&str] = &[
        "reply",
        "--boot-dir",
        "boot",
        "--run-dir",
        "run",
        "--nonce-hex",
        nonce,
        "--now-ms",
        "1790000000000",
        "--response-json",
        "-",
    ];
    let o = p.same("reply-stdin", &with_live, &[(args, body.as_bytes())]);
    check("reply-stdin", &o, ok);

    // Every lease case, from the use count it starts at; the count file afterwards must agree too.
    for c in v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "lease")
    {
        let name = c["name"].as_str().unwrap();
        let i = &c["input"];
        let proj = i["projection"].as_str().unwrap().to_owned();
        let floor = i["floor"].as_u64().unwrap();
        let (body, uses) = (i["lease"].to_string(), i["uses"].as_u64().unwrap());
        let id = i["lease"]["leaseId"].as_str().unwrap_or("x").to_owned();
        let setup = |d: &Path| {
            boot_dir(d, f, &proj, floor);
            if uses > 0 {
                put(
                    &d.join("boot"),
                    &format!("flagship-lease-uses/{id}"),
                    &format!("{uses}\n"),
                );
            }
            put(d, "lease.json", &body);
        };
        let now = i["bootNow"].as_u64().unwrap().to_string();
        let args: &[&str] = &[
            "lease",
            "--boot-dir",
            "boot",
            "--now-ms",
            &now,
            "--lease-json",
            "lease.json",
        ];
        let o = p.same(name, &setup, &[(args, b"")]);
        check(name, &o, c);
        if let Some(after) = c["output"]["usesAfter"].as_u64() {
            let path = format!("boot/flagship-lease-uses/{id}");
            let file = o.files.iter().find(|(n, _)| *n == path).unwrap();
            assert_eq!(file.1.trim(), after.to_string(), "{name}");
        }
    }

    // request (a fresh random reply key each run: compare all but the key and the signature), then expire.
    let other = "ab".repeat(32);
    let req = [
        "request",
        "--boot-dir",
        "boot",
        "--run-dir",
        "run",
        "--nonce-hex",
        &other,
        "--server-domain",
        "Home.Quiet-Harbour.flagship.services",
        "--now-ms",
        "1790000000000",
    ];
    let (gd, rd) = p.dirs(&base);
    let g = run(&p.go, &req, b"", &gd);
    let r = run(&p.rust, &req, b"", &rd);
    assert_eq!((r.code, &r.stderr), (g.code, &g.stderr), "request");
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    let strip = |s: &str| {
        let mut w: Value = serde_json::from_str(s).unwrap();
        let m = w.as_object_mut().unwrap();
        assert!(m.remove("replyKemPub").unwrap().is_string());
        assert!(m.remove("sig").unwrap().is_string());
        w
    };
    assert_eq!(strip(&r.stdout), strip(&g.stdout), "request wire");
    let names = |o: &Outcome| o.files.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(&r), names(&g));
    for (now, want) in [
        ("1790000000001", "live\n"),
        ("1790021600000", "expired\n"),
        ("1790021600001", "expired\n"),
    ] {
        let a = [
            "expire",
            "--boot-dir",
            "boot",
            "--run-dir",
            "run",
            "--nonce-hex",
            &other,
            "--now-ms",
            now,
        ];
        let g = run(&p.go, &a, b"", &gd);
        let r = run(&p.rust, &a, b"", &rd);
        assert_eq!(
            (r.code, &r.stdout, &r.stderr, names(&r)),
            (g.code, &g.stdout, &g.stderr, names(&g)),
            "expire {now}"
        );
        assert_eq!(r.stdout, want, "expire {now}: {}", r.stderr);
    }

    // Usage and input errors.
    let lease_body = case(&v, "lease-ok")["input"]["lease"].to_string();
    let with_files = |d: &Path| {
        base(d);
        put(d, "lease.json", &lease_body);
        put(d, "bad-kboot", "zz\n");
    };
    let empty = |_: &Path| {};
    let now = "1790000000000";
    let errors: &[ErrorCase<'_>] = &[
        ("no-command", &empty, &[], b""),
        ("unknown-command", &empty, &["frobnicate"], b""),
        ("old-v1-flags", &empty, &["--sealed-hex", "00"], b""),
        (
            "bad-now",
            &base,
            &["projection", "--boot-dir", "boot", "--now-ms", "soon"],
            b"",
        ),
        (
            "bad-time-nonce",
            &base,
            &[
                "projection",
                "--boot-dir",
                "boot",
                "--signed-time",
                "t.json",
                "--time-nonce",
                "zz",
            ],
            b"",
        ),
        (
            "bad-tpm-floor",
            &base,
            &["projection", "--boot-dir", "boot", "--tpm-floor", "x"],
            b"",
        ),
        (
            "two-stdin",
            &base,
            &[
                "lease",
                "--boot-dir",
                "boot",
                "--lease-json",
                "-",
                "--k-boot-file",
                "-",
            ],
            b"",
        ),
        (
            "no-boot-files",
            &empty,
            &["projection", "--boot-dir", "boot"],
            b"",
        ),
        (
            "request-flags",
            &base,
            &["request", "--boot-dir", "boot"],
            b"",
        ),
        ("reply-flags", &base, &["reply", "--boot-dir", "boot"], b""),
        (
            "reply-no-live",
            &base,
            &[
                "reply",
                "--boot-dir",
                "boot",
                "--run-dir",
                "run",
                "--nonce-hex",
                nonce,
                "--response-json",
                "-",
            ],
            b"{}",
        ),
        ("lease-flags", &base, &["lease", "--boot-dir", "boot"], b""),
        (
            "bad-k-boot",
            &with_files,
            &[
                "lease",
                "--boot-dir",
                "boot",
                "--now-ms",
                now,
                "--lease-json",
                "lease.json",
                "--k-boot-file",
                "bad-kboot",
            ],
            b"",
        ),
        (
            "bad-lease-key",
            &with_files,
            &[
                "lease",
                "--boot-dir",
                "boot",
                "--now-ms",
                now,
                "--lease-json",
                "lease.json",
                "--lease-kem-key",
                "bad-kboot",
            ],
            b"",
        ),
        (
            "unknown-flag",
            &base,
            &["projection", "--identity-priv-hex", "00"],
            b"",
        ),
        ("help", &base, &["projection", "-h"], b""),
        (
            "flag-needs-value",
            &base,
            &["projection", "--boot-dir"],
            b"",
        ),
    ];
    for (name, setup, args, stdin) in errors {
        let o = p.same(name, *setup, &[(args, stdin)]);
        assert_eq!(o.code, Some(1), "{name}: {o:?}");
    }
}
