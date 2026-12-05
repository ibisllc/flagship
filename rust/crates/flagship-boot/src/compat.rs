//! The `flagship-unseal` command line of `installer/unseal-helper/main.go`, reproduced exactly (commands, flags,
//! stdin/stdout, exit codes 0 or 1, stderr text), so this binary can stand in at `/boot/flagship-unseal`: unlock v3
//! (`projection`, `request`, `expire`, `reply`, `lease`) over [`crate::v3`]. The Go helper's `ohttp-seal` and
//! `ohttp-open` are not built in.

use crate::goerr::{errno_text, path_error};
use crate::goflag::{self, FlagError, Kind, Spec};
use crate::gohex;
use crate::identity;
use crate::v3::{self, ReplyCheck, V3Error};
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The program name; it prefixes every error line.
pub const PROGRAM: &str = "flagship-unseal";

/// The Go helper's unlock flags, with its usage strings.
pub const SPECS: &[Spec] = &[
    Spec {
        name: "boot-dir",
        kind: Kind::Str,
        usage: "where the /boot files are (/boot when unset)",
    },
    Spec {
        name: "run-dir",
        kind: Kind::Str,
        usage: "the live request's directory, on tmpfs (/run/flagship-boot when unset)",
    },
    Spec {
        name: "nonce-hex",
        kind: Kind::Str,
        usage: "the live request's nonce (32 bytes hex)",
    },
    Spec {
        name: "now-ms",
        kind: Kind::Str,
        usage: "the clock, epoch ms (default: the system clock)",
    },
    Spec {
        name: "signed-time",
        kind: Kind::Str,
        usage: ".com's POST /api/time answer to --time-nonce, checked under /boot/flagship-ca-trust.json",
    },
    Spec {
        name: "time-nonce",
        kind: Kind::Str,
        usage: "the nonce the --signed-time answer must carry (32 bytes hex)",
    },
    Spec {
        name: "signed-time-uptime-ms",
        kind: Kind::Str,
        usage: "the uptime, ms, when the --signed-time answer arrived",
    },
    Spec {
        name: "tpm-floor",
        kind: Kind::Str,
        usage: "the projection floor the TPM counter holds (counter minus base)",
    },
    Spec {
        name: "k-boot-file",
        kind: Kind::Str,
        usage: "K_boot of the projection's generation, hex ('-' for stdin); default the software custody file",
    },
    Spec {
        name: "raw",
        kind: Kind::Bool,
        usage: "write P as raw bytes instead of hex",
    },
    Spec {
        name: "server-domain",
        kind: Kind::Str,
        usage: "this box's name (request)",
    },
    Spec {
        name: "response-json",
        kind: Kind::Str,
        usage: "the reply as .com returned it ('-' for stdin)",
    },
    Spec {
        name: "lease-json",
        kind: Kind::Str,
        usage: "the lease as .com returned it ('-' for stdin)",
    },
    Spec {
        name: "lease-kem-key",
        kind: Kind::Str,
        usage: "the lease key seed, hex ('-' for stdin); default /boot/flagship-lease-kem.key",
    },
];

const COMMANDS: [&str; 5] = ["projection", "request", "expire", "reply", "lease"];

fn path_of(b: &[u8]) -> PathBuf {
    PathBuf::from(std::ffi::OsStr::from_bytes(b))
}

fn stdout_err(e: &std::io::Error) -> String {
    format!("write /dev/stdout: {}", errno_text(e))
}

fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| path_error("open", path, &e))
}

/// Go's `readInput`: the file, or at most 1 MiB of stdin for `-`.
fn read_input(path: &[u8], stdin: &mut dyn Read) -> Result<Zeroizing<Vec<u8>>, String> {
    if path == b"-" {
        let mut buf = Zeroizing::new(Vec::new());
        stdin
            .take(1 << 20)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read /dev/stdin: {}", errno_text(&e)))?;
        return Ok(buf);
    }
    read_file(&path_of(path))
}

fn hex_bytes(b: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    gohex::decode(b).ok().map(Zeroizing::new)
}

/// Go's `readHexFile`: exactly `n` bytes as hex, one optional trailing newline.
fn read_hex_file(path: &Path, n: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let b = read_file(path)?;
    hex_bytes(b.strip_suffix(b"\n").unwrap_or(&b))
        .filter(|k| k.len() == n)
        .ok_or_else(|| format!("{} must hold {n} bytes as hex", path.display()))
}

fn seed32(b: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    <[u8; 32]>::try_from(b).ok().map(Zeroizing::new)
}

/// Go's `readDecimal`: decimal, at most 16 digits, one optional newline.
fn read_decimal(path: &Path) -> Result<u64, std::io::Error> {
    let b = std::fs::read(path)?;
    let t = b.strip_suffix(b"\n").unwrap_or(&b);
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a decimal");
    if t.is_empty() || t.len() > 16 || !t.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    core::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)
}

/// Go's `strconv.ParseUint(s, 10, 64)`.
fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

/// CLOCK_BOOTTIME through `/proc/uptime` ("12345.67 ..."), as the Go helper reads it.
fn uptime_ms() -> Option<u64> {
    let b = std::fs::read("/proc/uptime").ok()?;
    let first = b.split(u8::is_ascii_whitespace).next()?;
    let mut parts = first.splitn(2, |&c| c == b'.');
    let sec = parts.next()?;
    let frac = parts.next().unwrap_or_default();
    let mut ms = parse_u64(sec)?.checked_mul(1000)?;
    if !frac.is_empty() {
        let mut f = frac.to_vec();
        f.extend_from_slice(b"000");
        ms = ms.checked_add(parse_u64(f.get(..3)?)?)?;
    }
    Some(ms)
}

fn clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

#[allow(clippy::needless_pass_by_value)]
fn refusal(e: V3Error) -> String {
    e.to_string()
}

struct Common<'a> {
    v: &'a goflag::Values,
    boot_dir: PathBuf,
    run_dir: PathBuf,
}

impl Common<'_> {
    fn boot(&self, name: &str) -> PathBuf {
        self.boot_dir.join(name)
    }

    fn boot_now(&self) -> Result<u64, String> {
        let rtc = match self.v.str("now-ms") {
            b"" => clock_ms(),
            n => parse_u64(n).ok_or("--now-ms is not a number")?,
        };
        let ca = self.ca_time()?;
        let floor = read_decimal(&self.boot("flagship-time-floor")).unwrap_or(0);
        Ok(v3::boot_now(rtc, floor, ca))
    }

    /// The CA-signed time advanced by the uptime since it arrived; 0 (the clock raised to the floor) when the answer
    /// is missing or fails any check.
    fn ca_time(&self) -> Result<u64, String> {
        if self.v.str("signed-time").is_empty() {
            return Ok(0);
        }
        let nonce = self.v.str("time-nonce");
        if nonce.len() != 64
            || !nonce
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err("--time-nonce must be 32 bytes of lowercase hex".into());
        }
        let at = match self.v.str("signed-time-uptime-ms") {
            b"" => None,
            n => Some(parse_u64(n).ok_or("--signed-time-uptime-ms is not a number")?),
        };
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(self.v.str("signed-time")));
        let (Ok(wire), Ok(bundle)) = (
            std::fs::read(&path),
            std::fs::read(self.boot(flagship_crypto::ca_time::BOOT_CA_TRUST_FILE)),
        ) else {
            return Ok(0);
        };
        let (Ok(wire), Ok(bundle)) = (
            serde_json::from_slice::<serde_json::Value>(&wire),
            serde_json::from_slice::<serde_json::Value>(&bundle),
        ) else {
            return Ok(0);
        };
        let pin = flagship_crypto::ca_time::CaLeasePqPin::baked();
        let Ok(t) = flagship_crypto::ca_time::verify_signed_time(
            &wire,
            core::str::from_utf8(nonce).unwrap_or_default(),
            &flagship_crypto::ca_time::CaTrustBundle::from_value(&bundle),
            flagship_crypto::maintainer_ca::MAINTAINER_PINNED_MANDATE_HASH,
            &pin,
        ) else {
            return Ok(0);
        };
        Ok(match (at, uptime_ms()) {
            (Some(at), Some(up)) => t.saturating_add(up.saturating_sub(at)),
            _ => t,
        })
    }

    fn floor(&self) -> Result<u64, String> {
        let mut f = match read_decimal(&self.boot("flagship-unlock-authority.floor")) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(_) => return Err("the projection floor is unreadable".into()),
        };
        if !self.v.str("tpm-floor").is_empty() {
            let t = parse_u64(self.v.str("tpm-floor")).ok_or("--tpm-floor is not a number")?;
            f = f.max(t);
        }
        Ok(f)
    }

    fn k_boot(&self, gen_: u64, stdin: &mut dyn Read) -> Result<Zeroizing<Vec<u8>>, String> {
        match self.v.str("k-boot-file") {
            b"" => {
                v3::read_boot_share(&self.boot("flagship-boot-share.key"), gen_).map_err(refusal)
            }
            path => {
                let b = read_input(path, stdin)?;
                hex_bytes(gohex::trim_space(&b))
                    .filter(|k| k.len() == v3::BOOT_SECRET_LEN)
                    .ok_or_else(|| {
                        format!(
                            "--k-boot-file must hold {} bytes as hex",
                            v3::BOOT_SECRET_LEN
                        )
                    })
            }
        }
    }

    fn nonce(&self) -> String {
        String::from_utf8_lossy(self.v.str("nonce-hex")).into_owned()
    }

    fn emit(&self, stdout: &mut dyn Write, p: &[u8]) -> Result<(), String> {
        let written = if self.v.bool("raw") {
            stdout.write_all(p)
        } else {
            let mut line = Zeroizing::new(gohex::encode(p));
            line.push('\n');
            stdout.write_all(line.as_bytes())
        };
        written
            .and_then(|()| stdout.flush())
            .map_err(|e| stdout_err(&e))
    }
}

fn request(
    c: &Common<'_>,
    p: &v3::Projection,
    now: u64,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let v = c.v;
    if v.str("server-domain").is_empty() || v.str("nonce-hex").is_empty() {
        return Err("--server-domain and --nonce-hex are required".into());
    }
    let pem =
        read_file(&c.boot("flagship-boot-key.pem")).map_err(|e| format!("the boot key: {e}"))?;
    let ed = identity::seed_from_pkcs8_pem_go(&pem).map_err(|e| e.to_string())?;
    let ml = read_hex_file(&c.boot("flagship-boot-mldsa.key"), 32)
        .map_err(|e| format!("the boot key's ML-DSA seed: {e}"))?;
    let ml = seed32(&ml).ok_or("the boot key's ML-DSA seed is not 32 bytes")?;
    let mut reply = Zeroizing::new([0u8; 32]);
    getrandom::fill(reply.as_mut()).map_err(|e| format!("no randomness for the reply key: {e}"))?;
    let key = flagship_crypto::HybridSigningKey::from_seeds(&ed, &ml)
        .map_err(|_| "the boot key is not valid".to_owned())?;
    let pk = key.verifying_key().as_bytes();
    let reply_pub = flagship_crypto::seal::HybridSealSecretKey::from_seed(&reply)
        .map_err(|_| "the reply key is not valid".to_owned())?
        .public_key()
        .as_bytes()
        .to_vec();
    let r = v3::Request {
        server_domain: String::from_utf8_lossy(v.str("server-domain")).to_lowercase(),
        boot_pub_hex: gohex::encode(pk.get(..32).unwrap_or_default()),
        boot_key_id: v3::sig_key_id(pk),
        nonce: c.nonce().to_lowercase(),
        reply_kem_pub: gohex::encode(&reply_pub),
        issued_at: now,
        expires_at: now.saturating_add(v3::REQUEST_LIFETIME_MS),
        proj_version: p.version,
        proj_hash: p.state_hash.clone(),
        share_gen: p.share_gen,
    };
    let wire = v3::sign_request(&r, &ed, &ml, false).map_err(refusal)?;
    v3::write_live(&c.run_dir, &wire, &r.nonce, &reply).map_err(refusal)?;
    stdout
        .write_all(format!("{wire}\n").as_bytes())
        .map_err(|e| stdout_err(&e))
}

fn reply(
    c: &Common<'_>,
    p: &v3::Projection,
    files: (&[u8], &[u8], u64, u64),
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let (proj, stk, floor, now) = files;
    let v = c.v;
    if v.str("nonce-hex").is_empty() || v.str("response-json").is_empty() {
        return Err("--nonce-hex and --response-json are required".into());
    }
    let live = v3::read_live_request(&c.run_dir, &c.nonce().to_lowercase())
        .map_err(|e| format!("the live request: {e}"))?;
    let body = read_input(v.str("response-json"), stdin)?;
    let reply_pub = gohex::decode(live.reply_kem_pub.as_bytes()).unwrap_or_default();
    let checked = v3::check_reply(&ReplyCheck {
        reply: &body,
        projection: proj,
        stk_pub: stk,
        floor,
        boot_now: now,
        nonce: &live.nonce,
        boot_key_id: &live.boot_key_id,
        reply_kem_pub: &reply_pub,
    })
    .map_err(refusal)?;
    let k_boot = if checked.reply.kind == "unlock" {
        Some(c.k_boot(p.share_gen, stdin)?)
    } else {
        None
    };
    let seed = v3::claim(&c.run_dir, &live.nonce).map_err(refusal)?;
    let out = checked
        .open(&seed, k_boot.as_deref().map(Vec::as_slice))
        .map_err(refusal)?;
    c.emit(stdout, &out)
}

fn lease(
    c: &Common<'_>,
    p: &v3::Projection,
    files: (&[u8], &[u8], u64, u64),
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let (proj, stk, floor, now) = files;
    let v = c.v;
    if v.str("lease-json").is_empty() {
        return Err("--lease-json is required".into());
    }
    let body = read_input(v.str("lease-json"), stdin)?;
    let lk = match v.str("lease-kem-key") {
        b"" => c.boot("flagship-lease-kem.key").into_os_string().into_vec(),
        path => path.to_vec(),
    };
    let raw = read_input(&lk, stdin).map_err(|e| format!("the lease key: {e}"))?;
    let seed = hex_bytes(gohex::trim_space(&raw))
        .and_then(|k| seed32(&k))
        .ok_or("the lease key: must hold a 32-byte seed as hex")?;
    let k_boot = c.k_boot(p.share_gen, stdin)?;
    let mut store = v3::use_store(&c.boot_dir, now);
    let x = v3::LeaseInput {
        lease: &body,
        projection: proj,
        stk_pub: stk,
        floor,
        boot_now: now,
        lease_kem_seed: &seed,
        k_boot: &k_boot,
    };
    let (out, _) = v3::open_lease(&x, store.as_mut()).map_err(refusal)?;
    c.emit(stdout, &out)
}

fn run_unlock(
    cmd: &str,
    args: &[Vec<u8>],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    diag: &mut String,
) -> Result<(), String> {
    let v = goflag::parse(&format!("{PROGRAM} {cmd}"), SPECS, args, diag).map_err(|e| match e {
        FlagError::Help => "flag: help requested".to_owned(),
        FlagError::Failed(m) => m,
    })?;
    let dir = |name: &str, default: &str| match v.str(name) {
        b"" => PathBuf::from(default),
        path => path_of(path),
    };
    let c = Common {
        v: &v,
        boot_dir: dir("boot-dir", "/boot"),
        run_dir: dir("run-dir", "/run/flagship-boot"),
    };
    let stdin_users = [
        "k-boot-file",
        "response-json",
        "lease-json",
        "lease-kem-key",
    ]
    .iter()
    .filter(|f| v.str(f) == b"-")
    .count();
    if stdin_users > 1 {
        return Err("only one input may come from stdin".into());
    }
    let now = c.boot_now()?;
    if cmd == "expire" {
        let dead = v3::expire(&c.run_dir, &c.nonce(), now).map_err(refusal)?;
        let line = if dead { "expired\n" } else { "live\n" };
        return stdout
            .write_all(line.as_bytes())
            .map_err(|e| stdout_err(&e));
    }
    let stk = read_hex_file(&c.boot("flagship-stk-hybrid.pub"), 1984)
        .map_err(|e| format!("the STK hybrid key: {e}"))?;
    let proj = read_file(&c.boot("flagship-unlock-authority"))
        .map_err(|e| format!("the unlock projection: {e}"))?;
    let floor = c.floor()?;
    let p = v3::verify_projection(&proj, &stk, floor).map_err(refusal)?;
    let files = (proj.as_slice(), stk.as_slice(), floor, now);
    match cmd {
        "projection" => {
            let out = serde_json::json!({
                "shareGen": p.share_gen,
                "stateHash": p.state_hash,
                "unlockMode": p.unlock_mode,
                "version": p.version,
            });
            stdout
                .write_all(format!("{out}\n").as_bytes())
                .map_err(|e| stdout_err(&e))
        }
        "request" => request(&c, &p, now, stdout),
        "reply" => reply(&c, &p, files, stdin, stdout),
        _ => lease(&c, &p, files, stdin, stdout),
    }
}

fn run_inner(
    args: &[Vec<u8>],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    diag: &mut String,
) -> Result<(), String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(
            "give a command: projection, request, expire, reply, lease, ohttp-seal or ohttp-open"
                .into(),
        );
    };
    let cmd = String::from_utf8_lossy(first);
    if COMMANDS.contains(&cmd.as_ref()) {
        return run_unlock(&cmd, rest, stdin, stdout, diag);
    }
    if cmd == "ohttp-seal" || cmd == "ohttp-open" {
        return Err(format!("{cmd} is in the Go helper only"));
    }
    Err(format!("unknown command {}", goflag::go_quote(first)))
}

/// Runs the Go helper's `main`: returns the exit code; stderr gets exactly what the Go binary would print.
pub fn run(
    args: &[Vec<u8>],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut diag = String::new();
    let result = run_inner(args, stdin, stdout, &mut diag);
    let _ = stderr.write_all(diag.as_bytes());
    match result {
        Ok(()) => 0,
        Err(msg) => {
            let _ = writeln!(stderr, "{PROGRAM}: {msg}");
            1
        }
    }
}
