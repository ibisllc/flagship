//! `flagship-boot unlock`: the whole early-boot unlock of the initramfs
//! premount (packages/boot-chain/src/unlockPremount.ts: the lease, the
//! relay, the two-tier dispatch, the one-shot lock) plus the cryptsetup
//! hand-off in one process, so no secret crosses argv, the environment or a
//! file. It reads the same `/boot` files the premount reads.
//!
//! ```text
//! flagship-boot unlock --handoff cryptsetup --device DEV --name NAME [options]
//! flagship-boot unlock --handoff stdout [options] | cryptsetup luksOpen --key-file - DEV NAME
//!
//!   --boot-dir DIR            the initrd's /boot (server-domain, flagship-boot-key.pem,
//!                             flagship-boot-host, flagship-boot-unlock-mode,
//!                             flagship-boot-allowed-hosts, flagship-debug-mode)
//!   --live-boot DIR           the mounted boot partition: the unlock authority, its floors,
//!                             the v3 keys and the lease use counts are read there (each
//!                             file falls back to DIR); without it no lease is opened
//!   --run-dir DIR             the live request, on tmpfs (default /run/flagship-boot)
//!   --lock-once-marker PATH   presence forces approve (default LIVE or DIR/flagship-lock-once);
//!                             the caller removes it after a successful mount
//!   --boot-host URL           instead of DIR/flagship-boot-host; https on an approved host
//!   --mode auto|approve       instead of DIR/flagship-boot-unlock-mode (anything else
//!                             in the file, or no file, means approve)
//!   --allow-host HOST         approve another worker host (repeatable); built in:
//!                             boot.flagshipserver.com, boot.gym.flagshipserver.com
//!   --ca-bundle PEM           trust these roots instead of the built-in Mozilla set
//!   --http-timeout-secs N     per exchange (30, curl --max-time)
//!   --relay-window-secs N     FLAGSHIP_RELAY_WINDOW_SECS, else 604800 (1..604800)
//!   --heartbeat-secs N        FLAGSHIP_RELAY_HEARTBEAT_SECS, else 120 (10..600)
//!   --request-lifetime-secs N FLAGSHIP_RELAY_REQUEST_SECS, else 21600 (2..21600)
//!   --console PATH            'manual' fallback reads PATH, only on a debug burn
//!                             (DIR/flagship-debug-mode exists)
//!   --cryptsetup PATH         cryptsetup binary (default: cryptsetup on PATH)
//!   --allow-loopback-http     tests only
//! ```
//!
//! Overrides outside a range are clamped to it; an environment value that is
//! not a number is ignored, as in the premount.
//!
//! Exit 0 when the volume is open (or the key was written), 1 when no key
//! could be obtained, [`EXIT_RESTART`] (75) when the relay window ended with
//! no reply (the caller restarts the box, which asks again), cryptsetup's own
//! code when it refuses, 64 on bad usage.

pub mod flow;
pub mod handoff;
pub mod policy;
pub mod system;
pub mod transport;

use crate::identity::BoxIdentity;
use flow::{BootV3, Custody, Mode, OsRandom, RelayTiming, TpmFloor, Unlocker};
use handoff::Handoff;
use policy::{Endpoint, EndpointPolicy};
use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Exit code for a usage error (sysexits `EX_USAGE`; cryptsetup uses 1 to 5).
pub const EXIT_USAGE: i32 = 64;
/// Exit code when the relay window ended with no reply (sysexits
/// `EX_TEMPFAIL`): restart and ask again.
pub const EXIT_RESTART: i32 = 75;

/// Parsed `unlock` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The initrd's `/boot` directory.
    pub boot_dir: PathBuf,
    /// The mounted boot partition.
    pub live_boot: Option<PathBuf>,
    /// The live request's directory.
    pub run_dir: PathBuf,
    /// One-shot lock marker.
    pub lock_once_marker: Option<PathBuf>,
    /// Worker origin override.
    pub boot_host: Option<String>,
    /// Mode override.
    pub mode: Option<Mode>,
    /// Extra approved hosts.
    pub allow_hosts: Vec<String>,
    /// PEM roots.
    pub ca_bundle: Option<PathBuf>,
    /// Per-exchange timeout.
    pub http_timeout_secs: u64,
    /// Relay window override.
    pub relay_window_secs: Option<u64>,
    /// Heartbeat override.
    pub heartbeat_secs: Option<u64>,
    /// Request lifetime override.
    pub request_lifetime_secs: Option<u64>,
    /// Console fallback source.
    pub console: Option<PathBuf>,
    /// Where the key goes.
    pub handoff: Handoff,
    /// Tests only.
    pub allow_loopback_http: bool,
}

fn utf8(flag: &str, v: &[u8]) -> Result<String, String> {
    String::from_utf8(v.to_vec()).map_err(|_| format!("{flag} must be UTF-8"))
}

fn number(flag: &str, v: &str) -> Result<u64, String> {
    v.parse::<u64>()
        .map_err(|_| format!("{flag} must be a whole number of seconds, got {v:?}"))
}

/// Parse `unlock`'s arguments (`--flag value` or `--flag=value`).
pub fn parse_options(args: &[Vec<u8>]) -> Result<Options, String> {
    let mut boot_dir = PathBuf::from("/boot");
    let mut o = Options {
        boot_dir: boot_dir.clone(),
        live_boot: None,
        run_dir: PathBuf::from("/run/flagship-boot"),
        lock_once_marker: None,
        boot_host: None,
        mode: None,
        allow_hosts: Vec::new(),
        ca_bundle: None,
        http_timeout_secs: 30,
        relay_window_secs: None,
        heartbeat_secs: None,
        request_lifetime_secs: None,
        console: None,
        handoff: Handoff::Stdout,
        allow_loopback_http: false,
    };
    let mut handoff: Option<String> = None;
    let mut cryptsetup = PathBuf::from("cryptsetup");
    let mut device: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.iter().position(|&b| b == b'=') {
            Some(p) => (
                arg.get(..p).unwrap_or_default(),
                arg.get(p.saturating_add(1)..),
            ),
            None => (arg.as_slice(), None),
        };
        let flag = String::from_utf8_lossy(flag).into_owned();
        if flag == "--allow-loopback-http" {
            o.allow_loopback_http = true;
            continue;
        }
        let value: &[u8] = match inline {
            Some(v) => v,
            None => it
                .next()
                .map(Vec::as_slice)
                .ok_or_else(|| format!("{flag} needs a value"))?,
        };
        let path = || PathBuf::from(OsStr::from_bytes(value));
        match flag.as_str() {
            "--boot-dir" => boot_dir = path(),
            "--lock-once-marker" => o.lock_once_marker = Some(path()),
            "--boot-host" => o.boot_host = Some(utf8(&flag, value)?),
            "--mode" => {
                o.mode = Some(match utf8(&flag, value)?.as_str() {
                    "auto" => Mode::Auto,
                    "approve" => Mode::Approve,
                    v => return Err(format!("--mode must be auto or approve, got {v:?}")),
                })
            }
            "--live-boot" => o.live_boot = Some(path()),
            "--run-dir" => o.run_dir = path(),
            "--allow-host" => o.allow_hosts.push(utf8(&flag, value)?.to_ascii_lowercase()),
            "--ca-bundle" => o.ca_bundle = Some(path()),
            "--http-timeout-secs" => o.http_timeout_secs = number(&flag, &utf8(&flag, value)?)?,
            "--relay-window-secs" => {
                o.relay_window_secs = Some(number(&flag, &utf8(&flag, value)?)?)
            }
            "--heartbeat-secs" => o.heartbeat_secs = Some(number(&flag, &utf8(&flag, value)?)?),
            "--request-lifetime-secs" => {
                o.request_lifetime_secs = Some(number(&flag, &utf8(&flag, value)?)?)
            }
            "--console" => o.console = Some(path()),
            "--handoff" => handoff = Some(utf8(&flag, value)?),
            "--cryptsetup" => cryptsetup = path(),
            "--device" => device = Some(path()),
            "--name" => name = Some(utf8(&flag, value)?),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    o.boot_dir = boot_dir;
    if o.http_timeout_secs == 0 {
        return Err("--http-timeout-secs must be at least 1".into());
    }
    o.handoff = match handoff.as_deref() {
        Some("stdout") => Handoff::Stdout,
        Some("cryptsetup") => {
            let device = device.ok_or("--handoff cryptsetup needs --device")?;
            let name = name.ok_or("--handoff cryptsetup needs --name")?;
            if name.is_empty() || name.contains(['/', '\0']) {
                return Err("--name must be a mapper name".into());
            }
            Handoff::Cryptsetup {
                program: cryptsetup,
                device,
                name,
            }
        }
        Some(v) => return Err(format!("--handoff must be cryptsetup or stdout, got {v:?}")),
        None => return Err("--handoff cryptsetup|stdout is required".into()),
    };
    Ok(o)
}

/// `$(cat FILE)`: the bytes with every trailing newline removed.
fn cat(path: &Path) -> Option<Vec<u8>> {
    let mut b = std::fs::read(path).ok()?;
    while b.last() == Some(&b'\n') {
        b.pop();
    }
    Some(b)
}

/// The premount's `bounded`: a value that is not a whole number is ignored.
fn env_secs(name: &str) -> Option<u64> {
    let v = std::env::var(name).ok()?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(v.parse::<u64>().unwrap_or(u64::MAX))
}

/// A decimal file (epoch ms or a counter): at most 16 digits, one optional trailing newline.
fn read_decimal(path: &Path) -> std::io::Result<u64> {
    let raw = std::fs::read(path)?;
    let t = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a decimal");
    if t.is_empty() || t.len() > 16 || !t.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    std::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)
}

/// `/boot/flagship-time-floor`: the daemon's last authenticated time (epoch ms). Anything else is
/// ignored: the floor only ever makes the clock read later.
pub fn read_time_floor(path: &Path) -> Option<u64> {
    read_decimal(path).ok()
}

/// A hex file of exactly `n` bytes (one optional trailing newline).
fn read_hex(path: &Path, n: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let raw = zeroize::Zeroizing::new(
        std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?,
    );
    let t = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let b = zeroize::Zeroizing::new(
        crate::gohex::decode(t).map_err(|_| format!("{} is not hex", path.display()))?,
    );
    if b.len() != n {
        return Err(format!("{} must hold {n} bytes", path.display()));
    }
    Ok(b)
}

/// `K_boot` and the lease key from `/boot`: the TPM-sealed object when its directory exists,
/// else the software custody file.
#[derive(Debug, Clone)]
pub struct BootCustody {
    /// Where the `/boot` files are.
    pub dir: PathBuf,
}

impl Custody for BootCustody {
    fn k_boot(&self, gen_: u64) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let tpm = self.dir.join(format!("flagship-boot-share.tpm/{gen_}"));
        if tpm.is_dir() {
            let k = crate::tpm::unseal_hex(&tpm)?;
            if k.len() != crate::v3::BOOT_SECRET_LEN {
                return Err("the TPM's K_boot is not 64 bytes".into());
            }
            return Ok(k);
        }
        crate::v3::read_boot_share(&self.dir.join("flagship-boot-share.key"), gen_)
            .map_err(|e| e.to_string())
    }

    fn lease_seed(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
        let tpm = self.dir.join("flagship-lease-kem.tpm");
        if tpm.is_dir() {
            return crate::tpm::unseal_seed(&tpm);
        }
        let b = read_hex(&self.dir.join("flagship-lease-kem.key"), 32)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(zeroize::Zeroizing::new)
            .map_err(|_| "the lease key is not 32 bytes".to_owned())
    }
}

/// What the run resolved from the options and `/boot`.
#[derive(Debug)]
pub struct Plan {
    /// The box FQDN.
    pub server_domain: String,
    /// The boot key.
    pub identity: BoxIdentity,
    /// Whether this is a debug burn (the console fallback is allowed).
    pub debug_burn: bool,
    /// The worker.
    pub endpoint: Endpoint,
    /// The effective mode.
    pub mode: Mode,
    /// Relay timing.
    pub timing: RelayTiming,
    /// Notes for the log (warnings, the mode line).
    pub notes: Vec<String>,
    /// The persisted time floor (`flagship-time-floor`), epoch ms; 0 when there is none.
    pub time_floor_ms: u64,
    /// The verified unlock authority and the v3 keys.
    pub boot: BootV3,
}

/// The unlock authority and v3 keys on `dir` (the helper's `/boot`). `tpm_floor` reads the TPM
/// counter; it is asked only when `/boot` has the counter's hint.
///
/// # Errors
/// A message when a file is missing or the projection does not verify.
pub fn read_boot_v3(
    dir: &Path,
    live: bool,
    run_dir: &Path,
    tpm_floor: &dyn Fn() -> Result<u64, String>,
) -> Result<BootV3, String> {
    let tpm_floor = if dir.join("flagship-unlock-authority.tpm").exists() {
        match tpm_floor() {
            Ok(f) => TpmFloor::Read(f),
            Err(_) => TpmFloor::Unreadable,
        }
    } else {
        TpmFloor::None
    };
    let mut floor = match read_decimal(&dir.join("flagship-unlock-authority.floor")) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => return Err("the projection floor is unreadable".into()),
    };
    if let TpmFloor::Read(t) = tpm_floor {
        floor = floor.max(t);
    }
    let stk_pub = read_hex(&dir.join("flagship-stk-hybrid.pub"), 1984)?.to_vec();
    let path = dir.join("flagship-unlock-authority");
    let projection =
        std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let proj = crate::v3::verify_projection(&projection, &stk_pub, floor)
        .map_err(|e| format!("the unlock projection on /boot is not usable: {e}"))?;
    let ml = read_hex(&dir.join("flagship-boot-mldsa.key"), 32)?;
    let mldsa_seed = zeroize::Zeroizing::new(
        <[u8; 32]>::try_from(ml.as_slice()).map_err(|_| "the ML-DSA seed is not 32 bytes")?,
    );
    Ok(BootV3 {
        boot_dir: dir.to_path_buf(),
        live,
        run_dir: run_dir.to_path_buf(),
        mldsa_seed,
        stk_pub,
        projection,
        floor,
        proj,
        tpm_floor,
    })
}

/// Resolve the boot facts the premount reads. `tpm_floor` reads the TPM counter.
///
/// # Errors
/// A message for the log.
pub fn plan(o: &Options, tpm_floor: &dyn Fn() -> Result<u64, String>) -> Result<Plan, String> {
    let dir = &o.boot_dir;
    let mut notes = Vec::new();
    let domain = cat(&dir.join("server-domain")).ok_or("cannot read server-domain")?;
    let server_domain = String::from_utf8(domain).map_err(|_| "server-domain is not UTF-8")?;
    crate::canonical::check_server_domain(&server_domain).map_err(|e| e.to_string())?;

    let pem_path = dir.join("flagship-boot-key.pem");
    let pem = zeroize::Zeroizing::new(
        std::fs::read(&pem_path).map_err(|_| format!("missing {}", pem_path.display()))?,
    );
    let identity = BoxIdentity::from_pkcs8_pem(&pem).map_err(|e| e.to_string())?;

    let host = match &o.boot_host {
        Some(h) => h.clone(),
        None => cat(&dir.join("flagship-boot-host"))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default(),
    };
    let host = host.strip_suffix('/').unwrap_or(&host).to_owned();
    let mut pol = EndpointPolicy {
        allow_loopback_http: o.allow_loopback_http,
        ..EndpointPolicy::default()
    };
    pol.allowed_hosts.extend(o.allow_hosts.iter().cloned());
    if let Some(list) = cat(&dir.join("flagship-boot-allowed-hosts")) {
        let list = String::from_utf8_lossy(&list).into_owned();
        pol.allowed_hosts.extend(
            list.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_ascii_lowercase),
        );
    }
    let endpoint = pol.resolve(&host).map_err(|e| e.to_string())?;

    // Anything but exactly "auto" asks the phone: a damaged file must never
    // let an approve-only box unlock itself.
    let baseline = match o.mode {
        Some(m) => m,
        None => match cat(&dir.join("flagship-boot-unlock-mode")).as_deref() {
            Some(b"auto") => Mode::Auto,
            Some(b"approve") => Mode::Approve,
            _ => {
                notes.push(
                    "boot-unlock mode file unreadable or unknown; asking the phone".to_owned(),
                );
                Mode::Approve
            }
        },
    };
    let marker = o.lock_once_marker.clone().unwrap_or_else(|| {
        o.live_boot
            .as_deref()
            .unwrap_or(dir)
            .join("flagship-lock-once")
    });
    let lock_once = marker.is_file();
    let mode = if lock_once { Mode::Approve } else { baseline };
    if lock_once {
        notes.push("one-shot lock marker present; asking the phone for THIS boot".into());
    }
    let label = |m: Mode| {
        if m == Mode::Approve {
            "approve"
        } else {
            "auto"
        }
    };
    notes.push(format!(
        "boot-unlock mode = {} (baseline={}, lock-once={})",
        label(mode),
        label(baseline),
        if lock_once { "yes" } else { "no" }
    ));

    // The helper's /boot: the live partition, so the projection is the newest the daemon wrote
    // and a lease's use is counted there, durably.
    let (helper_boot, live) = match &o.live_boot {
        Some(l) => (l.as_path(), true),
        None => (dir.as_path(), false),
    };
    let boot = read_boot_v3(helper_boot, live, &o.run_dir, tpm_floor)?;
    notes.push(format!(
        "unlock projection version {} generation {} mode {} (TPM counter: {})",
        boot.proj.version,
        boot.proj.share_gen,
        boot.proj.unlock_mode,
        match boot.tpm_floor {
            TpmFloor::None => "none",
            TpmFloor::Read(_) => "read",
            TpmFloor::Unreadable => "unreadable",
        }
    ));

    let defaults = RelayTiming::default();
    let timing = RelayTiming {
        window_secs: o
            .relay_window_secs
            .or_else(|| env_secs("FLAGSHIP_RELAY_WINDOW_SECS"))
            .unwrap_or(defaults.window_secs),
        heartbeat_secs: o
            .heartbeat_secs
            .or_else(|| env_secs("FLAGSHIP_RELAY_HEARTBEAT_SECS"))
            .unwrap_or(defaults.heartbeat_secs),
        request_lifetime_secs: o
            .request_lifetime_secs
            .or_else(|| env_secs("FLAGSHIP_RELAY_REQUEST_SECS"))
            .unwrap_or(defaults.request_lifetime_secs),
    }
    .clamped();
    Ok(Plan {
        server_domain,
        identity,
        debug_burn: dir.join("flagship-debug-mode").is_file(),
        endpoint,
        mode,
        timing,
        notes,
        time_floor_ms: read_time_floor(&helper_boot.join("flagship-time-floor"))
            .unwrap_or(0)
            .max(read_time_floor(&dir.join("flagship-time-floor")).unwrap_or(0)),
        boot,
    })
}

/// `flagship-boot unlock ...`: returns the exit code.
pub fn main(args: &[Vec<u8>], log: &mut dyn Write) -> i32 {
    let o = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(log, "flagship-boot unlock: {e}");
            return EXIT_USAGE;
        }
    };
    let p = match plan(&o, &crate::tpm::read_counter_floor) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(log, "flagship: {e}");
            return 1;
        }
    };
    for n in &p.notes {
        let _ = writeln!(log, "flagship: {n}");
    }
    let ca = match &o.ca_bundle {
        Some(path) => match std::fs::read(path) {
            Ok(b) => Some(b),
            Err(e) => {
                let _ = writeln!(log, "flagship: cannot read {}: {e}", path.display());
                return 1;
            }
        },
        None => None,
    };
    let transport = match transport::UreqTransport::new(
        Duration::from_secs(o.http_timeout_secs),
        ca.as_deref(),
        o.allow_loopback_http,
    ) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(log, "flagship: {e}");
            return 1;
        }
    };
    let console = match &o.console {
        Some(c) if !p.debug_burn => {
            let _ = writeln!(
                log,
                "flagship: ignoring --console {} (not a debug burn)",
                c.display()
            );
            None
        }
        other => other.clone(),
    };
    let ca_time = flow::signed_time(
        &transport,
        &p.endpoint,
        &OsRandom,
        &p.boot.boot_dir,
        &flow::TimePins::baked(),
        log,
    );
    let clock = match &console {
        Some(c) => system::SystemClock::with_console(c),
        None => system::SystemClock::new(),
    }
    .with_floor(p.time_floor_ms)
    .with_ca_time(ca_time);
    let custody = BootCustody {
        dir: p.boot.boot_dir.clone(),
    };
    let mut unlocker = Unlocker {
        server_domain: &p.server_domain,
        identity: &p.identity,
        boot: &p.boot,
        custody: &custody,
        endpoint: &p.endpoint,
        transport: &transport,
        clock: &clock,
        random: &OsRandom,
        timing: p.timing,
        console_hint: console.is_some(),
        log,
    };
    let key = match unlocker.unlock(p.mode) {
        Ok(k) => k,
        Err(flow::UnlockError::WindowElapsed(_)) => return EXIT_RESTART,
        Err(_) => return 1,
    };
    match handoff::hand_off(&key, &o.handoff) {
        Ok(()) => {
            let _ = writeln!(unlocker.log, "flagship: unlock key handed to cryptsetup");
            0
        }
        Err(e) => {
            let _ = writeln!(unlocker.log, "flagship: {}", e.message);
            e.code
        }
    }
}
