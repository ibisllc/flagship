//! The unlock flow of the Debian initramfs premount
//! (packages/boot-chain/src/unlockPremount.ts), step for step, on unlock v3
//! (docs/architecture-v2/pq-suites.md §30):
//!
//! - `auto`: only when the projection's mode is `lease`, `/boot` is the live
//!   partition (a lease's use must be counted durably) and the TPM counter, if
//!   the box has one, was read: GET the lease, check it (§30.9: recipient,
//!   mode, issuer, generation, validity, uses), spend the use on `/boot`, then
//!   open it with the lease key and `K_boot`. Anything else asks the phone.
//! - `approve` (or a one-shot lock): relay only, never read a lease.
//! - relay: sign a v3 request bound to the projection (version, state hash,
//!   share generation; `expiresAt = issuedAt + 6 h`), keep its reply key in the
//!   run directory, POST it (it signs itself: no box-auth header), poll
//!   `GET /api/boot/response/<domain>/<nonce>` with a fresh box-auth header
//!   each time, back off 3, 6, 9, 12, 15 then 15 s, re-announce it every
//!   heartbeat. A reply is checked before the request is claimed (§30.5), so a
//!   refused reply leaves the request live. A request ends at its lifetime, a
//!   refused announce or a claimed reply that did not open; its reply key is
//!   then erased and its nonce stays spent, and a fresh request is signed. The
//!   whole wait ends after `window_secs` with [`UnlockError::WindowElapsed`].
//!
//! The recovered key is returned in a zeroizing buffer; it is never logged,
//! written to a file, or put in argv or the environment.

use super::policy::Endpoint;
use super::transport::{HttpResponse, Method, Transport};
use crate::canonical;
use crate::gohex;
use crate::identity::BoxIdentity;
use crate::v3::{self, FileUseStore, ReplyCheck};
use core::fmt;
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// The two-tier policy (docs/security-phone-as-unlock-endpoint.md §7a.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Lease first, then relay.
    Auto,
    /// Relay every boot; never read a lease.
    Approve,
}

/// How a timed wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// The time passed (or a non-`manual` console line cut it short).
    Elapsed,
    /// `manual` was typed on the console (the debug passphrase fallback).
    Manual,
}

/// Time and waiting, injectable for tests.
pub trait Clock {
    /// The box's time in epoch ms: the RTC raised to the time floor (`bootNow`, §30.3).
    fn now_ms(&self) -> u64;
    /// Wall-clock seconds (the relay's deadline and heartbeat arithmetic).
    fn now_secs(&self) -> u64;
    /// Wait `secs`, or less if the console interrupts.
    fn wait(&self, secs: u64) -> Wake;
}

/// Randomness for nonces and reply keys, injectable for tests.
pub trait Random {
    /// 32 fresh random bytes.
    fn nonce32(&self) -> Result<[u8; 32], String>;
}

/// The OS RNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl Random for OsRandom {
    fn nonce32(&self) -> Result<[u8; 32], String> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| e.to_string())?;
        Ok(b)
    }
}

/// The premount's longest wait for the phone (and the default).
pub const RELAY_MAX_SECS: u64 = 604_800;
/// The premount's longest life of one signed request (and the default): §30.4's 6 h.
pub const REQUEST_LIFETIME_MAX_SECS: u64 = 21_600;
/// How long to wait after a refused announce before asking again.
pub const REFUSED_RETRY_SECS: u64 = 30;

/// Relay timing: `FLAGSHIP_RELAY_WINDOW_SECS`, `FLAGSHIP_RELAY_HEARTBEAT_SECS`
/// and `FLAGSHIP_RELAY_REQUEST_SECS` in the premount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayTiming {
    /// Give up (and let the caller restart) after this many seconds.
    pub window_secs: u64,
    /// Re-announce the parked request this often.
    pub heartbeat_secs: u64,
    /// Sign a fresh request at least this often.
    pub request_lifetime_secs: u64,
}

impl Default for RelayTiming {
    fn default() -> Self {
        Self {
            window_secs: RELAY_MAX_SECS,
            heartbeat_secs: 120,
            request_lifetime_secs: REQUEST_LIFETIME_MAX_SECS,
        }
    }
}

impl RelayTiming {
    /// The premount's bounds: window 1..604800, heartbeat 10..600, request
    /// lifetime 2..21600.
    pub fn clamped(self) -> Self {
        Self {
            window_secs: self.window_secs.clamp(1, RELAY_MAX_SECS),
            heartbeat_secs: self.heartbeat_secs.clamp(10, 600),
            request_lifetime_secs: self
                .request_lifetime_secs
                .clamp(2, REQUEST_LIFETIME_MAX_SECS),
        }
    }
}

/// Why the box could not get its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockError {
    /// The request could not be signed or stored.
    Request(String),
    /// No randomness.
    Random(String),
    /// `manual` was typed on the console.
    ManualSelected,
    /// The relay window ended with no reply.
    WindowElapsed(u64),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(e) => write!(f, "cannot sign the unlock request: {e}"),
            Self::Random(e) => write!(f, "no randomness: {e}"),
            Self::ManualSelected => f.write_str("manual unlock selected"),
            Self::WindowElapsed(s) => write!(f, "no phone reply within {s}s"),
        }
    }
}

impl std::error::Error for UnlockError {}

/// The TPM counter's floor (§35.2), read before the flow starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmFloor {
    /// The box has no TPM counter (no `flagship-unlock-authority.tpm` hint).
    None,
    /// Counter minus base, both read from the TPM.
    Read(u64),
    /// The hint exists but the counter could not be read: no unattended unlock.
    Unreadable,
}

/// Where `K_boot` and the lease key come from: TPM custody or the software files on `/boot`.
pub trait Custody {
    /// `K_boot` of generation `gen_` (64 bytes).
    ///
    /// # Errors
    /// A message for the log.
    fn k_boot(&self, gen_: u64) -> Result<Zeroizing<Vec<u8>>, String>;
    /// The lease key's seed.
    ///
    /// # Errors
    /// A message for the log.
    fn lease_seed(&self) -> Result<Zeroizing<[u8; 32]>, String>;
}

/// The verified unlock authority on `/boot` and the box's v3 keys.
pub struct BootV3 {
    /// Where the `/boot` files were read: the live partition when `live`.
    pub boot_dir: PathBuf,
    /// `boot_dir` is the mounted boot partition, so a lease's use can be counted durably.
    pub live: bool,
    /// The live request's directory, on tmpfs.
    pub run_dir: PathBuf,
    /// The boot key's ML-DSA-65 seed (`flagship-boot-mldsa.key`).
    pub mldsa_seed: Zeroizing<[u8; 32]>,
    /// `flagship-stk-hybrid.pub`.
    pub stk_pub: Vec<u8>,
    /// `flagship-unlock-authority`, as on disk.
    pub projection: Vec<u8>,
    /// The projection floor: the file floor raised to the TPM's.
    pub floor: u64,
    /// The projection, verified under the STK hybrid key and the floor.
    pub proj: v3::Projection,
    /// The TPM counter.
    pub tpm_floor: TpmFloor,
}

impl fmt::Debug for BootV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootV3")
            .field("boot_dir", &self.boot_dir)
            .field("live", &self.live)
            .field("run_dir", &self.run_dir)
            .field("floor", &self.floor)
            .field("tpm_floor", &self.tpm_floor)
            .finish_non_exhaustive()
    }
}

/// Everything one boot's unlock needs.
pub struct Unlocker<'a> {
    /// The box FQDN (`/boot/server-domain`).
    pub server_domain: &'a str,
    /// The boot key (`/boot/flagship-boot-key.pem`): signs requests and the GETs' box-auth header.
    pub identity: &'a BoxIdentity,
    /// The unlock authority and the v3 keys.
    pub boot: &'a BootV3,
    /// `K_boot` and the lease key.
    pub custody: &'a dyn Custody,
    /// The approved worker origin.
    pub endpoint: &'a Endpoint,
    /// HTTP.
    pub transport: &'a dyn Transport,
    /// Time.
    pub clock: &'a dyn Clock,
    /// Nonces and reply keys.
    pub random: &'a dyn Random,
    /// Relay timing (clamped to the premount's bounds when used).
    pub timing: RelayTiming,
    /// Mentioned in the wait lines when the console fallback is on.
    pub console_hint: bool,
    /// Progress lines (stderr in the binary). Never receives secrets.
    pub log: &'a mut dyn Write,
}

impl fmt::Debug for Unlocker<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unlocker")
            .field("server_domain", &self.server_domain)
            .field("boot", &self.boot)
            .field("endpoint", &self.endpoint)
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

/// First 200 bytes of a body, printable only, for the shell's `head -c 200`.
fn snippet(body: &[u8]) -> String {
    body.iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            }
        })
        .collect()
}

/// How a 200 reply ended.
enum ReplyOutcome {
    Opened(Zeroizing<Vec<u8>>),
    /// Refused before the claim: the request stays live.
    StillOpen(String),
    /// The request was spent and did not yield the key.
    Spent(String),
}

/// A request that is live in the run directory.
struct Live {
    request: v3::Request,
    body: String,
}

impl Unlocker<'_> {
    fn line(&mut self, msg: &str) {
        let _ = writeln!(self.log, "flagship: {msg}");
    }

    fn random32(&self) -> Result<[u8; 32], UnlockError> {
        self.random.nonce32().map_err(UnlockError::Random)
    }

    fn get_signed(&self, path: &str) -> Result<Result<HttpResponse, String>, UnlockError> {
        let nonce = gohex::encode(&self.random32()?);
        let auth = canonical::box_auth_header(
            self.identity,
            self.server_domain,
            Method::Get.as_str(),
            path,
            &nonce,
            self.clock.now_ms(),
        )
        .map_err(|e| UnlockError::Request(e.to_string()))?;
        Ok(self
            .transport
            .send(Method::Get, &self.endpoint.url(path), Some(&auth), None))
    }

    /// Run the dispatch for `mode` and return the LUKS key bytes.
    pub fn unlock(&mut self, mode: Mode) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        if mode == Mode::Auto
            && let Some(key) = self.via_lease()?
        {
            return Ok(key);
        }
        self.via_relay()
    }

    /// `unlock_via_box_lease`: `Ok(None)` means "ask the phone".
    pub fn via_lease(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, UnlockError> {
        if self.boot.proj.unlock_mode != "lease" {
            self.line("the unlock projection does not allow unattended start-up; asking the phone");
            return Ok(None);
        }
        if !self.boot.live {
            self.line("the boot partition did not mount, so a lease's use cannot be counted; asking the phone");
            return Ok(None);
        }
        if self.boot.tpm_floor == TpmFloor::Unreadable {
            self.line("the TPM counter could not be read; asking the phone");
            return Ok(None);
        }
        let path = format!("/api/boot/lease/{}", self.server_domain);
        let resp = match self.get_signed(&path)? {
            Ok(r) => r,
            Err(e) => {
                self.line(&format!(
                    "no usable lease (HTTP 000: {e}); asking the phone"
                ));
                return Ok(None);
            }
        };
        if resp.status != 200 {
            self.line(&format!(
                "no usable lease (HTTP {}): {}; asking the phone",
                resp.status,
                snippet(&resp.body)
            ));
            return Ok(None);
        }
        let keys = self.custody.lease_seed().and_then(|seed| {
            self.custody
                .k_boot(self.boot.proj.share_gen)
                .map(|k| (seed, k))
        });
        let (seed, k_boot) = match keys {
            Ok(k) => k,
            Err(e) => {
                self.line(&format!(
                    "the lease cannot be opened here ({e}); asking the phone"
                ));
                return Ok(None);
            }
        };
        let mut store = FileUseStore {
            dir: self.boot.boot_dir.join("flagship-lease-uses"),
        };
        let input = v3::LeaseInput {
            lease: &resp.body,
            projection: &self.boot.projection,
            stk_pub: &self.boot.stk_pub,
            floor: self.boot.floor,
            boot_now: self.clock.now_ms(),
            lease_kem_seed: &seed,
            k_boot: &k_boot,
        };
        match v3::open_lease(&input, &mut store) {
            Ok((key, _)) => {
                self.line("unlocked from the unattended lease");
                Ok(Some(key))
            }
            Err(e) => {
                self.line(&format!("lease refused or did not open the disk: {e}"));
                Ok(None)
            }
        }
    }

    fn wait(&mut self, secs: u64) -> Result<(), UnlockError> {
        if self.clock.wait(secs) == Wake::Manual {
            self.line("manual unlock selected (debug burn)");
            return Err(UnlockError::ManualSelected);
        }
        Ok(())
    }

    /// Signs a fresh request and stores it (and its reply key) in the run directory.
    fn new_request(&self) -> Result<Live, UnlockError> {
        let nonce = gohex::encode(&self.random32()?);
        let reply_seed = Zeroizing::new(self.random32()?);
        let ed = self.identity.seed();
        let key = flagship_crypto::HybridSigningKey::from_seeds(&ed, &self.boot.mldsa_seed)
            .map_err(|_| UnlockError::Request("the boot key is not valid".into()))?;
        let pk = key.verifying_key().as_bytes();
        let reply_pub = flagship_crypto::seal::HybridSealSecretKey::from_seed(&reply_seed)
            .map_err(|_| UnlockError::Request("the reply key is not valid".into()))?
            .public_key()
            .as_bytes()
            .to_vec();
        let now = self.clock.now_ms();
        let p = &self.boot.proj;
        let request = v3::Request {
            server_domain: self.server_domain.to_owned(),
            boot_pub_hex: gohex::encode(pk.get(..32).unwrap_or_default()),
            boot_key_id: v3::sig_key_id(pk),
            nonce,
            reply_kem_pub: gohex::encode(&reply_pub),
            issued_at: now,
            expires_at: now.saturating_add(v3::REQUEST_LIFETIME_MS),
            proj_version: p.version,
            proj_hash: p.state_hash.clone(),
            share_gen: p.share_gen,
        };
        let wire = v3::sign_request(&request, &ed, &self.boot.mldsa_seed, false)
            .map_err(|e| UnlockError::Request(e.to_string()))?;
        v3::write_live(&self.boot.run_dir, &wire, &request.nonce, &reply_seed)
            .map_err(|e| UnlockError::Request(e.to_string()))?;
        Ok(Live {
            body: format!("{{\"request\":{wire}}}"),
            request,
        })
    }

    /// `abandon_request`: the reply key is erased and the nonce stays spent.
    fn abandon(&mut self, live: &Live) {
        let r = &live.request;
        if let Err(e) = v3::expire(&self.boot.run_dir, &r.nonce, r.expires_at) {
            let nonce = r.nonce.clone();
            self.line(&format!("could not retire request {nonce}: {e}"));
        }
    }

    /// §30.5: check, then claim, then open.
    fn take_reply(&self, live: &Live, body: &[u8]) -> ReplyOutcome {
        let r = &live.request;
        let reply_pub = gohex::decode(r.reply_kem_pub.as_bytes()).unwrap_or_default();
        let checked = match v3::check_reply(&ReplyCheck {
            reply: body,
            projection: &self.boot.projection,
            stk_pub: &self.boot.stk_pub,
            floor: self.boot.floor,
            boot_now: self.clock.now_ms(),
            nonce: &r.nonce,
            boot_key_id: &r.boot_key_id,
            reply_kem_pub: &reply_pub,
        }) {
            Ok(c) => c,
            Err(e) => return ReplyOutcome::StillOpen(e.to_string()),
        };
        let k_boot = if checked.reply.kind == "unlock" {
            match self.custody.k_boot(r.share_gen) {
                Ok(k) => Some(k),
                Err(e) => return ReplyOutcome::StillOpen(e),
            }
        } else {
            None
        };
        let seed = match v3::claim(&self.boot.run_dir, &r.nonce) {
            Ok(s) => s,
            Err(e) => return ReplyOutcome::Spent(e.to_string()),
        };
        match checked.open(&seed, k_boot.as_deref().map(Vec::as_slice)) {
            Ok(key) => ReplyOutcome::Opened(key),
            Err(e) => ReplyOutcome::Spent(e.to_string()),
        }
    }

    /// POST the request; `Some(why)` when it was not accepted.
    fn announce(&self, body: &str) -> Option<String> {
        let url = self.endpoint.url("/api/boot/request");
        match self.transport.send(Method::Post, &url, None, Some(body)) {
            Ok(r) if r.status == 200 => None,
            Ok(r) => Some(format!("HTTP {}: {}", r.status, snippet(&r.body))),
            Err(e) => Some(format!("HTTP 000: {e}")),
        }
    }

    /// `unlock_via_relay`.
    pub fn via_relay(&mut self) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        let timing = self.timing.clamped();
        let hint = if self.console_hint {
            " (type 'manual' then Enter to unlock by passphrase)"
        } else {
            ""
        };
        let deadline = self.clock.now_secs().saturating_add(timing.window_secs);
        let mut requests: u64 = 0;
        while self.clock.now_secs() < deadline {
            requests = requests.saturating_add(1);
            let live = self.new_request()?;
            let request_end = self
                .clock
                .now_secs()
                .saturating_add(timing.request_lifetime_secs)
                .min(deadline);
            if let Some(refusal) = self.announce(&live.body) {
                self.line(&format!("unlock request refused ({refusal})"));
                self.abandon(&live);
                let left = deadline.saturating_sub(self.clock.now_secs());
                self.wait(REFUSED_RETRY_SECS.min(left).max(1))?;
                continue;
            }
            self.line(&format!(
                "asked the phone to approve (request {requests}){hint}"
            ));

            let poll_path = format!(
                "/api/boot/response/{}/{}",
                self.server_domain, live.request.nonce
            );
            let mut last_announce = self.clock.now_secs();
            let mut attempt: u64 = 0;
            while self.clock.now_secs() < request_end {
                attempt = attempt.saturating_add(1);
                match self.get_signed(&poll_path)? {
                    Ok(r) if r.status == 200 => match self.take_reply(&live, &r.body) {
                        ReplyOutcome::Opened(key) => {
                            self.line(&format!(
                                "unlocked with the phone's reply (attempt {attempt})"
                            ));
                            return Ok(key);
                        }
                        ReplyOutcome::Spent(e) => {
                            self.line(&format!(
                                "the reply was used and did not open the disk: {e}; asking again"
                            ));
                            break;
                        }
                        ReplyOutcome::StillOpen(e) => {
                            self.line(&format!("a reply was refused, the request stays open: {e}"));
                        }
                    },
                    Ok(r) if r.status == 404 => {}
                    Ok(r) => self.line(&format!(
                        "reply poll HTTP {}: {}",
                        r.status,
                        snippet(&r.body)
                    )),
                    Err(e) => self.line(&format!("reply poll HTTP 000 ({e})")),
                }

                if self.clock.now_secs().saturating_sub(last_announce) >= timing.heartbeat_secs {
                    match self.announce(&live.body) {
                        None => self.line("heartbeat re-announced boot-request (TTL refreshed)"),
                        Some(r) => self.line(&format!("heartbeat re-announce failed ({r})")),
                    }
                    last_announce = self.clock.now_secs();
                }

                let backoff = if attempt < 6 {
                    attempt.saturating_mul(3)
                } else {
                    15
                };
                self.line(&format!(
                    "no phone reply yet (attempt {attempt}); waiting {backoff}{hint}"
                ));
                if let Err(e) = self.wait(backoff) {
                    self.abandon(&live);
                    return Err(e);
                }
            }
            self.abandon(&live);
        }
        let e = UnlockError::WindowElapsed(timing.window_secs);
        self.line(&e.to_string());
        Err(e)
    }
}

/// The pins the CA-signed time is checked under: the baked ones in production, a test's own in the flow tests.
#[derive(Clone, Debug)]
pub struct TimePins {
    pub mandate: String,
    pub ca_lease_pq: flagship_crypto::ca_time::CaLeasePqPin,
}

impl TimePins {
    /// The maintainer pin and CA lease PQ pin this build bakes.
    #[must_use]
    pub fn baked() -> Self {
        Self {
            mandate: flagship_crypto::maintainer_ca::MAINTAINER_PINNED_MANDATE_HASH.to_owned(),
            ca_lease_pq: flagship_crypto::ca_time::CaLeasePqPin::baked(),
        }
    }
}

/// `.com`'s CA-signed time (pq-suites.md §17, §30): `POST /api/time` with a fresh nonce, checked against the ca-track
/// snapshot on `/boot` (`flagship-ca-trust.json`) under the baked pins. `None` (logged) when there is no answer or it
/// does not verify: expiry checks then read the clock raised to the time floor, the stated weaker assumption.
pub fn signed_time(
    transport: &dyn Transport,
    endpoint: &Endpoint,
    random: &dyn Random,
    boot_dir: &std::path::Path,
    pins: &TimePins,
    log: &mut dyn Write,
) -> Option<u64> {
    let why = (|| -> Result<u64, String> {
        let trust = std::fs::read(boot_dir.join(flagship_crypto::ca_time::BOOT_CA_TRUST_FILE))
            .map_err(|e| format!("no ca-track snapshot on /boot: {e}"))?;
        let trust: serde_json::Value = serde_json::from_slice(&trust)
            .map_err(|_| "the ca-track snapshot is not JSON".to_owned())?;
        let nonce = gohex::encode(&random.nonce32()?);
        let body = format!("{{\"nonce\":\"{nonce}\"}}");
        let r = transport.send(Method::Post, &endpoint.url("/api/time"), None, Some(&body))?;
        if r.status != 200 {
            return Err(format!("HTTP {}", r.status));
        }
        let wire: serde_json::Value =
            serde_json::from_slice(&r.body).map_err(|_| "the answer is not JSON".to_owned())?;
        flagship_crypto::ca_time::verify_signed_time(
            &wire,
            &nonce,
            &flagship_crypto::ca_time::CaTrustBundle::from_value(&trust),
            &pins.mandate,
            &pins.ca_lease_pq,
        )
        .map_err(|code| format!("refused ({code})"))
    })();
    match why {
        Ok(t) => {
            let _ = writeln!(log, "boot-unlock-v3: CA-signed time {t}");
            Some(t)
        }
        Err(e) => {
            let _ = writeln!(
                log,
                "boot-unlock-v3: no CA-signed time ({e}); expiry is read on the clock raised to the time floor"
            );
            None
        }
    }
}
