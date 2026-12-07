//! `flagship-keyd serve`: the Rust backend. Same environment and state directory as the TS
//! `main.ts`. `migrate` stays with the TS backend.
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;

use flagship_keyd::acme::{AcmeAccount, LETS_ENCRYPT_HOSTS};
use flagship_keyd::authority::AUTHORITY_PIN_FILE;
use flagship_keyd::files::{
    CEREMONY_TOKEN_FILE, CEREMONY_WINDOW_MS, load_owner_anchor, load_policy, names_for,
    read_key_file, save_key_file, write_atomic,
};
use flagship_keyd::hardening::harden_process;
use flagship_keyd::policy::parse_rate_limits;
use flagship_keyd::server::{PeerPolicy, Server, ServerOptions};
use flagship_keyd::service::KeydService;
use flagship_keyd::tls::{TlsKeys, now_ms, system_clock};
use nix::sys::signal::{SigSet, Signal};
use zeroize::Zeroizing;

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

fn id_list(name: &str) -> Result<Option<Vec<u32>>, String> {
    let Ok(v) = std::env::var(name) else {
        return Ok(None);
    };
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| format!("{name} must be a comma-separated list of ids"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Callers allowed by peer credentials. Unset means root and keyd's own uid only; the box sets
/// `FLAGSHIP_KEYD_ALLOW_UIDS` / `FLAGSHIP_KEYD_ALLOW_GIDS` to the daemon's ids.
fn peer_policy() -> Result<PeerPolicy, String> {
    let uids = id_list("FLAGSHIP_KEYD_ALLOW_UIDS")?;
    let gids = id_list("FLAGSHIP_KEYD_ALLOW_GIDS")?;
    let me = nix::unistd::geteuid().as_raw();
    Ok(PeerPolicy {
        uids: uids.unwrap_or_else(|| if me == 0 { vec![0] } else { vec![0, me] }),
        gids: gids.unwrap_or_default(),
    })
}

fn run() -> Result<(), String> {
    harden_process().map_err(|e| format!("could not disable core dumps: {e}"))?;
    let cmd = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "serve".to_owned());
    if cmd == "migrate" {
        return Err(
            "migrate is run by the TS backend (node packages/keyd/dist/main.js migrate)".to_owned(),
        );
    }
    if cmd == "reset" {
        if std::env::args().nth(2).as_deref() != Some(flagship_keyd::files::RESET_FLAG) {
            return Err(format!(
                "reset erases every key keyd holds: pass {}",
                flagship_keyd::files::RESET_FLAG
            ));
        }
        if nix::unistd::geteuid().as_raw() != 0 {
            return Err("reset runs as root".to_owned());
        }
        let state = env_path("FLAGSHIP_KEYD_STATE", "/var/lib/flagship-keyd");
        flagship_keyd::files::reset_state(&state).map_err(|e| format!("reset: {e}"))?;
        let _ = writeln!(std::io::stdout(), "{{\"reset\":true}}");
        return Ok(());
    }
    if cmd != "serve" {
        return Err(format!("unknown command {cmd}"));
    }
    let state = env_path("FLAGSHIP_KEYD_STATE", "/var/lib/flagship-keyd");
    let socket = env_path("FLAGSHIP_KEYD_SOCKET", "/run/flagship-keyd/keyd.sock");
    let peers = peer_policy()?;

    // Signals are taken by one thread with sigwait; every thread started later inherits the block.
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals.thread_block().map_err(|e| e.to_string())?;

    let identity = read_key_file(&state.join("identity.key"))
        .map_err(|e| e.to_string())?
        .ok_or("no identity key: run `flagship-keyd migrate` or provision one first")?;
    // The STK's ML-DSA-65 seed lives next to it; a keyd that has none makes one (once) from the
    // OS RNG, never derived from the STK. Same file and format as the TS backend.
    let pq_seed =
        match read_key_file(&state.join("identity-mldsa.key")).map_err(|e| e.to_string())? {
            Some(k) => k,
            None => {
                let mut k = Zeroizing::new([0u8; 32]);
                getrandom::fill(k.as_mut()).map_err(|e| format!("random: {e}"))?;
                save_key_file(&state, "identity-mldsa", &k)
                    .map_err(|e| format!("identity-mldsa.key: {e}"))?;
                k
            }
        };
    // The box's X-Wing receive key (boxKem.ts): the same rule, its own file.
    let kem_seed =
        match read_key_file(&state.join("identity-kem.key")).map_err(|e| e.to_string())? {
            Some(k) => k,
            None => {
                let mut k = Zeroizing::new([0u8; 32]);
                getrandom::fill(k.as_mut()).map_err(|e| format!("random: {e}"))?;
                save_key_file(&state, "identity-kem", &k)
                    .map_err(|e| format!("identity-kem.key: {e}"))?;
                k
            }
        };
    let swk = read_key_file(&state.join("swk.key")).map_err(|e| e.to_string())?;
    let cgk = read_key_file(&state.join("cgk.key")).map_err(|e| e.to_string())?;
    let fqdn = load_policy(&state).map_err(|e| format!("policy.json: {e}"))?;
    let owner = load_owner_anchor(&state);
    // The boot ceremony (main.ts): while a slot is empty, a fresh one-time token only keyd and
    // root can read lets a key the box already held move in, for a few minutes after this start.
    let token_path = state.join(CEREMONY_TOKEN_FILE);
    match std::fs::remove_file(&token_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{CEREMONY_TOKEN_FILE}: {e}")),
    }
    let pin_exists = state
        .join(AUTHORITY_PIN_FILE)
        .try_exists()
        .map_err(|e| format!("{AUTHORITY_PIN_FILE}: {e}"))?;
    let ceremony = if swk.is_none() || cgk.is_none() || !pin_exists {
        let mut t = Zeroizing::new([0u8; 32]);
        getrandom::fill(t.as_mut()).map_err(|e| format!("random: {e}"))?;
        let text = Zeroizing::new(flagship_keyd::wire::to_hex(t.as_ref()));
        write_atomic(&token_path, text.as_bytes(), 0o400)
            .map_err(|e| format!("{CEREMONY_TOKEN_FILE}: {e}"))?;
        Some((t, now_ms().saturating_add(CEREMONY_WINDOW_MS)))
    } else {
        None
    };
    let owner_fqdn = fqdn.clone();
    let tls = fqdn.map(|f| TlsKeys::new(names_for(&f), Some(state.join("tls")), system_clock()));
    let acme = match &tls {
        Some(_) => Some(AcmeAccount::new(
            LETS_ENCRYPT_HOSTS.iter().map(|h| (*h).to_owned()).collect(),
            Some(state.join("acme-account.key")),
        )?),
        None => None,
    };
    let vault_writer_seed =
        match read_key_file(&state.join("vault-writer.key")).map_err(|e| e.to_string())? {
            Some(key) => key,
            None => {
                let mut key = Zeroizing::new([0u8; 32]);
                getrandom::fill(key.as_mut()).map_err(|e| format!("random: {e}"))?;
                save_key_file(&state, "vault-writer", &key)
                    .map_err(|e| format!("vault-writer.key: {e}"))?;
                key
            }
        };
    let mut service = KeydService::new(&identity, swk, cgk, Some(state.clone()), tls, acme)
        .with_pq_seed(&pq_seed)?
        .with_kem_seed(&kem_seed)?
        .with_vault_writer_seed(&vault_writer_seed)?;
    if let (Some(irk), Some(f)) = (&owner, &owner_fqdn) {
        service = service.with_owner(irk, f);
        service = service.with_state_dir(state.clone());
    }
    service = service.with_org_pin(state.join("org.json"));
    service = service.with_authority_pin(state.join("authority.json"));
    service = service.with_boot_share(state.join("boot-share.json"));
    service = service.with_revocations(state.join("revocations.json"));
    service = service.with_revocation_list(
        state.join("ca-keys.json"),
        state.join("revocation-list.json"),
    );
    service =
        service.with_admin_root(flagship_keyd::files::load_admin_root_anchor(&state).as_deref());
    service = service.with_swk_retired(
        flagship_keyd::files::read_key_list_file(&state.join("swk-retired.key"))
            .map_err(|e| e.to_string())?,
    );
    service = service.with_owner_key(state.join("owner-key.json"));
    if let Some((token, not_after)) = ceremony {
        service = service.with_ceremony(token, not_after, system_clock());
    }
    drop(identity);
    drop(pq_seed);

    let mut opts = ServerOptions::new(socket.clone(), peers);
    opts.audit_path = Some(state.join("audit.log"));
    if let Ok(json) = std::env::var("FLAGSHIP_KEYD_RATE_LIMITS") {
        opts.rate_limits = parse_rate_limits(&json)
            .map_err(|e| format!("FLAGSHIP_KEYD_RATE_LIMITS: {}", e.message))?;
    }
    let pub16: String = service.public_key_hex().chars().take(16).collect();
    let server = Server::bind(opts, service).map_err(|e| e.to_string())?;
    let handle = server.handle();
    std::thread::Builder::new()
        .name("keyd-signals".into())
        .spawn(move || {
            if signals.wait().is_ok() {
                handle.shutdown();
                std::process::exit(0);
            }
        })
        .map_err(|e| e.to_string())?;
    let mut out = std::io::stdout();
    let _ = writeln!(
        out,
        "flagship-keyd serving {} for key {pub16}…",
        socket.display()
    );
    let _ = out.flush();
    server.serve().map_err(|e| e.to_string())
}

fn main() {
    if let Err(e) = run() {
        let _ = writeln!(std::io::stderr(), "flagship-keyd: {e}");
        std::process::exit(1);
    }
}
