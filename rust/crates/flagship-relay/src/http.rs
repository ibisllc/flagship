//! The hub port's HTTP surface (`server.ts`): the tunnel upgrade at `/tunnel`, `GET /api/health`, `GET /api/stats` (guarded by the
//! hub's shared secret) and the peer-backup mailbox route `POST /pb/m/<id>` (`mailboxRelayRoute.ts`). Everything else is a 404.
//! Custom-domain pushes (a Pro feature on its own branch) and the gossip fan-out (dropped by owner decision: no relay broadcast) are
//! not served.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{CONNECTION, CONTENT_TYPE, HeaderValue, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::hub::{self, HubContext};
use crate::mailbox::MailboxRegistry;
use crate::router::Router;

pub const TUNNEL_PATH: &str = "/tunnel";
/// Envelopes in flight across the machine.
const MAX_MAIL_IN_FLIGHT: usize = 16;

pub struct HttpApp {
    pub hub: HubContext,
    pub router: Arc<Router>,
    pub mailboxes: Option<Arc<MailboxRegistry>>,
    /// `x-usage-secret` for `/api/stats`; `None` turns the route off (503).
    pub stats_secret: Option<String>,
    pub service: String,
    pub header_timeout: Duration,
    started: Instant,
    mail_in_flight: AtomicUsize,
    /// Open `/phone-tunnel`s per client address (relay-mesh.md §8.2).
    phone_slots: Arc<Mutex<Slots>>,
    /// `/mesh` handshakes not yet authenticated, in all and per client address (§6.1).
    mesh_pending: Arc<Mutex<Slots>>,
    /// The 16 more only a known peer address may hold when `mesh_pending` is full (§6.1).
    mesh_reserved: Arc<Mutex<Slots>>,
    /// Use `Fly-Client-IP` as the client address (only on Fly).
    trust_fly_client_ip: bool,
}

/// Counts of something held per client address, released when its [`Slot`] drops.
#[derive(Debug, Default)]
pub struct Slots {
    total: usize,
    per: HashMap<String, usize>,
}

/// One held unit of a [`Slots`] count.
#[derive(Debug)]
pub struct Slot {
    slots: Arc<Mutex<Slots>>,
    key: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut s) = self.slots.lock() {
            s.total = s.total.saturating_sub(1);
            if let Some(c) = s.per.get_mut(&self.key) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    s.per.remove(&self.key);
                }
            }
        }
    }
}

/// Take one unit for `key` unless the address already holds `per_key` or all hold `total`.
#[must_use]
pub fn take_slot(slots: &Arc<Mutex<Slots>>, key: &str, per_key: u64, total: u64) -> Option<Slot> {
    let mut s = slots.lock().ok()?;
    let have = s.per.get(key).copied().unwrap_or(0);
    if have as u64 >= per_key || s.total as u64 >= total {
        return None;
    }
    s.total = s.total.saturating_add(1);
    s.per.insert(key.to_owned(), have.saturating_add(1));
    Some(Slot {
        slots: Arc::clone(slots),
        key: key.to_owned(),
    })
}

/// The client's address: `Fly-Client-IP` when `trust_fly` (running on Fly, whose proxy sets it; TLS ends at Fly's
/// edge), else the socket peer. Off Fly the header is anyone's to forge (relay-mesh.md §6.1).
#[must_use]
pub fn client_address<B>(req: &Request<B>, peer: Option<SocketAddr>, trust_fly: bool) -> String {
    req.headers()
        .get("fly-client-ip")
        .filter(|_| trust_fly)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .or_else(|| peer.map(|p| p.ip()))
        .map_or_else(|| "?".to_owned(), |ip| ip.to_string())
}

fn busy() -> Resp {
    let mut r = error(StatusCode::SERVICE_UNAVAILABLE, "busy");
    r.headers_mut()
        .insert("retry-after", HeaderValue::from_static("5"));
    r
}

impl std::fmt::Debug for HttpApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpApp")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl HttpApp {
    #[must_use]
    pub fn new(
        hub: HubContext,
        router: Arc<Router>,
        mailboxes: Option<Arc<MailboxRegistry>>,
        stats_secret: Option<String>,
        header_timeout: Duration,
        trust_fly_client_ip: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            hub,
            router,
            mailboxes,
            stats_secret,
            service: "flagship.services".to_owned(),
            header_timeout,
            started: Instant::now(),
            mail_in_flight: AtomicUsize::new(0),
            phone_slots: Arc::new(Mutex::new(Slots::default())),
            mesh_pending: Arc::new(Mutex::new(Slots::default())),
            mesh_reserved: Arc::new(Mutex::new(Slots::default())),
            trust_fly_client_ip,
        })
    }
}

type Resp = Response<Full<Bytes>>;

fn json(status: StatusCode, body: &serde_json::Value) -> Resp {
    let mut r = Response::new(Full::new(Bytes::from(body.to_string())));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn error(status: StatusCode, message: &str) -> Resp {
    json(status, &serde_json::json!({ "error": message }))
}

/// `2026-10-30T18:00:00.000Z` from a Unix time, without a date library.
#[allow(clippy::arithmetic_side_effects)] // civil-date math on bounded values (days fit an i64 by construction)
fn iso(secs: u64, millis: u32) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn now_iso() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    iso(d.as_secs(), d.subsec_millis())
}

/// Resident memory in bytes on Linux (`/proc/self/statm`), else `None`.
fn rss_bytes() -> Option<u64> {
    let pages: u64 = std::fs::read_to_string("/proc/self/statm")
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some(pages.saturating_mul(4096))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn health(app: &HttpApp) -> Resp {
    let mut v = serde_json::json!({
        "ok": true,
        "service": app.service,
        "surface": "services",
        "runtime": "rust",
        "version": env!("CARGO_PKG_VERSION"),
        "uptimeMs": u64::try_from(app.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "memory": { "rss": rss_bytes() },
        "tunnelsOnline": app.hub.live.lock().map_or(0, |l| l.len()),
        "pid": std::process::id(),
        "now": now_iso(),
    });
    // A mesh relay is healthy only while mesh-ready (relay-mesh.md §2): the load balancer stops sending it boxes and
    // visitors otherwise.
    let mut status = StatusCode::OK;
    if let Some(m) = &app.hub.mesh {
        let (ready, why) = m.ready();
        if !ready {
            status = StatusCode::SERVICE_UNAVAILABLE;
        }
        if let Some(o) = v.as_object_mut() {
            o.insert("ok".into(), serde_json::json!(ready));
            o.insert(
                "mesh".into(),
                serde_json::json!({"relayId": m.relay_id(), "ready": ready, "readiness": why}),
            );
        }
    }
    json(status, &v)
}

fn stats(app: &HttpApp, req: &Request<Incoming>) -> Resp {
    let Some(secret) = &app.stats_secret else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "stats are off (USAGE_REPORT_SECRET missing)",
        );
    };
    let given = req
        .headers()
        .get("x-usage-secret")
        .map_or(&[][..], |v| v.as_bytes());
    if !constant_time_eq(given, secret.as_bytes()) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let s = &app.router.stats;
    let n = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    json(
        StatusCode::OK,
        &serde_json::json!({
            "service": app.service,
            "uptimeSec": app.started.elapsed().as_secs(),
            "tunnelsOnline": app.hub.live.lock().map_or(0, |l| l.len()),
            "router": {
                "routed": n(&s.routed), "bad": n(&s.bad), "parked": n(&s.parked), "released": n(&s.released),
                "holdTimeouts": n(&s.hold_timeouts), "noBoxRegistered": n(&s.no_box_registered), "noUser": n(&s.no_user),
                "refusedBusy": n(&s.refused_busy), "peekTimeouts": n(&s.peek_timeouts), "activeStreams": app.router.active_streams(),
                "recentMisses": s.recent_misses().iter().map(|m| serde_json::json!({
                    "at": iso(m.at_ms / 1000, u32::try_from(m.at_ms % 1000).unwrap_or(0)), "domain": m.domain, "kind": m.kind,
                })).collect::<Vec<_>>(),
            },
            "serving": app.hub.serving.as_ref().map(|g| {
                let mut v = g.stats().to_json();
                if let (Some(o), Some(f)) = (v.as_object_mut(), &app.hub.serving_feed) {
                    o.insert("feedConnection".into(), f.to_json());
                }
                if let (Some(o), Some(p)) = (v.as_object_mut(), &app.hub.phone) {
                    o.insert("phoneRoutes".into(), p.stats());
                }
                v
            }),
            "mesh": app.hub.mesh.as_ref().map(crate::mesh::Mesh::stats_json),
            "now": now_iso(),
        }),
    )
}

fn upgrade_ok(req: &Request<Incoming>) -> Option<String> {
    let h = req.headers();
    let has = |name: hyper::header::HeaderName, want: &str| {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(want)))
    };
    if req.method() != Method::GET || !has(UPGRADE, "websocket") || !has(CONNECTION, "upgrade") {
        return None;
    }
    if h.get("sec-websocket-version").and_then(|v| v.to_str().ok()) != Some("13") {
        return None;
    }
    let key = h.get("sec-websocket-key")?;
    Some(derive_accept_key(key.as_bytes()))
}

fn tunnel(app: &Arc<HttpApp>, mut req: Request<Incoming>) -> Resp {
    if app.hub.draining.load(Ordering::Acquire) {
        return error(StatusCode::SERVICE_UNAVAILABLE, "draining");
    }
    // An `entry` relay only accepts visitors (relay-mesh.md §2).
    if app.hub.mesh.as_ref().is_some_and(|m| !m.is_full()) {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    let Some(accept) = upgrade_ok(&req) else {
        return error(StatusCode::BAD_REQUEST, "a WebSocket upgrade is required");
    };
    let ctx = app.hub.clone();
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(ctx.cfg.max_ws_message))
        .max_frame_size(Some(ctx.cfg.max_ws_message));
    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(up) = on_upgrade.await {
            let ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, Some(ws_cfg))
                .await;
            hub::run_tunnel(ws, ctx).await;
        }
    });
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    r.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    r.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(v) = HeaderValue::from_str(&accept) {
        r.headers_mut().insert("sec-websocket-accept", v);
    }
    r
}

fn phone_tunnel(app: &Arc<HttpApp>, mut req: Request<Incoming>, client: &str) -> Resp {
    let Some(routes) = app.hub.phone.clone() else {
        return error(StatusCode::NOT_FOUND, "not found");
    };
    if app.hub.mesh.as_ref().is_some_and(|m| !m.is_full()) {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    let Some(accept) = upgrade_ok(&req) else {
        return error(StatusCode::BAD_REQUEST, "a WebSocket upgrade is required");
    };
    let Some(slot) = take_slot(
        &app.phone_slots,
        client,
        crate::phone::PHONE_TUNNEL_MAX_PER_IP,
        u64::MAX,
    ) else {
        return busy();
    };
    let cfg = app.hub.cfg.clone();
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(2 * crate::frame::MAX_FRAME_PAYLOAD + 64))
        .max_frame_size(Some(2 * crate::frame::MAX_FRAME_PAYLOAD + 64));
    let on_upgrade = hyper::upgrade::on(&mut req);
    let client = client.to_owned();
    let meter = app.hub.meter.clone();
    tokio::spawn(async move {
        let _slot = slot;
        if let Ok(up) = on_upgrade.await {
            let ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, Some(ws_cfg))
                .await;
            crate::phone::run_phone_tunnel(ws, routes, cfg, client, meter).await;
        }
    });
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    r.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    r.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(v) = HeaderValue::from_str(&accept) {
        r.headers_mut().insert("sec-websocket-accept", v);
    }
    r
}

/// A pending-handshake slot for `/mesh` (§6.1): the general pool, else the reserved one for a known peer address.
fn mesh_slot(app: &HttpApp, mesh: &crate::mesh::Mesh, client: &str) -> Option<Slot> {
    use flagship_crypto::relay_mesh as rm;
    take_slot(
        &app.mesh_pending,
        client,
        rm::MESH_HANDSHAKE_MAX_PENDING_PER_IP,
        rm::MESH_HANDSHAKE_MAX_PENDING,
    )
    .or_else(|| {
        mesh.known_peer_address(client)
            .then(|| {
                take_slot(
                    &app.mesh_reserved,
                    client,
                    rm::MESH_HANDSHAKE_MAX_PENDING_PER_IP,
                    rm::MESH_HANDSHAKE_RESERVED,
                )
            })
            .flatten()
    })
}

/// `/mesh`: a peer relay's bridge (relay-mesh.md §6); 404 with the mesh off.
fn mesh_bridge(app: &Arc<HttpApp>, mut req: Request<Incoming>, client: &str) -> Resp {
    let Some(mesh) = app.hub.mesh.clone() else {
        return error(StatusCode::NOT_FOUND, "not found");
    };
    let Some(accept) = upgrade_ok(&req) else {
        return error(StatusCode::BAD_REQUEST, "a WebSocket upgrade is required");
    };
    let Some(pending) = mesh_slot(app, &mesh, client) else {
        return busy();
    };
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(2 * crate::frame::MAX_FRAME_PAYLOAD + 64))
        .max_frame_size(Some(2 * crate::frame::MAX_FRAME_PAYLOAD + 64));
    let on_upgrade = hyper::upgrade::on(&mut req);
    let client = client.to_owned();
    tokio::spawn(async move {
        if let Ok(up) = on_upgrade.await {
            let ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, Some(ws_cfg))
                .await;
            mesh.accept_bridge(ws, pending, &client).await;
        }
    });
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    r.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    r.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(v) = HeaderValue::from_str(&accept) {
        r.headers_mut().insert("sec-websocket-accept", v);
    }
    r
}

async fn mailbox(app: &Arc<HttpApp>, id: &str, req: Request<Incoming>) -> Resp {
    let Some(reg) = &app.mailboxes else {
        return error(StatusCode::NOT_FOUND, "not found");
    };
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return error(StatusCode::BAD_REQUEST, "bad mailbox");
    }
    let octet = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/octet-stream"));
    let body = match Limited::new(req.into_body(), crate::mail::MAIL_MAX_ENVELOPE)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => return error(StatusCode::PAYLOAD_TOO_LARGE, "too large"),
    };
    if !octet || body.is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "send the sealed envelope as application/octet-stream",
        );
    }
    let remote = !reg.has(id)
        && app
            .hub
            .mesh
            .as_ref()
            .is_some_and(|m| m.mailbox_holder(id).is_some());
    if !reg.has(id) && !remote {
        return error(StatusCode::NOT_FOUND, "that holder isn't connected here");
    }
    if app.mail_in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_MAIL_IN_FLIGHT {
        app.mail_in_flight.fetch_sub(1, Ordering::AcqRel);
        let mut r = error(StatusCode::SERVICE_UNAVAILABLE, "busy");
        r.headers_mut()
            .insert("retry-after", HeaderValue::from_static("5"));
        return r;
    }
    // A mailbox whose holder is on another relay goes over the bridge (relay-mesh.md §7.6, one hop).
    let answer = match (&app.hub.mesh, remote) {
        (Some(m), true) => m.forward_mail(id, &body).await,
        _ => reg.deliver(id, &body).await,
    };
    app.mail_in_flight.fetch_sub(1, Ordering::AcqRel);
    match answer {
        None => error(StatusCode::NOT_FOUND, "that holder isn't connected here"),
        Some(a) if a.status != 200 => error(
            if a.status == 504 {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            },
            "the holder didn't answer",
        ),
        Some(a) => {
            let mut r = Response::new(Full::new(Bytes::from(a.body)));
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            r.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            r
        }
    }
}

async fn handle(
    app: Arc<HttpApp>,
    req: Request<Incoming>,
    peer: Option<SocketAddr>,
) -> Result<Resp, Infallible> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    Ok(match (method, path.as_str()) {
        (_, TUNNEL_PATH) => tunnel(&app, req),
        (_, crate::phone::PHONE_TUNNEL_PATH) => {
            let client = client_address(&req, peer, app.trust_fly_client_ip);
            phone_tunnel(&app, req, &client)
        }
        (_, crate::mesh::bridge::MESH_PATH) => {
            let client = client_address(&req, peer, app.trust_fly_client_ip);
            mesh_bridge(&app, req, &client)
        }
        (Method::GET, "/api/health") => health(&app),
        (Method::GET, "/api/stats") => stats(&app, &req),
        (Method::POST, p) if p.starts_with("/pb/m/") => {
            mailbox(&app, p.trim_start_matches("/pb/m/"), req).await
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    })
}

/// Serves one connection until it closes (a tunnel upgrade keeps it open as a WebSocket).
pub async fn serve_connection(sock: TcpStream, app: Arc<HttpApp>) {
    let _ = sock.set_nodelay(true);
    let peer = sock.peer_addr().ok();
    let timeout = app.header_timeout;
    let svc_app = Arc::clone(&app);
    let svc = service_fn(move |req| handle(Arc::clone(&svc_app), req, peer));
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(timeout)
        .keep_alive(true)
        .serve_connection(TokioIo::new(sock), svc)
        .with_upgrades();
    let _ = conn.await;
}
