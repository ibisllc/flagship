//! The phone's side of the overlay's punched QUIC path, as the box dials a sibling (flagship_overlay::quic): every
//! target at once from the socket the phone already used for STUN and the punch (so the NAT mapping is the one the box
//! punched toward), TLS 1.3 with ALPN `flagship-overlay/1`, and the certificate's key pinned to the SHA-256 that the
//! box's STK-signed `flagship/overlay-quic-key/v1` names. The caller checks that binding against the overlay address
//! it dials before it calls in here; a key that does not match the pin fails the handshake, so no stream (and no byte
//! of the inner TLS) moves.
//!
//! Handles are opaque positive numbers in a registry, never pointers: a stale or repeated handle is refused, not
//! dereferenced. One tokio runtime, owned here, drives every connection; callers block on it from their own threads.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use flagship_overlay::quic::Overlay;
use flagship_overlay::socket::OverlaySocket;
use quinn::{RecvStream, Runtime, SendStream, TokioRuntime};

/// The end of a stream (read only).
pub const END: i32 = -1;
/// An argument the caller should never have sent (ALPN, pin, targets, window, buffer).
pub const ERR_ARGUMENT: i32 = -2;
/// No target completed a handshake with the pinned key within the window.
pub const ERR_HANDSHAKE: i32 = -3;
/// The connection or stream failed (closed, reset, timed out).
pub const ERR_IO: i32 = -4;
/// The handle is unknown or already closed.
pub const ERR_HANDLE: i32 = -5;
/// The socket could not be taken over or the runtime could not start.
pub const ERR_SOCKET: i32 = -6;

/// The most targets one dial tries (the box's own limit).
pub const MAX_TARGETS: usize = 8;
pub const MAX_WINDOW_MS: i64 = 10_000;
/// The most bytes one read hands back.
pub const MAX_READ: usize = 64 * 1024;

#[derive(Debug)]
struct Conn {
    overlay: Overlay,
    conn: quinn::Connection,
    cert: Vec<u8>,
}

#[derive(Debug)]
struct Stream {
    conn: i64,
    send: tokio::sync::Mutex<SendStream>,
    recv: tokio::sync::Mutex<RecvStream>,
}

static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
static NEXT: AtomicI64 = AtomicI64::new(1);
static CONNS: OnceLock<Mutex<HashMap<i64, Arc<Conn>>>> = OnceLock::new();
static STREAMS: OnceLock<Mutex<HashMap<i64, Arc<Stream>>>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("flagship-overlay")
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
}

fn conns() -> &'static Mutex<HashMap<i64, Arc<Conn>>> {
    CONNS.get_or_init(Mutex::default)
}

fn streams() -> &'static Mutex<HashMap<i64, Arc<Stream>>> {
    STREAMS.get_or_init(Mutex::default)
}

fn next_id() -> i64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn conn(id: i64) -> Option<Arc<Conn>> {
    conns().lock().ok()?.get(&id).cloned()
}

fn stream(id: i64) -> Option<Arc<Stream>> {
    streams().lock().ok()?.get(&id).cloned()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One target per line, `ip:port` or `[ipv6]:port`.
fn parse_targets(text: &str) -> Option<Vec<SocketAddr>> {
    let out: Vec<SocketAddr> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (!out.is_empty() && out.len() <= MAX_TARGETS).then_some(out)
}

/// Dial `targets` from `socket` (taken over: it becomes non-blocking and the endpoint owns it). A positive connection
/// handle, or one of the negative codes.
pub fn dial(
    socket: std::net::UdpSocket,
    targets: &str,
    alpn: &str,
    spki_sha256: &str,
    window_ms: i64,
) -> i64 {
    if alpn.as_bytes() != flagship_overlay::ALPN
        || !is_hex64(spki_sha256)
        || !(1..=MAX_WINDOW_MS).contains(&window_ms)
    {
        return ERR_ARGUMENT.into();
    }
    let Some(targets) = parse_targets(targets) else {
        return ERR_ARGUMENT.into();
    };
    let Some(rt) = runtime() else {
        return ERR_SOCKET.into();
    };
    let window = Duration::from_millis(window_ms.unsigned_abs());
    let made = rt.block_on(async {
        socket.set_nonblocking(true).map_err(|_| ERR_SOCKET)?;
        let inner = TokioRuntime
            .wrap_udp_socket(socket)
            .map_err(|_| ERR_SOCKET)?;
        // STUN answers that arrive late are dropped here instead of reaching quinn; nothing reads them.
        let (shared, _stun) = OverlaySocket::wrap(inner);
        let overlay = Overlay::new(shared, None).map_err(|_| ERR_SOCKET)?;
        match overlay.dial(&targets, spki_sha256, window).await {
            Ok(c) => Ok((overlay, c)),
            Err(_) => {
                overlay.endpoint.close(0u32.into(), b"");
                Err(ERR_HANDSHAKE)
            }
        }
    });
    let (overlay, c) = match made {
        Ok(v) => v,
        Err(code) => return code.into(),
    };
    let cert = c
        .peer_identity()
        .and_then(|any| {
            any.downcast::<Vec<quinn::rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .and_then(|chain| chain.first().map(|d| d.as_ref().to_vec()));
    let Some(cert) = cert else {
        c.close(0u32.into(), b"");
        overlay.endpoint.close(0u32.into(), b"");
        return ERR_HANDSHAKE.into();
    };
    let id = next_id();
    let Ok(mut m) = conns().lock() else {
        return ERR_SOCKET.into();
    };
    m.insert(
        id,
        Arc::new(Conn {
            overlay,
            conn: c,
            cert,
        }),
    );
    id
}

/// The DER certificate the connection's handshake showed (its key is the pinned one).
#[must_use]
pub fn certificate(id: i64) -> Option<Vec<u8>> {
    conn(id).map(|c| c.cert.clone())
}

#[must_use]
pub fn is_open(id: i64) -> bool {
    conn(id).is_some_and(|c| c.conn.close_reason().is_none())
}

/// A new bidirectional stream on the connection: a positive stream handle, or a negative code.
pub fn open_stream(id: i64) -> i64 {
    let (Some(c), Some(rt)) = (conn(id), runtime()) else {
        return ERR_HANDLE.into();
    };
    let Ok((send, recv)) = rt.block_on(c.conn.open_bi()) else {
        return ERR_IO.into();
    };
    let sid = next_id();
    let Ok(mut m) = streams().lock() else {
        return ERR_SOCKET.into();
    };
    m.insert(
        sid,
        Arc::new(Stream {
            conn: id,
            send: tokio::sync::Mutex::new(send),
            recv: tokio::sync::Mutex::new(recv),
        }),
    );
    sid
}

/// Read into `buf`, blocking until bytes arrive: the count, [`END`], or a negative code.
pub fn read(id: i64, buf: &mut [u8]) -> i32 {
    let (Some(s), Some(rt)) = (stream(id), runtime()) else {
        return ERR_HANDLE;
    };
    if buf.is_empty() {
        return ERR_ARGUMENT;
    }
    let cap = buf.len().min(MAX_READ);
    let Some(buf) = buf.get_mut(..cap) else {
        return ERR_ARGUMENT;
    };
    match rt.block_on(async { s.recv.lock().await.read(buf).await }) {
        Ok(Some(n)) => i32::try_from(n).unwrap_or(ERR_IO),
        Ok(None) => END,
        Err(_) => ERR_IO,
    }
}

/// Write all of `data`: 0 or a negative code.
pub fn write(id: i64, data: &[u8]) -> i32 {
    let (Some(s), Some(rt)) = (stream(id), runtime()) else {
        return ERR_HANDLE;
    };
    match rt.block_on(async { s.send.lock().await.write_all(data).await }) {
        Ok(()) => 0,
        Err(_) => ERR_IO,
    }
}

/// No more bytes from this side (the peer reads its end).
pub fn finish(id: i64) -> i32 {
    let (Some(s), Some(rt)) = (stream(id), runtime()) else {
        return ERR_HANDLE;
    };
    match rt.block_on(async { s.send.lock().await.finish() }) {
        Ok(()) => 0,
        Err(_) => ERR_IO,
    }
}

/// Forget the stream; quinn finishes its sending side and stops its receiving side.
pub fn close_stream(id: i64) {
    let gone = streams().lock().ok().and_then(|mut m| m.remove(&id));
    if let (Some(s), Some(rt)) = (gone, runtime()) {
        // Dropped inside the runtime: quinn's stream drop talks to its connection driver.
        let _guard = rt.enter();
        drop(s);
    }
}

/// Close the connection and its endpoint (the socket with it); every stream on it ends.
pub fn close(id: i64) {
    let gone = conns().lock().ok().and_then(|mut m| m.remove(&id));
    let mine: Vec<Arc<Stream>> = streams()
        .lock()
        .map(|mut m| {
            let ids: Vec<i64> = m
                .iter()
                .filter(|(_, s)| s.conn == id)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter().filter_map(|k| m.remove(&k)).collect()
        })
        .unwrap_or_default();
    let Some(rt) = runtime() else { return };
    let _guard = rt.enter();
    drop(mine);
    if let Some(c) = gone {
        c.conn.close(0u32.into(), b"");
        c.overlay.endpoint.close(0u32.into(), b"");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use flagship_overlay::cert;
    use flagship_overlay::quic::server_config;
    use std::net::IpAddr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A box: the overlay binary's server on loopback, allowing 127.0.0.1, every stream into an echo backend.
    fn the_box(rt: &tokio::runtime::Runtime) -> (SocketAddr, String) {
        rt.block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = backend.accept().await {
                    tokio::spawn(async move {
                        let mut b = Vec::new();
                        let _ = s.read_to_end(&mut b).await;
                        let _ = s.write_all(&b).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            let id = cert::generate().unwrap();
            let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let inner = TokioRuntime.wrap_udp_socket(std_sock).unwrap();
            let (sock, _stun) = OverlaySocket::wrap(inner);
            let overlay = Overlay::new(sock, Some(server_config(&id).unwrap())).unwrap();
            overlay
                .allowed
                .allow(&["127.0.0.1".parse::<IpAddr>().unwrap()], Instant::now());
            let addr = overlay.endpoint.local_addr().unwrap();
            let server = overlay.clone();
            tokio::spawn(async move {
                let _keep = _stun;
                server.serve(backend_addr).await;
            });
            (addr, id.spki_sha256)
        })
    }

    fn phone_socket() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    #[test]
    fn dials_the_box_with_the_pinned_key_and_carries_a_stream() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (addr, spki) = the_box(&rt);
        let id = dial(
            phone_socket(),
            &format!("{addr}\n"),
            "flagship-overlay/1",
            &spki,
            3000,
        );
        assert!(id > 0, "dial failed with {id}");
        assert!(is_open(id));
        let der = certificate(id).unwrap();
        let got = flagship_overlay::cert::spki_of(&der).map(|s| {
            use sha2::Digest;
            cert::hex(&sha2::Sha256::digest(s))
        });
        assert_eq!(got.as_deref(), Some(spki.as_str()));
        let s = open_stream(id);
        assert!(s > 0);
        assert_eq!(write(s, b"over QUIC"), 0);
        assert_eq!(finish(s), 0);
        let mut got = Vec::new();
        let mut buf = [0u8; 4];
        loop {
            let n = read(s, &mut buf);
            if n == END {
                break;
            }
            assert!(n > 0, "read failed with {n}");
            got.extend_from_slice(&buf[..usize::try_from(n).unwrap()]);
        }
        assert_eq!(got, b"over QUIC");
        close_stream(s);
        assert_eq!(read(s, &mut buf), ERR_HANDLE);
        close(id);
        assert!(!is_open(id));
        assert_eq!(open_stream(id), i64::from(ERR_HANDLE));
    }

    /// Android's `DatagramSocket(0)` is an IPv6 socket on the wildcard address; quinn maps IPv4 targets onto it.
    #[test]
    fn a_dual_stack_socket_dials_an_ipv4_box() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (addr, spki) = the_box(&rt);
        let s = std::net::UdpSocket::bind("[::]:0").unwrap();
        let id = dial(s, &addr.to_string(), "flagship-overlay/1", &spki, 2000);
        assert!(id > 0, "dial failed with {id}");
        close(id);
    }

    #[test]
    fn another_key_fails_the_handshake() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (addr, spki) = the_box(&rt);
        let wrong: String = spki.chars().rev().collect();
        assert_eq!(
            dial(
                phone_socket(),
                &addr.to_string(),
                "flagship-overlay/1",
                &wrong,
                1500
            ),
            i64::from(ERR_HANDSHAKE)
        );
    }

    #[test]
    fn bad_arguments_are_refused_before_any_packet() {
        let pin = "ab".repeat(32);
        assert_eq!(
            dial(phone_socket(), "127.0.0.1:9", "h3", &pin, 1000),
            i64::from(ERR_ARGUMENT)
        );
        assert_eq!(
            dial(
                phone_socket(),
                "127.0.0.1:9",
                "flagship-overlay/1",
                "ab",
                1000
            ),
            i64::from(ERR_ARGUMENT)
        );
        assert_eq!(
            dial(phone_socket(), "", "flagship-overlay/1", &pin, 1000),
            i64::from(ERR_ARGUMENT)
        );
        assert_eq!(
            dial(phone_socket(), "nope", "flagship-overlay/1", &pin, 1000),
            i64::from(ERR_ARGUMENT)
        );
        assert_eq!(
            dial(phone_socket(), "127.0.0.1:9", "flagship-overlay/1", &pin, 0),
            i64::from(ERR_ARGUMENT)
        );
        let many = (1..=9)
            .map(|p| format!("127.0.0.1:{p}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            dial(phone_socket(), &many, "flagship-overlay/1", &pin, 1000),
            i64::from(ERR_ARGUMENT)
        );
        assert_eq!(
            parse_targets("[::1]:4433\n127.0.0.1:1").map(|v| v.len()),
            Some(2)
        );
        let mut buf = [0u8; 1];
        assert_eq!(read(i64::MAX, &mut buf), ERR_HANDLE);
        assert_eq!(write(i64::MAX, b"x"), ERR_HANDLE);
        assert!(certificate(i64::MAX).is_none());
        close(i64::MAX);
    }
}
