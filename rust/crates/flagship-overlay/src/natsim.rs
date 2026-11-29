//! A user-space NAT in front of an endpoint's socket, for the punching tests (docs/overlay-network.md §9.6). Each
//! external mapping is a real loopback UDP socket, so the peer and the echo see the NAT's external addresses. Mapping:
//! one external port for every destination (endpoint-independent, RFC 4787 §4.1) or one per destination (symmetric).
//! Filtering: everyone (full cone), only the address and port this mapping sent to (port-restricted), or nothing
//! (UDP blocked).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::field_reassign_with_default,
    clippy::arithmetic_side_effects
)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use flagship_protocol::stun;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::cert;
use crate::punch;
use crate::quic::{Overlay, forward, server_config};
use crate::socket::{OverlaySocket, Reflection, Reflector};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    Independent,
    PerDestination,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filtering {
    Open,
    PortRestricted,
    Blocked,
}

struct External {
    sock: Arc<UdpSocket>,
    reader: JoinHandle<()>,
}

pub struct NatSocket {
    mapping: Mapping,
    filtering: Filtering,
    externals: Mutex<HashMap<Option<SocketAddr>, External>>,
    sent: Arc<Mutex<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    rx: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
}

impl fmt::Debug for NatSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatSocket")
            .field("mapping", &self.mapping)
            .field("filtering", &self.filtering)
            .finish()
    }
}

#[derive(Debug)]
struct Writable;
impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl NatSocket {
    pub fn new(mapping: Mapping, filtering: Filtering) -> Arc<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            mapping,
            filtering,
            externals: Mutex::new(HashMap::new()),
            sent: Arc::new(Mutex::new(HashMap::new())),
            tx,
            rx: Mutex::new(rx),
        })
    }

    /// The NAT forgets every mapping (a network change): the next datagram leaves from a new external port.
    pub fn rebind(&self) {
        for (_, e) in self.externals.lock().unwrap().drain() {
            e.reader.abort();
        }
    }

    fn external_for(&self, dest: SocketAddr) -> Arc<UdpSocket> {
        let key = if self.mapping == Mapping::Independent {
            None
        } else {
            Some(dest)
        };
        let mut ex = self.externals.lock().unwrap();
        if let Some(e) = ex.get(&key) {
            return Arc::clone(&e.sock);
        }
        let std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std.set_nonblocking(true).unwrap();
        let sock = Arc::new(UdpSocket::from_std(std).unwrap());
        let me = sock.local_addr().unwrap();
        let (reader_sock, tx, sent, filtering) = (
            Arc::clone(&sock),
            self.tx.clone(),
            Arc::clone(&self.sent),
            self.filtering,
        );
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = reader_sock.recv_from(&mut buf).await {
                let pass = match filtering {
                    Filtering::Open => true,
                    Filtering::Blocked => false,
                    Filtering::PortRestricted => sent
                        .lock()
                        .unwrap()
                        .get(&me)
                        .is_some_and(|s| s.contains(&from)),
                };
                if pass {
                    let _ = tx.send((from, buf[..n].to_vec()));
                }
            }
        });
        ex.insert(
            key,
            External {
                sock: Arc::clone(&sock),
                reader,
            },
        );
        sock
    }
}

impl AsyncUdpSocket for NatSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        if self.filtering == Filtering::Blocked {
            return Ok(());
        }
        let ext = self.external_for(t.destination);
        self.sent
            .lock()
            .unwrap()
            .entry(ext.local_addr()?)
            .or_default()
            .insert(t.destination);
        let size = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for chunk in t.contents.chunks(size) {
            let _ = ext.try_send_to(chunk, t.destination);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((from, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                let mut m = RecvMeta::default();
                m.addr = from;
                m.len = n;
                m.stride = n;
                meta[0] = m;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::other("closed"))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("10.0.0.2:4433".parse().unwrap())
    }
}

struct Node {
    overlay: Overlay,
    reflector: Reflector,
    nat: Arc<NatSocket>,
    spki: String,
}

fn node(mapping: Mapping, filtering: Filtering, serve: bool) -> Node {
    let nat = NatSocket::new(mapping, filtering);
    let (socket, stun_rx) = OverlaySocket::wrap(Arc::clone(&nat) as Arc<dyn AsyncUdpSocket>);
    let id = cert::generate().unwrap();
    let overlay = Overlay::new(socket, serve.then(|| server_config(&id).unwrap())).unwrap();
    let reflector = Reflector::new(Arc::clone(&overlay.socket), stun_rx);
    Node {
        overlay,
        reflector,
        nat,
        spki: id.spki_sha256,
    }
}

async fn echo_server() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            if let Some(tx) = stun::request_transaction_id(&buf[..n]) {
                let _ = s.send_to(&stun::binding_response(&tx, from), from).await;
            }
        }
    });
    a
}

/// A stand-in for the box's loopback TLS server: echoes every byte, counts connections.
async fn backend() -> (SocketAddr, Arc<Mutex<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let count = Arc::new(Mutex::new(0usize));
    let c = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            *c.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (a, count)
}

fn classify(r: &[Reflection]) -> &'static str {
    match r {
        [a, b, ..] if a.mapped == b.mapped => "independent",
        [_, _, ..] => "dependent",
        _ => "unknown",
    }
}

struct Run {
    phone_mapping: &'static str,
    box_mapping: &'static str,
    dialed: Result<quinn::Connection, String>,
    backend_connections: Arc<Mutex<usize>>,
    phone: Node,
}

/// The whole exchange: both sides learn their reflexive address from two echo endpoints, swap candidates (here
/// directly; on a box over the authenticated channel), the box punches toward the phone while the phone dials.
async fn attempt(
    phone_nat: (Mapping, Filtering),
    box_nat: (Mapping, Filtering),
    opts: Opts,
) -> Run {
    let (e1, e2) = (echo_server().await, echo_server().await);
    let (backend_addr, backend_connections) = backend().await;
    let boxn = node(box_nat.0, box_nat.1, true);
    let phone = node(phone_nat.0, phone_nat.1, false);
    let server = boxn.overlay.clone();
    tokio::spawn(async move { server.serve(backend_addr).await });
    let br = boxn
        .reflector
        .reflect(&[e1, e2], Duration::from_millis(800))
        .await;
    let pr = phone
        .reflector
        .reflect(&[e1, e2], Duration::from_millis(800))
        .await;
    let phone_srflx: Vec<SocketAddr> = pr.iter().map(|r| r.mapped).take(1).collect();
    let box_srflx: Vec<SocketAddr> = br.iter().map(|r| r.mapped).take(1).collect();
    if opts.allow {
        boxn.overlay.allowed.allow(
            &phone_srflx.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
            std::time::Instant::now(),
        );
    }
    if !opts.no_punch {
        punch::start(
            Arc::clone(&boxn.overlay.socket),
            phone_srflx.clone(),
            [9u8; 16],
            Duration::from_millis(3000),
        );
    }
    let spki = if opts.wrong_key {
        "00".repeat(32)
    } else {
        boxn.spki.clone()
    };
    let dialed = phone
        .overlay
        .dial(&box_srflx, &spki, Duration::from_millis(3000))
        .await;
    // keep the box alive for the caller's checks
    std::mem::forget(boxn);
    Run {
        phone_mapping: classify(&pr),
        box_mapping: classify(&br),
        dialed,
        backend_connections,
        phone,
    }
}

#[derive(Clone, Copy, Default)]
struct Opts {
    allow: bool,
    wrong_key: bool,
    no_punch: bool,
}

const OK: Opts = Opts {
    allow: true,
    wrong_key: false,
    no_punch: false,
};

async fn roundtrip(conn: &quinn::Connection, msg: &[u8]) -> Vec<u8> {
    let port = forward(conn.clone()).await.unwrap();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tcp.write_all(msg).await.unwrap();
    let mut got = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(3), tcp.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_port_restricted_cone_nats_punch_through() {
    let r = attempt(
        (Mapping::Independent, Filtering::PortRestricted),
        (Mapping::Independent, Filtering::PortRestricted),
        OK,
    )
    .await;
    assert_eq!(
        (r.phone_mapping, r.box_mapping),
        ("independent", "independent")
    );
    let conn = r.dialed.expect("punched");
    assert_eq!(
        roundtrip(&conn, b"GET / over the punched path").await,
        b"GET / over the punched path"
    );
    assert_eq!(*r.backend_connections.lock().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_boxs_punch_datagrams_its_restricted_nat_drops_the_caller() {
    let r = attempt(
        (Mapping::Independent, Filtering::PortRestricted),
        (Mapping::Independent, Filtering::PortRestricted),
        Opts {
            allow: true,
            wrong_key: false,
            no_punch: true,
        },
    )
    .await;
    assert!(r.dialed.is_err());
    assert_eq!(*r.backend_connections.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_cone_nats_connect() {
    let r = attempt(
        (Mapping::Independent, Filtering::Open),
        (Mapping::Independent, Filtering::Open),
        OK,
    )
    .await;
    let conn = r.dialed.expect("connected");
    assert_eq!(roundtrip(&conn, b"x").await, b"x");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_symmetric_nat_shows_as_dependent_and_does_not_punch_a_restricted_one() {
    let r = attempt(
        (Mapping::PerDestination, Filtering::PortRestricted),
        (Mapping::Independent, Filtering::PortRestricted),
        OK,
    )
    .await;
    assert_eq!(r.phone_mapping, "dependent");
    assert!(r.dialed.is_err());
    assert_eq!(*r.backend_connections.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_blocked_finds_nothing_and_gives_up_within_the_window() {
    let started = std::time::Instant::now();
    let r = attempt(
        (Mapping::Independent, Filtering::Blocked),
        (Mapping::Independent, Filtering::PortRestricted),
        OK,
    )
    .await;
    assert_eq!(r.phone_mapping, "unknown");
    assert!(r.dialed.is_err());
    assert!(started.elapsed() < Duration::from_secs(6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_the_binding_does_not_name_fails_before_the_inner_tls() {
    let r = attempt(
        (Mapping::Independent, Filtering::Open),
        (Mapping::Independent, Filtering::Open),
        Opts {
            allow: true,
            wrong_key: true,
            no_punch: false,
        },
    )
    .await;
    let e = r.dialed.expect_err("refused");
    assert!(
        e.contains("overlay key mismatch") || e.contains("handshake"),
        "{e}"
    );
    assert_eq!(*r.backend_connections.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_no_punch_offer_named_is_refused_before_the_handshake() {
    let r = attempt(
        (Mapping::Independent, Filtering::Open),
        (Mapping::Independent, Filtering::Open),
        Opts {
            allow: false,
            wrong_key: false,
            no_punch: false,
        },
    )
    .await;
    assert!(r.dialed.is_err());
    assert_eq!(*r.backend_connections.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_change_mid_request_moves_with_the_connection_through_a_cone() {
    let r = attempt(
        (Mapping::Independent, Filtering::Open),
        (Mapping::Independent, Filtering::Open),
        OK,
    )
    .await;
    let conn = r.dialed.expect("connected");
    let port = forward(conn.clone()).await.unwrap();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tcp.write_all(b"before").await.unwrap();
    let mut got = [0u8; 6];
    tcp.read_exact(&mut got).await.unwrap();
    r.phone.nat.rebind();
    tcp.write_all(b"after!").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
        .await
        .expect("migrated")
        .unwrap();
    assert_eq!(&got, b"after!");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_change_behind_a_restricted_nat_stalls_and_the_caller_falls_back() {
    let r = attempt(
        (Mapping::Independent, Filtering::PortRestricted),
        (Mapping::Independent, Filtering::PortRestricted),
        OK,
    )
    .await;
    let conn = r.dialed.expect("punched");
    let port = forward(conn.clone()).await.unwrap();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    r.phone.nat.rebind();
    tcp.write_all(b"lost").await.unwrap();
    let mut got = [0u8; 4];
    // The box's NAT drops the new mapping's packets: the request doesn't complete here, so the caller resends it
    // over the relay (LAN-direct's resend rule, docs/lan-direct.md).
    assert!(
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut got))
            .await
            .is_err()
    );
}
