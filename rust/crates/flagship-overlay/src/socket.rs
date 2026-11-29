//! The one UDP socket, shared by quinn and the overlay's own datagrams.
//!
//! quinn owns the receive side; [`OverlaySocket`] sits between it and the real socket and takes out the STUN Binding
//! answers (a STUN message has a zero top two bits and the magic cookie at offset 4, which no QUIC packet with the
//! fixed bit set has), handing them to the echo client. Everything else goes to quinn unchanged. Our own datagrams
//! (STUN requests, punch datagrams) leave through the same socket, so they share its NAT mapping.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use flagship_protocol::stun;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::{Mutex, mpsc};

pub struct OverlaySocket {
    inner: Arc<dyn AsyncUdpSocket>,
    stun: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
}

impl fmt::Debug for OverlaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlaySocket").finish_non_exhaustive()
    }
}

/// A STUN message (RFC 8489 §6): the two top bits zero and the magic cookie at offset 4.
#[must_use]
pub fn looks_like_stun(d: &[u8]) -> bool {
    d.len() >= 20
        && d.first().is_some_and(|b| b & 0xc0 == 0)
        && d.get(4..8) == Some(&stun::MAGIC_COOKIE.to_be_bytes()[..])
}

impl OverlaySocket {
    /// Wrap `inner`; STUN answers arrive on the returned receiver.
    pub fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self { inner, stun: tx }), rx)
    }

    /// Send one datagram of our own (never QUIC) from this socket. Best effort: a full send buffer drops it.
    pub fn send_raw(&self, to: SocketAddr, data: &[u8]) {
        let t = Transmit {
            destination: to,
            ecn: None,
            contents: data,
            segment_size: None,
            src_ip: None,
        };
        let _ = self.inner.try_send(&t);
    }
}

impl AsyncUdpSocket for OverlaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let r = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &r {
            for (m, b) in meta.iter_mut().zip(bufs.iter()).take(*n) {
                let Some(data) = b.get(..m.len) else { continue };
                let stride = m.stride.max(1);
                if data.chunks(stride).all(looks_like_stun) {
                    for d in data.chunks(stride) {
                        let _ = self.stun.send((m.addr, d.to_vec()));
                    }
                    // quinn skips an empty buffer (its receive loop runs while the data is non-empty).
                    m.len = 0;
                }
            }
        }
        r
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// The STUN Binding client over the shared socket.
#[derive(Debug)]
pub struct Reflector {
    socket: Arc<OverlaySocket>,
    answers: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
}

/// One echo endpoint's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reflection {
    pub server: SocketAddr,
    pub mapped: SocketAddr,
}

impl Reflector {
    #[must_use]
    pub fn new(
        socket: Arc<OverlaySocket>,
        answers: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
    ) -> Self {
        Self {
            socket,
            answers: Mutex::new(answers),
        }
    }

    /// Ask each echo endpoint once (resent every 300 ms) and collect the answers that arrive within `timeout`.
    pub async fn reflect(&self, servers: &[SocketAddr], timeout: Duration) -> Vec<Reflection> {
        let mut answers = self.answers.lock().await;
        while answers.try_recv().is_ok() {}
        let mut asks: Vec<(SocketAddr, [u8; 12])> = Vec::new();
        for s in servers.iter().take(4) {
            let mut tx = [0u8; 12];
            if getrandom::fill(&mut tx).is_err() {
                continue;
            }
            asks.push((*s, tx));
        }
        let mut out: Vec<Reflection> = Vec::new();
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        let mut resend = tokio::time::interval(Duration::from_millis(300));
        while out.len() < asks.len() {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                _ = resend.tick() => {
                    for (s, tx) in &asks {
                        if !out.iter().any(|r| r.server == *s) {
                            self.socket.send_raw(*s, &stun::binding_request(tx));
                        }
                    }
                }
                got = answers.recv() => {
                    let Some((from, data)) = got else { break };
                    for (s, tx) in &asks {
                        let fresh = stun::unmap(from) == stun::unmap(*s) && !out.iter().any(|r| r.server == *s);
                        if let Some(mapped) = stun::parse_binding_response(&data, tx).filter(|_| fresh) {
                            out.push(Reflection { server: *s, mapped });
                        }
                    }
                }
            }
        }
        out
    }
}
