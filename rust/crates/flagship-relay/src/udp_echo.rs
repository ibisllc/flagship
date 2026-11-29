//! The UDP address echo (docs/overlay-network.md §9.2): a STUN Binding responder (RFC 8489, Binding only) on one or
//! two UDP ports. A box or a phone asks two echo endpoints from the socket it will punch from and compares the
//! answers: one mapping toward both means its NAT keeps a mapping per source (punching may work), two mean it maps
//! per destination (the relay is used). The answer is the source address the datagram arrived from, nothing else:
//! the echo keeps no state beyond a per-address rate limit and never forwards anything.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use flagship_protocol::stun;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Answers one source address may get in one window. A client asks a handful of times per network change.
pub const MAX_PER_WINDOW: u32 = 40;
pub const WINDOW: Duration = Duration::from_secs(10);
/// Sources tracked at once; past this the table starts over (a flood can then only buy one window per address).
pub const MAX_TRACKED: usize = 50_000;

/// A fixed-window count per source address.
#[derive(Debug, Default)]
pub struct EchoLimiter {
    seen: HashMap<IpAddr, (Instant, u32)>,
}

impl EchoLimiter {
    /// Whether to answer `ip` at `now`, counting this one.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.seen.len() >= MAX_TRACKED && !self.seen.contains_key(&ip) {
            self.seen.clear();
        }
        let entry = self.seen.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_PER_WINDOW {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
}

/// The answer to one datagram, or `None` when it isn't a Binding request.
#[must_use]
pub fn answer(packet: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let txid = stun::request_transaction_id(packet)?;
    Some(stun::binding_response(&txid, from))
}

#[derive(Debug)]
pub struct RunningUdpEcho {
    pub addrs: Vec<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningUdpEcho {
    pub fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

fn bind_text(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Bind every port on `host` and answer on each until shut down. One limiter is shared by all ports.
///
/// # Errors
/// A port that can't be bound.
pub async fn start(host: &str, ports: &[u16]) -> std::io::Result<RunningUdpEcho> {
    let limiter = Arc::new(Mutex::new(EchoLimiter::default()));
    let mut addrs = Vec::new();
    let mut tasks = Vec::new();
    for &port in ports {
        let sock = UdpSocket::bind(bind_text(host, port)).await?;
        addrs.push(sock.local_addr()?);
        let limiter = Arc::clone(&limiter);
        tasks.push(tokio::spawn(async move {
            let mut buf = [0u8; stun::MAX_REQUEST + 1];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                let Some(reply) = buf.get(..n).and_then(|p| answer(p, from)) else {
                    continue;
                };
                if !limiter.lock().await.allow(from.ip(), Instant::now()) {
                    continue;
                }
                let _ = sock.send_to(&reply, from).await;
            }
        }));
    }
    Ok(RunningUdpEcho { addrs, tasks })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn the_limiter_counts_per_source_per_window() {
        let mut l = EchoLimiter::default();
        let a = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let b = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
        let t = Instant::now();
        for _ in 0..MAX_PER_WINDOW {
            assert!(l.allow(a, t));
        }
        assert!(!l.allow(a, t));
        assert!(l.allow(b, t));
        assert!(l.allow(a, t + WINDOW));
    }

    #[test]
    fn only_binding_requests_are_answered() {
        let from: SocketAddr = "93.184.216.34:40000".parse().unwrap();
        let tx = [7u8; 12];
        let reply = answer(&stun::binding_request(&tx), from).unwrap();
        assert_eq!(stun::parse_binding_response(&reply, &tx), Some(from));
        assert!(answer(&reply, from).is_none());
        assert!(answer(b"GET / HTTP/1.1\r\n\r\n", from).is_none());
    }

    #[tokio::test]
    async fn two_ports_answer_with_the_source_they_saw() {
        let echo = start("127.0.0.1", &[0, 0]).await.unwrap();
        assert_eq!(echo.addrs.len(), 2);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = client.local_addr().unwrap();
        for (i, to) in echo.addrs.iter().enumerate() {
            let tx = [u8::try_from(i).unwrap(); 12];
            client
                .send_to(&stun::binding_request(&tx), to)
                .await
                .unwrap();
            let mut buf = [0u8; 128];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stun::parse_binding_response(&buf[..n], &tx), Some(me));
        }
        echo.shutdown();
    }
}
