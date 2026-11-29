//! The punch datagrams (docs/overlay-network.md §9.2): sent from the QUIC socket toward a caller's candidates so this
//! side's NAT opens a mapping and a filter entry for them, while the caller sends QUIC Initials the other way. The
//! datagram is `00 "FSPUNCH"` and the attempt's 16-byte nonce; its first byte has QUIC's fixed bit clear, so every
//! QUIC stack discards it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::socket::OverlaySocket;

pub const MAGIC: [u8; 8] = [0x00, 0x46, 0x53, 0x50, 0x55, 0x4e, 0x43, 0x48];
/// One round toward every target this often, for at most the window.
pub const PACE: Duration = Duration::from_millis(100);

#[must_use]
pub fn datagram(nonce: &[u8; 16]) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&MAGIC);
    out[8..].copy_from_slice(nonce);
    out
}

/// Send punch datagrams toward every target, paced, until `window` ends. Returns at once; runs in the background.
pub fn start(
    socket: Arc<OverlaySocket>,
    targets: Vec<SocketAddr>,
    nonce: [u8; 16],
    window: Duration,
) {
    let d = datagram(&nonce);
    tokio::spawn(async move {
        let end = tokio::time::Instant::now()
            .checked_add(window)
            .unwrap_or_else(tokio::time::Instant::now);
        let mut tick = tokio::time::interval(PACE);
        while tokio::time::Instant::now() < end {
            tick.tick().await;
            for t in &targets {
                socket.send_raw(*t, &d);
            }
        }
    });
}
