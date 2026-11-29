//! The overlay's UDP path on the box (docs/overlay-network.md §9).
//!
//! One UDP socket carries everything, so the NAT mapping a peer punches toward is the one the QUIC connection uses:
//!
//! - the STUN Binding client that learns this socket's reflexive address from the relays' echo ([`socket`]);
//! - the punch datagrams sent toward a caller's candidates to open this side's NAT ([`punch`]);
//! - QUIC v1 (quinn), whose outer handshake shows an ephemeral P-256 certificate the box's STK vouches for
//!   (`flagship/overlay-quic-key/v1`, signed by the daemon through keyd); ALPN `flagship-overlay/1` ([`quic`]).
//!
//! Each bidirectional stream carries exactly what the relay carries: the bytes of one TLS connection to the box's own
//! loopback TLS server, which ends it as it ends every other path. The outer QUIC protects the path; the inner TLS
//! (and pq-session inside it) is the security boundary.

pub mod cert;
pub mod control;
#[cfg(test)]
mod natsim;
pub mod punch;
pub mod quic;
pub mod socket;

pub const ALPN: &[u8] = b"flagship-overlay/1";
/// Simultaneous open lasts at most this long (§9.2).
pub const PUNCH_WINDOW_MS: u64 = 3000;
