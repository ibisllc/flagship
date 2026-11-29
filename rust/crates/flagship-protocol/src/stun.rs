//! STUN Binding (RFC 8489 §5, §6, §14.2), the only STUN the overlay speaks (docs/overlay-network.md §9.2): the relays
//! answer a Binding request on their UDP echo ports with the source address they saw, and a node reads two answers
//! to learn whether its NAT maps per destination. Mirrors `packages/protocol/src/overlayPunch.ts`; pinned by
//! `packages/protocol/test-vectors/overlay/punch.json` (`stun`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC_COOKIE: u32 = 0x2112_a442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// A request bigger than this is not one a Flagship client sends; the echo never answers it.
pub const MAX_REQUEST: usize = 548;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at.checked_add(1)?)?,
    ]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ]))
}

/// A Binding request with no attributes.
#[must_use]
pub fn binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out[8..].copy_from_slice(txid);
    out
}

/// The transaction id of a well-formed Binding request (attributes ignored), else `None`. What the echo answers.
#[must_use]
pub fn request_transaction_id(packet: &[u8]) -> Option<[u8; 12]> {
    if packet.len() < 20 || packet.len() > MAX_REQUEST {
        return None;
    }
    if be16(packet, 0)? != BINDING_REQUEST || be32(packet, 4)? != MAGIC_COOKIE {
        return None;
    }
    let len = usize::from(be16(packet, 2)?);
    if len % 4 != 0 || len.checked_add(20)? != packet.len() {
        return None;
    }
    packet.get(8..20)?.try_into().ok()
}

/// An IPv4-mapped IPv6 source (a dual-stack socket's view of an IPv4 peer) as the IPv4 it is.
#[must_use]
pub fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

fn mask(txid: &[u8; 12]) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m[4..].copy_from_slice(txid);
    m
}

/// The Binding success response naming `seen` as XOR-MAPPED-ADDRESS.
#[must_use]
pub fn binding_response(txid: &[u8; 12], seen: SocketAddr) -> Vec<u8> {
    let seen = unmap(seen);
    let (family, ip): (u8, Vec<u8>) = match seen.ip() {
        IpAddr::V4(a) => (0x01, a.octets().to_vec()),
        IpAddr::V6(a) => (0x02, a.octets().to_vec()),
    };
    let alen: u16 = if family == 0x01 { 8 } else { 20 };
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(alen.saturating_add(4)).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&alen.to_be_bytes());
    out.push(0);
    out.push(family);
    let cookie_hi = u16::try_from(MAGIC_COOKIE >> 16).unwrap_or(0);
    out.extend_from_slice(&(seen.port() ^ cookie_hi).to_be_bytes());
    let m = mask(txid);
    out.extend(ip.iter().zip(m.iter()).map(|(a, b)| a ^ b));
    out
}

/// The mapped address in a Binding success response for `txid`; `None` for anything else.
#[must_use]
pub fn parse_binding_response(packet: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 || be16(packet, 0)? != BINDING_SUCCESS || be32(packet, 4)? != MAGIC_COOKIE
    {
        return None;
    }
    let len = usize::from(be16(packet, 2)?);
    if len % 4 != 0 || len.checked_add(20)? != packet.len() || packet.get(8..20)? != txid.as_slice()
    {
        return None;
    }
    let mut at = 20usize;
    let mut plain = None;
    while at.checked_add(4)? <= packet.len() {
        let kind = be16(packet, at)?;
        let alen = usize::from(be16(packet, at.checked_add(2)?)?);
        let body = at.checked_add(4)?;
        let value = packet.get(body..body.checked_add(alen)?)?;
        if kind == ATTR_XOR_MAPPED_ADDRESS || kind == ATTR_MAPPED_ADDRESS {
            let size = match value.get(1)? {
                0x01 => 4usize,
                0x02 => 16usize,
                _ => return None,
            };
            if alen != size.checked_add(4)? {
                return None;
            }
            let mut port = be16(value, 2)?;
            let mut ip: Vec<u8> = value.get(4..)?.to_vec();
            if kind == ATTR_XOR_MAPPED_ADDRESS {
                port ^= u16::try_from(MAGIC_COOKIE >> 16).ok()?;
                for (b, m) in ip.iter_mut().zip(mask(txid).iter()) {
                    *b ^= m;
                }
            }
            if port == 0 {
                return None;
            }
            let addr = if size == 4 {
                let o: [u8; 4] = ip.as_slice().try_into().ok()?;
                IpAddr::V4(Ipv4Addr::from(o))
            } else {
                let o: [u8; 16] = ip.as_slice().try_into().ok()?;
                IpAddr::V6(Ipv6Addr::from(o))
            };
            let found = unmap(SocketAddr::new(addr, port));
            if kind == ATTR_XOR_MAPPED_ADDRESS {
                return Some(found);
            }
            plain = Some(found);
        }
        at = body.checked_add(alen.checked_next_multiple_of(4)?)?;
    }
    plain
}
