/**
 * The overlay network, milestone 2 (docs/overlay-network.md §9): QUIC over UDP after hole punching.
 *
 * Everything here is pure and shared with the phones (vectors in test-vectors/overlay/punch.json):
 *
 *   - the STUN Binding codec (RFC 8489, Binding only) the relays answer on their UDP echo ports, and the reading of
 *     two answers as the NAT's mapping behaviour (RFC 4787: the same mapping toward two destinations, or not);
 *   - candidates (host and server-reflexive) and the rules that keep loopback, link-local, CGNAT and overlay
 *     addresses out of them;
 *   - the punch offer and answer, exchanged only over a channel already authenticated end to end (the relayed TLS to
 *     the box behind the paired-session gate, inside pq-session when strict; the sibling channel box to box). `.com`
 *     never sees a candidate;
 *   - the outer QUIC key binding: the QUIC endpoint's certificate key, signed by the node's own Ed25519 key, so a
 *     peer checks the outer handshake against the overlay address it dialed before a byte of the inner TLS moves:
 *
 *       flagship/overlay-quic-key/v1|<role>|<nodeKeyHex>|<spkiSha256>|<issuedAt>|<expiresAt>
 *
 *   - the plan (which of the peer's candidates to send to, or why not to try);
 *   - the owner's opt-in to show strangers a direct path (§10), a sensitive order per server:
 *
 *       flagship/overlay-stranger-direct/v1|<serverDomain>|<on|off>|<issuedAt>
 */
import { sha256 } from "@noble/hashes/sha256";
import { ed } from "./edSync.js";
import { classifyAddress, isPublicAddress } from "./addressPolicy.js";
import { canonicalIp, parseIp } from "./directAccess.js";
import { hex, legacyFieldGuard, resolveMsgSigner, type MsgSigner } from "./canonicalBase.js";
import { isLanAddress } from "./lanHint.js";
import { hexToBytes } from "./webEnvelope.js";
import { checkOverlayAddress, isOverlayAddress, mayShowAddress, type OverlayRole, OVERLAY_ROLES, type PeerPathPolicy } from "./overlay.js";
import type { Bytes, Keypair } from "./types.js";

export const OVERLAY_QUIC_ALPN = "flagship-overlay/1";
export const TAG_OVERLAY_QUIC_KEY = "flagship/overlay-quic-key/v1";
export const TAG_OVERLAY_STRANGER = "flagship/overlay-stranger-direct/v1";
export const TAG_OVERLAY_PUNCH_OFFER = "flagship/overlay-punch-offer/v1";
/** Simultaneous open lasts at most this long; the request takes the relay meanwhile (§9.2). */
export const OVERLAY_PUNCH_WINDOW_MS = 3000;
export const OVERLAY_MAX_CANDIDATES = 8;
/** An outer QUIC key is good for a day at most; the box makes a new one at every start. */
export const OVERLAY_QUIC_KEY_MAX_TTL_MS = 24 * 60 * 60_000;
/** The datagram the answering side sends toward the caller's candidates to open its own NAT. Its first byte has
 *  QUIC's fixed bit clear, so every QUIC stack discards it (RFC 9000 §17). */
export const OVERLAY_PUNCH_MAGIC = Uint8Array.of(0x00, 0x46, 0x53, 0x50, 0x55, 0x4e, 0x43, 0x48); // 00 "FSPUNCH"
const SKEW_MS = 5 * 60_000;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX_SIG = /^[0-9a-f]{128}$/;

// ---- STUN Binding (RFC 8489 §5, §6, §14.2) -----------------------------------------------------------------------

export const STUN_MAGIC_COOKIE = 0x2112a442;
const BINDING_REQUEST = 0x0001;
const BINDING_SUCCESS = 0x0101;
const ATTR_MAPPED_ADDRESS = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS = 0x0020;
/** A request bigger than this is not a Binding request a client of ours sends; the echo never answers it. */
export const STUN_MAX_REQUEST = 548;

/** A Binding request with no attributes. */
export function stunBindingRequest(transactionId: Bytes): Uint8Array {
  if (transactionId.length !== 12) throw new Error("a STUN transaction id is 12 bytes");
  const out = new Uint8Array(20);
  const v = new DataView(out.buffer);
  v.setUint16(0, BINDING_REQUEST);
  v.setUint16(2, 0);
  v.setUint32(4, STUN_MAGIC_COOKIE);
  out.set(transactionId, 8);
  return out;
}

/** The transaction id of a well-formed Binding request (attributes are ignored), else null. What the echo answers. */
export function stunRequestTransactionId(packet: Bytes): Uint8Array | null {
  if (packet.length < 20 || packet.length > STUN_MAX_REQUEST) return null;
  const v = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  if (v.getUint16(0) !== BINDING_REQUEST || v.getUint32(4) !== STUN_MAGIC_COOKIE) return null;
  const len = v.getUint16(2);
  if (len % 4 !== 0 || len + 20 !== packet.length) return null;
  return Uint8Array.from(packet.subarray(8, 20));
}

/** An IPv4-mapped IPv6 source (a dual-stack socket's view of an IPv4 peer) as the IPv4 it is. */
export function unmapIpv4(address: string): string {
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(address);
  return m ? m[1]! : address;
}

/** The Binding success response naming the source the echo saw, as XOR-MAPPED-ADDRESS. */
export function stunBindingResponse(transactionId: Bytes, address: string, port: number): Uint8Array {
  if (transactionId.length !== 12) throw new Error("a STUN transaction id is 12 bytes");
  const ip = parseIp(unmapIpv4(address));
  if (!ip || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("bad mapped address");
  const alen = ip.family === 4 ? 8 : 20;
  const out = new Uint8Array(20 + 4 + alen);
  const v = new DataView(out.buffer);
  v.setUint16(0, BINDING_SUCCESS);
  v.setUint16(2, 4 + alen);
  v.setUint32(4, STUN_MAGIC_COOKIE);
  out.set(transactionId, 8);
  v.setUint16(20, ATTR_XOR_MAPPED_ADDRESS);
  v.setUint16(22, alen);
  out[24] = 0;
  out[25] = ip.family === 4 ? 0x01 : 0x02;
  v.setUint16(26, port ^ (STUN_MAGIC_COOKIE >>> 16));
  const mask = new Uint8Array(16);
  new DataView(mask.buffer).setUint32(0, STUN_MAGIC_COOKIE);
  mask.set(transactionId, 4);
  for (let i = 0; i < ip.bytes.length; i++) out[28 + i] = ip.bytes[i]! ^ mask[i]!;
  return out;
}

export interface MappedAddress {
  address: string;
  port: number;
}

/** The mapped address in a Binding success response for [transactionId]; null for anything else. Never throws. */
export function parseStunBindingResponse(packet: Bytes, transactionId: Bytes): MappedAddress | null {
  try {
    if (packet.length < 20 || transactionId.length !== 12) return null;
    const v = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    if (v.getUint16(0) !== BINDING_SUCCESS || v.getUint32(4) !== STUN_MAGIC_COOKIE) return null;
    const len = v.getUint16(2);
    if (len % 4 !== 0 || len + 20 !== packet.length) return null;
    for (let i = 0; i < 12; i++) if (packet[8 + i] !== transactionId[i]) return null;
    let at = 20;
    let plain: MappedAddress | null = null;
    while (at + 4 <= packet.length) {
      const type = v.getUint16(at);
      const alen = v.getUint16(at + 2);
      const body = at + 4;
      if (body + alen > packet.length) return null;
      if (type === ATTR_XOR_MAPPED_ADDRESS || type === ATTR_MAPPED_ADDRESS) {
        const fam = packet[body + 1];
        const size = fam === 0x01 ? 4 : fam === 0x02 ? 16 : 0;
        if (size === 0 || alen !== 4 + size) return null;
        let port = v.getUint16(body + 2);
        const bytes = Uint8Array.from(packet.subarray(body + 4, body + 4 + size));
        if (type === ATTR_XOR_MAPPED_ADDRESS) {
          port ^= STUN_MAGIC_COOKIE >>> 16;
          const mask = new Uint8Array(16);
          new DataView(mask.buffer).setUint32(0, STUN_MAGIC_COOKIE);
          mask.set(transactionId, 4);
          for (let i = 0; i < size; i++) bytes[i] = bytes[i]! ^ mask[i]!;
        }
        const address = canonicalIp(size === 4 ? Array.from(bytes).join(".") : formatV6(bytes));
        if (!address || port === 0) return null;
        if (type === ATTR_XOR_MAPPED_ADDRESS) return { address, port };
        plain = { address, port };
      }
      at = body + alen + ((4 - (alen % 4)) % 4);
    }
    return plain;
  } catch {
    return null;
  }
}

function formatV6(b: Uint8Array): string {
  const g: string[] = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i]! << 8) | b[i + 1]!).toString(16));
  return g.join(":");
}

// ---- NAT mapping (RFC 4787 §4.1) ---------------------------------------------------------------------------------

/**
 * `independent`: the NAT kept one mapping toward two different echo endpoints (or there is no NAT), so a peer can
 * reach the reflexive address; `dependent`: the mapping changed with the destination (a symmetric NAT), so punching
 * through it is unlikely and the relay is used; `unknown`: fewer than two answers.
 */
export type NatMapping = "independent" | "dependent" | "unknown";
export const NAT_MAPPINGS: readonly NatMapping[] = ["independent", "dependent", "unknown"];

export interface EchoAnswer {
  /** The echo endpoint asked, `host:port`: two answers count only from two different endpoints. */
  server: string;
  mapped: MappedAddress;
}

export function classifyNatMapping(answers: readonly EchoAnswer[]): NatMapping {
  const byServer = new Map<string, MappedAddress>();
  for (const a of answers) if (!byServer.has(a.server)) byServer.set(a.server, a.mapped);
  const seen = [...byServer.values()];
  if (seen.length < 2) return "unknown";
  const first = seen[0]!;
  return seen.every((m) => m.address === first.address && m.port === first.port) ? "independent" : "dependent";
}

// ---- candidates --------------------------------------------------------------------------------------------------

export type OverlayCandidateKind = "host" | "srflx";

export interface OverlayCandidate {
  kind: OverlayCandidateKind;
  address: string;
  port: number;
}

export type CandidateProblem = "malformed" | "bad-port" | "non-canonical" | "overlay-address" | "special-address" | "srflx-not-public";

/**
 * Null when the candidate may be offered or dialed. A host candidate is a LAN address (RFC 1918, ULA) or a public
 * one; a server-reflexive one is public. Loopback, link-local, CGNAT, multicast, documentation, IPv4-mapped and
 * overlay addresses never are: a candidate must never steer a peer to itself, its own network's gateway or a name.
 */
export function candidateProblem(c: unknown): CandidateProblem | null {
  if (!c || typeof c !== "object" || Array.isArray(c)) return "malformed";
  const o = c as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== 3 || !["kind", "address", "port"].every((k) => keys.includes(k))) return "malformed";
  if ((o.kind !== "host" && o.kind !== "srflx") || typeof o.address !== "string" || typeof o.port !== "number") return "malformed";
  if (!Number.isInteger(o.port) || o.port < 1 || o.port > 65535) return "bad-port";
  const canon = canonicalIp(o.address);
  if (!canon) return "malformed";
  if (canon !== o.address) return "non-canonical";
  if (isOverlayAddress(canon)) return "overlay-address";
  if (o.kind === "srflx") return isPublicAddress(canon) ? null : "srflx-not-public";
  return isPublicAddress(canon) || isLanAddress(canon) ? null : "special-address";
}

/** The candidates a node may offer from what it knows: deduplicated, the bad ones dropped, at most eight. */
export function offerableCandidates(cands: readonly OverlayCandidate[]): OverlayCandidate[] {
  const out: OverlayCandidate[] = [];
  const seen = new Set<string>();
  for (const c of cands) {
    if (candidateProblem(c) !== null) continue;
    const key = `${c.kind}|${c.address}|${c.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ kind: c.kind, address: c.address, port: c.port });
    if (out.length === OVERLAY_MAX_CANDIDATES) break;
  }
  return out;
}

const familyOf = (a: string): 4 | 6 => (a.includes(":") ? 6 : 4);

export interface PunchSide {
  candidates: readonly OverlayCandidate[];
  mapping: NatMapping;
}

export type PunchPlan = { try: true; targets: OverlayCandidate[] } | { try: false; reason: "no-candidates" | "symmetric-nat" };

/**
 * Which of the remote side's candidates to send to. Only families the local side has a candidate in; private host
 * candidates first (both ends may be on one LAN, which no NAT spoils), then reflexive, then public host ones. A
 * reflexive candidate is useless when either NAT maps per destination; the private and public host candidates are
 * still worth trying (nothing maps them).
 */
export function planPunch(local: PunchSide, remote: PunchSide): PunchPlan {
  const mine = offerableCandidates(local.candidates);
  const theirs = offerableCandidates(remote.candidates);
  const families = new Set(mine.map((c) => familyOf(c.address)));
  const usable = theirs.filter((c) => families.has(familyOf(c.address)));
  const privateHosts = usable.filter((c) => c.kind === "host" && !isPublicAddress(c.address));
  const reflexive = usable.filter((c) => c.kind === "srflx");
  const publicHosts = usable.filter((c) => c.kind === "host" && isPublicAddress(c.address));
  const symmetric = local.mapping === "dependent" || remote.mapping === "dependent";
  const targets = [...privateHosts, ...(symmetric ? [] : reflexive), ...publicHosts];
  if (targets.length > 0) return { try: true, targets };
  if (symmetric && reflexive.length > 0) return { try: false, reason: "symmetric-nat" };
  return { try: false, reason: "no-candidates" };
}

// ---- the outer QUIC key -------------------------------------------------------------------------------------------

export interface OverlayQuicKey {
  role: OverlayRole;
  /** The node's Ed25519 key (a box's STK, a device's account device key), 64 lowercase hex. */
  nodeKeyHex: string;
  /** SHA-256 of the QUIC certificate's SubjectPublicKeyInfo (DER), 64 lowercase hex. */
  spkiSha256: string;
  issuedAt: number;
  expiresAt: number;
}

export function canonicalOverlayQuicKey(k: OverlayQuicKey): Bytes {
  if (!OVERLAY_ROLES.includes(k.role) || !HEX64.test(k.nodeKeyHex) || !HEX64.test(k.spkiSha256)) throw new Error("overlay-quic-key: bad field");
  if (!Number.isSafeInteger(k.issuedAt) || !Number.isSafeInteger(k.expiresAt)) throw new Error("overlay-quic-key: times must be integers");
  return new TextEncoder().encode([TAG_OVERLAY_QUIC_KEY, k.role, k.nodeKeyHex, k.spkiSha256, String(k.issuedAt), String(k.expiresAt)].join("|"));
}

/** Signed by the node's own key (on a box, through keyd). */
export function signOverlayQuicKey(k: OverlayQuicKey, identity: MsgSigner): Bytes {
  return resolveMsgSigner(identity)(canonicalOverlayQuicKey(k));
}

export function parseOverlayQuicKey(raw: unknown): OverlayQuicKey | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  const keys = ["role", "nodeKeyHex", "spkiSha256", "issuedAt", "expiresAt"];
  const have = Object.keys(o);
  if (have.length !== keys.length || !keys.every((k) => have.includes(k))) return null;
  if (typeof o.role !== "string" || !OVERLAY_ROLES.includes(o.role as OverlayRole)) return null;
  if (typeof o.nodeKeyHex !== "string" || !HEX64.test(o.nodeKeyHex) || typeof o.spkiSha256 !== "string" || !HEX64.test(o.spkiSha256)) return null;
  if (!Number.isSafeInteger(o.issuedAt) || !Number.isSafeInteger(o.expiresAt)) return null;
  return { role: o.role as OverlayRole, nodeKeyHex: o.nodeKeyHex, spkiSha256: o.spkiSha256, issuedAt: o.issuedAt as number, expiresAt: o.expiresAt as number };
}

export type QuicPeerRefusal = "malformed" | "key-mismatch" | "bad-signature" | "expired" | "spki-mismatch";

/**
 * What a dialer checks once the outer QUIC handshake has shown it a certificate, before it opens the stream that
 * carries the inner TLS. In order: the binding reads (`malformed`); it names the key the dialer already trusts for
 * this peer and that key derives the overlay address it dialed (`key-mismatch`); the node's key signed it
 * (`bad-signature`); it is in its lifetime, at most a day (`expired`); the certificate the handshake showed is the one
 * it names (`spki-mismatch`).
 */
export function checkOverlayQuicPeer(args: {
  binding: unknown;
  signatureHex: unknown;
  dialedAddress: string;
  role: OverlayRole;
  trustedKeyHex: string;
  presentedSpkiSha256: string;
  now: number;
}): QuicPeerRefusal | null {
  const k = parseOverlayQuicKey(args.binding);
  if (!k || typeof args.signatureHex !== "string" || !HEX_SIG.test(args.signatureHex)) return "malformed";
  if (k.role !== args.role || k.nodeKeyHex !== args.trustedKeyHex.toLowerCase()) return "key-mismatch";
  const nodeKey = hexToBytes(k.nodeKeyHex);
  if (checkOverlayAddress(args.dialedAddress, k.role, nodeKey) !== null) return "key-mismatch";
  let ok = false;
  try {
    ok = ed.verify(hexToBytes(args.signatureHex), canonicalOverlayQuicKey(k), nodeKey);
  } catch {
    ok = false;
  }
  if (!ok) return "bad-signature";
  if (k.expiresAt <= k.issuedAt || k.expiresAt - k.issuedAt > OVERLAY_QUIC_KEY_MAX_TTL_MS) return "expired";
  if (args.now + SKEW_MS < k.issuedAt || args.now >= k.expiresAt) return "expired";
  if (args.presentedSpkiSha256.toLowerCase() !== k.spkiSha256) return "spki-mismatch";
  return null;
}

// ---- the punch offer and answer ----------------------------------------------------------------------------------

/** The caller's half, posted to the box (`POST /api/overlay/punch`) or to a sibling over an authenticated channel. */
export interface PunchOffer {
  v: 1;
  /** 16 random bytes, lowercase hex: names this attempt in the answer and in the box's punch datagrams. */
  nonce: string;
  candidates: OverlayCandidate[];
  mapping: NatMapping;
}

export type PunchRefusal = "not-available" | "stranger-ip-hidden" | "no-candidates" | "symmetric-nat" | "busy";

export type PunchAnswer =
  | {
      v: 1;
      nonce: string;
      candidates: OverlayCandidate[];
      mapping: NatMapping;
      quicKey: { binding: OverlayQuicKey; signatureHex: string };
      windowMs: number;
    }
  | { v: 1; nonce: string; refused: PunchRefusal };

const exact = (o: Record<string, unknown>, keys: string[]) => {
  const have = Object.keys(o);
  return have.length === keys.length && keys.every((k) => have.includes(k));
};

function parseCandidates(raw: unknown): OverlayCandidate[] | null {
  if (!Array.isArray(raw) || raw.length > OVERLAY_MAX_CANDIDATES) return null;
  const out: OverlayCandidate[] = [];
  for (const c of raw) {
    if (candidateProblem(c) !== null) return null;
    const o = c as OverlayCandidate;
    out.push({ kind: o.kind, address: o.address, port: o.port });
  }
  return out;
}

/** Exactly the offer's fields, every candidate passing {@link candidateProblem}; null otherwise. */
export function parsePunchOffer(raw: unknown): PunchOffer | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (!exact(o, ["v", "nonce", "candidates", "mapping"]) || o.v !== 1) return null;
  if (typeof o.nonce !== "string" || !HEX32.test(o.nonce)) return null;
  if (typeof o.mapping !== "string" || !NAT_MAPPINGS.includes(o.mapping as NatMapping)) return null;
  const candidates = parseCandidates(o.candidates);
  if (!candidates) return null;
  return { v: 1, nonce: o.nonce, candidates, mapping: o.mapping as NatMapping };
}

/**
 * The offer's bytes, for a signature that carries it (box to box, the app-copy fetch envelope names their SHA-256):
 * `flagship/overlay-punch-offer/v1|<nonce>|<mapping>|<kind>/<address>/<port>,...` in the offer's order. Throws on an
 * offer {@link parsePunchOffer} would refuse.
 */
export function canonicalPunchOffer(offer: PunchOffer): Bytes {
  const o = parsePunchOffer(offer);
  if (!o) throw new Error("overlay-punch-offer: not a valid offer");
  const cands = o.candidates.map((c) => `${c.kind}/${c.address}/${c.port}`).join(",");
  return new TextEncoder().encode([TAG_OVERLAY_PUNCH_OFFER, o.nonce, o.mapping, cands].join("|"));
}

export function punchOfferSha256(offer: PunchOffer): string {
  return hex(sha256(canonicalPunchOffer(offer)));
}

const REFUSALS: readonly PunchRefusal[] = ["not-available", "stranger-ip-hidden", "no-candidates", "symmetric-nat", "busy"];

export function parsePunchAnswer(raw: unknown): PunchAnswer | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (o.v !== 1 || typeof o.nonce !== "string" || !HEX32.test(o.nonce)) return null;
  if ("refused" in o) {
    if (!exact(o, ["v", "nonce", "refused"]) || !REFUSALS.includes(o.refused as PunchRefusal)) return null;
    return { v: 1, nonce: o.nonce, refused: o.refused as PunchRefusal };
  }
  if (!exact(o, ["v", "nonce", "candidates", "mapping", "quicKey", "windowMs"])) return null;
  if (typeof o.mapping !== "string" || !NAT_MAPPINGS.includes(o.mapping as NatMapping)) return null;
  if (!Number.isInteger(o.windowMs) || (o.windowMs as number) < 0 || (o.windowMs as number) > OVERLAY_PUNCH_WINDOW_MS) return null;
  const candidates = parseCandidates(o.candidates);
  const q = o.quicKey as Record<string, unknown> | null;
  if (!candidates || !q || typeof q !== "object" || !exact(q, ["binding", "signatureHex"])) return null;
  const binding = parseOverlayQuicKey(q.binding);
  if (!binding || typeof q.signatureHex !== "string" || !HEX_SIG.test(q.signatureHex)) return null;
  return { v: 1, nonce: o.nonce, candidates, mapping: o.mapping as NatMapping, quicKey: { binding, signatureHex: q.signatureHex }, windowMs: o.windowMs as number };
}

/** The punch datagram for [nonce] (16 bytes). */
export function punchDatagram(nonceHex: string): Uint8Array {
  if (!HEX32.test(nonceHex)) throw new Error("a punch nonce is 16 bytes of lowercase hex");
  const out = new Uint8Array(OVERLAY_PUNCH_MAGIC.length + 16);
  out.set(OVERLAY_PUNCH_MAGIC, 0);
  out.set(hexToBytes(nonceHex), OVERLAY_PUNCH_MAGIC.length);
  return out;
}

// ---- the owner's opt-in for strangers (§10) -----------------------------------------------------------------------

export interface OverlayStrangerOrder {
  serverDomain: string;
  enabled: boolean;
  issuedAt: number;
}

export function canonicalOverlayStrangerOrder(o: OverlayStrangerOrder): Bytes {
  legacyFieldGuard("serverDomain", o.serverDomain);
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt <= 0) throw new Error("overlay-stranger order: issuedAt must be a positive integer");
  return new TextEncoder().encode([TAG_OVERLAY_STRANGER, o.serverDomain, o.enabled ? "on" : "off", String(o.issuedAt)].join("|"));
}

/** Signed with the sensitive-order key (admin root; the IRK only on a box that pins none), behind a fresh biometric. */
export function signOverlayStrangerOrder(o: OverlayStrangerOrder, key: Keypair): Bytes {
  return ed.sign(canonicalOverlayStrangerOrder(o), key.privateKey);
}

export function verifyOverlayStrangerOrder(o: OverlayStrangerOrder, sig: Bytes, pub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalOverlayStrangerOrder(o), pub);
  } catch {
    return false;
  }
}

export function parseOverlayStrangerOrder(raw: unknown): OverlayStrangerOrder | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (!exact(o, ["serverDomain", "enabled", "issuedAt"])) return null;
  if (typeof o.serverDomain !== "string" || o.serverDomain.length === 0 || o.serverDomain.length > 253 || o.serverDomain.includes("|")) return null;
  if (typeof o.enabled !== "boolean" || !Number.isSafeInteger(o.issuedAt) || (o.issuedAt as number) <= 0) return null;
  return { serverDomain: o.serverDomain, enabled: o.enabled, issuedAt: o.issuedAt as number };
}

export function overlayStrangerOrderSha256(o: OverlayStrangerOrder): string {
  return hex(sha256(canonicalOverlayStrangerOrder(o)));
}

// ---- calls (§9.5) -------------------------------------------------------------------------------------------------

export type IceCandidateType = "host" | "srflx" | "relay";

/** The ICE candidate types a call may carry: host and server-reflexive only where the picker would show an address. */
export function callIceCandidateTypes(policy: PeerPathPolicy): IceCandidateType[] {
  return mayShowAddress(policy) ? ["host", "srflx", "relay"] : ["relay"];
}

export type CallCandidateRefusal = "candidate-malformed" | "candidate-type" | "candidate-address";

/**
 * One `candidate:` line (the SDP attribute with or without `a=`, or a trickled candidate) against the allowed types.
 * A loopback host candidate is allowed under any policy: the callee phone gathers only that one, behind its own TURN
 * responder (docs/voici-calls.md §4), and it shows nobody an address.
 * A host candidate's address must be a LAN or public address, or a browser's mDNS name (`<uuid>.local`); a
 * server-reflexive one public. Peer-reflexive candidates are learnt from checks, never signalled, so never allowed.
 */
export function checkCallCandidate(line: string, allowed: readonly IceCandidateType[]): CallCandidateRefusal | null {
  const body = line.startsWith("a=") ? line.slice(2) : line;
  const m = /^candidate:\S+ \d+ (?:udp|tcp) \d+ (\S+) (\d+) typ (host|srflx|prflx|relay)(?: .*)?$/i.exec(body);
  if (!m) return "candidate-malformed";
  const address = m[1]!;
  const type = m[3]!.toLowerCase();
  if (type === "host" && classifyAddress(address) === "loopback") return null;
  if (type === "prflx" || !(allowed as readonly string[]).includes(type)) return "candidate-type";
  if (type === "relay") return null;
  const mdns = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.local$/i.test(address);
  if (type === "host" && mdns) return null;
  const canon = canonicalIp(address);
  if (!canon || isOverlayAddress(canon)) return "candidate-address";
  if (type === "srflx") return isPublicAddress(canon) ? null : "candidate-address";
  const cls = classifyAddress(canon);
  return cls === "public" || isLanAddress(canon) ? null : "candidate-address";
}

/** Every `a=candidate:` line of an SDP against the allowed types; null when all pass (or there are none). */
export function checkCallSdpCandidates(sdp: string, allowed: readonly IceCandidateType[]): CallCandidateRefusal | null {
  for (const l of sdp.split(/\r?\n/)) {
    if (!l.startsWith("a=candidate:")) continue;
    const r = checkCallCandidate(l, allowed);
    if (r) return r;
  }
  return null;
}
