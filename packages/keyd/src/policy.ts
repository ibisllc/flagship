import { assertedIdentity, checkIdentityAssertion, TAG_IDENTITY_HEADER, TAG_INJECT } from "@flagship/protocol";
import { KeydError } from "./wire.js";

/**
 * What the box identity key (STK) may sign. keyd never signs "these bytes": a message must
 * start with one of these purposes (everything before the first `|`), and some purposes carry
 * their own rules. The list is the set of messages the box signs today; a purpose the box
 * should not sign (anything an owner, admin or the account key signs) is not here, so a
 * compromised daemon cannot ask keyd for it.
 */
export const BOX_SIGN_PURPOSES: ReadonlySet<string> = new Set([
  "flagship/install-service/v1",
  // A marketplace listing and the upload of its code bundle (server-daemon marketplace/routes.ts).
  "flagship/marketplace-list/v2",
  "flagship/marketplace-bundle-upload/v1",
  "flagship/update-pull/v1",
  "flagship/secret-request/v1",
  "flagship/tunnel-hello/v2",
  "flagship/daemon-status/v1",
  // The health timer's report (server-daemon healthReporter.ts), hybrid on a strict installation.
  "flagship/box-health/v1",
  // The outbound proxy's lane (server-daemon outboundProxy/lane.ts): a failing proxy's report and the order poll.
  "flagship/box-proxy-lane/v1",
  "flagship/service-invite-list/v1",
  "flagship/service-invite-create-fetch/v1",
  "flagship/service-invite-co-manager/v1",
  "flagship/service-invite-box-revoke/v1",
  "flagship/server-revoke-by-self/v1",
  "flagship/server-migration-attach/v1",
  "flagship/server-migration-ack/v1",
  "flagship/pod-binding/v1",
  "flagship/pb-manifest/v1",
  "flagship/mint-reservation/v1",
  "flagship/lan-hint/v1",
  // Direct access (docs/direct-access-and-domains.md): the hint with public endpoints, and the box naming its
  // own public addresses inside the owner's order. A verifier checks both against that owner-signed order.
  "flagship/lan-hint/v2",
  "flagship/direct-address/v1",
  // The overlay (docs/overlay-network.md §9.3): the STK vouching for the box's outer QUIC key, which a peer checks
  // against the overlay address it dialed before the inner TLS starts.
  "flagship/overlay-quic-key/v1",
  // The box answering its owner's phone on the LAN with .com gone (docs/data-sovereignty.md):
  // names the phone's nonce and the certificate on the wire; classical and hybrid.
  "flagship/rescue-hello/v1",
  "flagship/dns01-publish/v1",
  "flagship/dns01-delete/v1",
  "flagship/box-trust-status/v1",
  "flagship/box-read-token-request/v1",
  "flagship/server-register/v1",
  // Enterprise orgs (docs/enterprise-accounts.md "Org servers", §5.4): an org box registering with its
  // server code, and announcing the X-Wing key the org's key ring seals to.
  "flagship/org-server-register/v1",
  "flagship/org-box-kem/v1",
  // An org box's signed Activity log head (docs/enterprise-accounts.md §11), for the audit export.
  "flagship/org-box-log-head/v1",
  // An org box minting its org read token (docs/account-read-token.md "Org routes").
  "flagship/org-read-token-request/v1",
  "flagship/put-sealed-luks-key/v1",
  "flagship/boot-suspension/v1",
  "flagship/boot-auth/v1",
  // The STK vouching for the box's boot key (packages/protocol/src/bootKey.ts).
  "flagship/boot-key-binding/v1",
  // Architecture v2: the STK binding its ML-DSA-65 key, and the hybrid boot-key binding.
  // Signed with both keys only (`sign.hybrid`; HYBRID_ONLY_PURPOSES).
  "flagship/pq-key-binding/v1",
  "flagship/boot-key-binding/v2",
  // Boot unlock v2 (pq-suites.md §19): the STK vouching for the boot key's ML-DSA half and lease key.
  "flagship/boot-key-binding/v3",
  // The STK vouching for the box's X-Wing receive key (packages/protocol/src/boxKem.ts, pq-suites.md §23).
  "flagship/box-kem-binding/v1",
  // The box's statement that a saved backup's account wrap was made again after a UMK rotation (umkRotation.ts archiveRewrapStatement).
  "flagship/archive-rewrap/v1",
  // The PQ session (pq-suites.md §13): the box answers as the responder, and opens box-to-box
  // sessions (access sync) as the initiator. Hybrid only, naming this box.
  "flagship/pq-session-accept/v1",
  "flagship/pq-session-finish/v1",
  "flagship/inject/v1",
  "flagship/sibling-hello/v1",
  "flagship/sibling-sync/v1",
  "flagship/push-relay/v1",
  "flagship/app-copy-fetch/v1",
  // Live app sync: a standby's hello to its primary (packages/server-daemon/src/appSync/wire.ts).
  "flagship/app-sync-hello/v1",
  // Live app sync: the box asking .com for an app's write lease (protocol appSyncCrown.ts). Hybrid only.
  "flagship/app-sync-crown-request/v1",
  // Cluster backup: a source box's frames to the sibling holding its copy (protocol clusterBackup.ts).
  "flagship/cluster-backup-frame/v1",
  "flagship/pb-http/v1",
  "flagship/app-release/v1",
  "flagship/identity-header/v1",
  "flagship/custom-domain-cert/v1",
  "flagship/pb-checkin/v1",
  "flagship/pb-directory/v1",
  "flagship/pb-tokens/v1",
  "flagship/pb-redeem/v1",
  "flagship/pb-filler-fetch/v1",
  "flagship/pb-filler-proof/v1",
  "flagship/pb-root-deposit/v1",
  // Cross-owner app chat: the box's signature on a frame it carries (packages/server-daemon/src/chat/wire.ts).
  "flagship/chat-wire/v1",
  // The box's own certificate order to .com's issuance service (apps/com/src/certificateIssuance.ts).
  "flagship/certificate-order/v1",
  // The box naming the relay that holds its tunnel (docs/architecture-v2/relay-mesh.md §5.1), signed through
  // signRelayMeshRecord. Only for this box's own key and at most ATTACH_TTL_MS (30 min) long.
  "flagship/relay-attachment/v1",
  // A retail box's claim receipt (docs/retail-box-setup.md §7.6): its own two keys, bound to one claim
  // transcript. Hybrid only.
  "flagship/box-claim-receipt/v1",
  // The server join (pq-suites.md §28.12): the box signs its own `server-join` hop. Hybrid only, the "server" role only.
  "flagship/server-join/v1",
  // The tunnel hello (pq-suites.md §36): the box proves at the relay that it is the server `.com` registered. Hybrid only.
  "flagship/tunnel-hello/v3",
  // Older peer-backup messages that predate the tag convention.
  "pb-put",
  "pb-resp",
  "pb/request-peers/v1",
]);

/** Purposes keyd signs only with both keys (`sign.hybrid`): a classical-only form means nothing. */
export const HYBRID_ONLY_PURPOSES: ReadonlySet<string> = new Set([
  "flagship/pq-key-binding/v1",
  "flagship/boot-key-binding/v2",
  "flagship/boot-key-binding/v3",
  "flagship/box-kem-binding/v1",
  "flagship/pq-session-accept/v1",
  "flagship/pq-session-finish/v1",
  "flagship/box-claim-receipt/v1",
  "flagship/app-sync-crown-request/v1",
  "flagship/server-join/v1",
  "flagship/tunnel-hello/v3",
]);

/** The only workload-key derivations keyd hands to the daemon (both unsalted). */
export const SWK_HKDF_LABELS: ReadonlySet<string> = new Set(["flagship.pb-manifest.v1", "flagship/peer-backup-key/v1", "flagship/reissue-journal-key/v1"]);

/**
 * The sealed messages keyd opens and returns: pairing orders (the daemon must read the order) and the
 * disk passphrase an admin device sends for a keyslot change after an account-key change (the broker
 * needs it to add the new keyslot; docs/account-key-rotation.md "Servers").
 */
export const UNSEAL_PURPOSES: ReadonlySet<string> = new Set(["pairing-order", "disk-rekey-key"]);

const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const DISK_REKEY_KEY = /^flagship\/disk-rekey-key\/v1\|[a-z0-9.-]{1,253}\|(?:0|[1-9][0-9]{0,15})\|(?:[0-9a-f]{2}){16,256}$/;

/** `flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<diskKeyHex>` as UTF-8 (serverRekey.ts). */
export function isDiskRekeyKey(plain: Uint8Array): boolean {
  try {
    return DISK_REKEY_KEY.test(STRICT_UTF8.decode(plain));
  } catch {
    return false;
  }
}

/** `{"request": {"type": "add-paired-session", …}, "signature": "<hex>", …}` as UTF-8 JSON. */
export function isPairingOrder(plain: Uint8Array): boolean {
  let v: unknown;
  try {
    v = JSON.parse(STRICT_UTF8.decode(plain));
  } catch {
    return false;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const o = v as { request?: unknown; signature?: unknown };
  const r = o.request;
  if (typeof r !== "object" || r === null || Array.isArray(r)) return false;
  return (r as { type?: unknown }).type === "add-paired-session" && typeof o.signature === "string";
}

// The manifest's slug rule (and a username fits it too).
const SERVICE_LABEL = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** A service id: `<creator>--<slug>` (or a bare `<slug>`), each half a lowercase label with no `--`. */
export function isServiceId(id: string): boolean {
  const parts = id.split("--");
  return parts.length <= 2 && parts.every((p) => SERVICE_LABEL.test(p));
}

export const MAX_SIGN_BYTES = 256 * 1024;

/** `ATTACH_TTL_MS` (relay-mesh.md §15.8): the longest attachment the box key signs. */
export const RELAY_ATTACHMENT_MAX_MS = 30 * 60_000;

const DECODER = new TextDecoder("utf-8", { fatal: true });

export function purposeOf(msg: Uint8Array): string {
  let text: string;
  try {
    text = DECODER.decode(msg.subarray(0, Math.min(msg.length, 256)));
  } catch {
    // The head is not text; a binary message is never a box purpose.
    throw new KeydError("forbidden", "the message does not start with a purpose");
  }
  const bar = text.indexOf("|");
  if (bar <= 0) throw new KeydError("forbidden", "the message does not start with a purpose");
  return text.slice(0, bar);
}

/**
 * Decide whether the box key may sign `msg`. `publicKeyHex` is keyd's own public key, used by
 * purposes that name the signer. Throws KeydError("forbidden") with a short, non-secret reason.
 */
export function checkSign(
  msg: Uint8Array,
  publicKeyHex: string,
  allowed: ReadonlySet<string> = BOX_SIGN_PURPOSES,
  opts?: { mldsaPubHex?: string; masterEvidence?: boolean; kemKeyIdHex?: string },
): string {
  const hybrid = opts?.mldsaPubHex ? { mldsaPubHex: opts.mldsaPubHex } : undefined;
  if (msg.length === 0 || msg.length > MAX_SIGN_BYTES) throw new KeydError("bad-request", "message size out of range");
  const purpose = purposeOf(msg);
  if (!allowed.has(purpose)) throw new KeydError("forbidden", `the box does not sign ${purpose.slice(0, 64)}`);
  if (HYBRID_ONLY_PURPOSES.has(purpose) && !hybrid) throw new KeydError("forbidden", "the box signs that with both of its keys only");
  if (purpose === "flagship/pq-key-binding/v1") {
    // tag|role|subjectId|ed25519PubHex|mldsaPubHex|issuedAt
    const parts = new TextDecoder().decode(msg).split("|");
    if (parts.length !== 6 || parts[1] !== "box-stk" || parts[3] !== publicKeyHex || parts[4] !== hybrid?.mldsaPubHex) {
      throw new KeydError("forbidden", "the box binds only its own two keys, as the box");
    }
  }
  if (purpose === "flagship/box-kem-binding/v1") {
    // tag|serverDomain|stkPubHex|kemKeyIdHex|issuedAt: the box vouches only for its own receive key, as the box.
    const parts = new TextDecoder().decode(msg).split("|");
    if (
      parts.length !== 5 ||
      !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(parts[1]!) ||
      parts[2] !== publicKeyHex ||
      !opts?.kemKeyIdHex ||
      parts[3] !== opts.kemKeyIdHex ||
      !/^(?:0|[1-9][0-9]{0,15})$/.test(parts[4]!)
    ) {
      throw new KeydError("forbidden", "the box vouches only for its own receive key, as the box");
    }
  }
  if (purpose === "flagship/server-join/v1") {
    // tag|server|<accountId 32 hex>|<state hash 64 hex>: one join, as the box (never the reservation's role).
    const parts = new TextDecoder().decode(msg).split("|");
    if (parts.length !== 4 || parts[1] !== "server" || !/^[0-9a-f]{32}$/.test(parts[2]!) || !/^[0-9a-f]{64}$/.test(parts[3]!)) {
      throw new KeydError("forbidden", "a server join names one account and one state, as the box");
    }
  }
  if (purpose === "flagship/tunnel-hello/v3") {
    // tag|<server domain>|<stk pub 64 hex>|<nonce 64 hex>|<issuedAt ms>: one hello, for this box's own key.
    const parts = new TextDecoder().decode(msg).split("|");
    if (
      parts.length !== 5 ||
      !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(parts[1]!) ||
      parts[2] !== publicKeyHex ||
      !/^[0-9a-f]{64}$/.test(parts[3]!) ||
      !/^(?:0|[1-9][0-9]{0,15})$/.test(parts[4]!)
    ) {
      throw new KeydError("forbidden", "a tunnel hello names one server and this box's own key");
    }
  }
  if (purpose === "flagship/rescue-hello/v1") {
    // tag|<server domain>|<clientNonce 32 hex>|<boxNonce 32 hex>|<certSha256 64 hex>|<issuedAt ms>: one hello, nothing else.
    const parts = new TextDecoder().decode(msg).split("|");
    if (
      parts.length !== 6 ||
      !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(parts[1]!) ||
      !/^[0-9a-f]{32}$/.test(parts[2]!) ||
      !/^[0-9a-f]{32}$/.test(parts[3]!) ||
      !/^[0-9a-f]{64}$/.test(parts[4]!) ||
      !/^[0-9]{1,16}$/.test(parts[5]!)
    ) {
      throw new KeydError("forbidden", "a rescue hello names a server, two nonces, a certificate hash and a time");
    }
  }
  if (purpose === "flagship/pq-session-accept/v1" || purpose === "flagship/pq-session-finish/v1") {
    // tag|<server domain>|<128-hex transcript digest>: one transcript, nothing else.
    const parts = new TextDecoder().decode(msg).split("|");
    if (parts.length !== 3 || !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(parts[1]!) || !/^[0-9a-f]{128}$/.test(parts[2]!)) {
      throw new KeydError("forbidden", "a session signature names a server and one transcript digest");
    }
  }
  if (purpose === "flagship/box-claim-receipt/v1") {
    // tag|mode|serverDomain|serial|stkHybridPub|bootKeyBindingSha256|model|imageVersion|transcript|issuedAt
    const parts = new TextDecoder().decode(msg).split("|");
    if (
      parts.length !== 10 ||
      (parts[1] !== "open" && parts[1] !== "code") ||
      !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(parts[2]!) ||
      !/^[A-Za-z0-9_-]{8,64}$/.test(parts[3]!) ||
      parts[4] !== publicKeyHex + (hybrid?.mldsaPubHex ?? "") ||
      !/^(?:[0-9a-f]{64})?$/.test(parts[5]!) ||
      !/^[A-Za-z0-9._+ -]{1,64}$/.test(parts[6]!) ||
      !/^[A-Za-z0-9._+ -]{1,64}$/.test(parts[7]!) ||
      !/^[0-9a-f]{128}$/.test(parts[8]!) ||
      !/^(?:0|[1-9][0-9]{0,15})$/.test(parts[9]!)
    ) {
      throw new KeydError("forbidden", "a claim receipt names the box's own two keys and one claim transcript");
    }
  }
  if (purpose === TAG_INJECT || purpose === TAG_IDENTITY_HEADER) {
    // The identity the box asserts to an app: a member's rank, an anonymous visitor or an API
    // key, in one fixed shape each (identityAssertion.ts). No owner/admin role, no rank for an
    // anonymous visitor or a key.
    const refused = checkIdentityAssertion(msg);
    if (refused) throw new KeydError("forbidden", `the box asserts only a member, anonymous or an API key (${refused})`);
    // Master is asserted only through sign.identity, with the owner's evidence keyd checks itself.
    const isMaster = assertedIdentity(new TextDecoder().decode(msg))?.role === "master";
    if (isMaster && !opts?.masterEvidence) throw new KeydError("forbidden", "master needs sign.identity with the owner's evidence");
    if (!isMaster && opts?.masterEvidence) throw new KeydError("forbidden", "sign.identity is for master assertions only");
  }
  if (purpose === "flagship/relay-attachment/v1") {
    // tag|serverFqdn|boxPub|regGen|relayId|attachedAt|issuedAt|notAfter
    const parts = new TextDecoder().decode(msg).split("|");
    const n = (i: number) => (/^(?:0|[1-9][0-9]{0,15})$/.test(parts[i] ?? "") ? Number(parts[i]) : Number.NaN);
    const span = n(7) - n(6);
    if (parts.length !== 8 || parts[2] !== publicKeyHex || !(span > 0 && span <= RELAY_ATTACHMENT_MAX_MS)) {
      throw new KeydError("forbidden", "the box attaches only itself, for at most 30 minutes");
    }
  }
  if (purpose === "flagship/boot-suspension/v1" || purpose === "flagship/boot-auth/v1") {
    const parts = new TextDecoder().decode(msg).split("|");
    if (purpose === "flagship/boot-suspension/v1") {
      // tag|serverDomain|epoch|seq|action|reason|signer|issuedAt
      if (parts.length !== 8 || parts[6] !== "box" || parts[4] !== "suspend" || !(Number(parts[3]) >= 1)) {
        throw new KeydError("forbidden", "the box key may only sign a suspend, as the box");
      }
    } else {
      // tag|role|serverDomain|method|path|pubKeyHex|nonceHex|issuedAt
      if (parts.length !== 8 || parts[1] !== "box" || parts[5] !== publicKeyHex) {
        throw new KeydError("forbidden", "the box key signs boot requests as the box only");
      }
    }
  }
  return purpose;
}

/** Token bucket per operation class. */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();

  constructor(
    private readonly limits: Record<string, { perSecond: number; burst: number }>,
    private readonly now: () => number = Date.now,
  ) {}

  take(op: string): boolean {
    const cfg = this.limits[op] ?? this.limits["*"];
    if (!cfg) return true;
    const t = this.now();
    const b = this.buckets.get(op) ?? { tokens: cfg.burst, at: t };
    b.tokens = Math.min(cfg.burst, b.tokens + ((t - b.at) / 1000) * cfg.perSecond);
    b.at = t;
    if (b.tokens < 1) {
      this.buckets.set(op, b);
      return false;
    }
    b.tokens -= 1;
    this.buckets.set(op, b);
    return true;
  }
}

export const DEFAULT_RATE_LIMITS: Record<string, { perSecond: number; burst: number }> = {
  sign: { perSecond: 2000, burst: 4000 },
  "sign.hybrid": { perSecond: 200, burst: 400 },
  "vault.sign": { perSecond: 8, burst: 32 },
  "vault.prepare.v3": { perSecond: 0.2, burst: 4 },
  "vault.replacement.prove.v3": { perSecond: 8, burst: 32 },
  "vault.replacement.sign.v3": { perSecond: 8, burst: 32 },
  "vault.sign.v3": { perSecond: 8, burst: 32 },
  "vault.prove.v3": { perSecond: 8, burst: 32 },
  unseal: { perSecond: 50, burst: 100 },
  "tls.sign": { perSecond: 500, burst: 1000 },
  "tls.createKey": { perSecond: 24 / 3600, burst: 24 },
  "tls.directNames": { perSecond: 0.1, burst: 10 },
  "tls.install": { perSecond: 0.2, burst: 10 },
  "acme.sign": { perSecond: 2, burst: 60 },
  "acme.importGranted": { perSecond: 1 / 60, burst: 3 },
  "acme.create": { perSecond: 1 / 60, burst: 3 },
  "provision.swk": { perSecond: 0.1, burst: 3 },
  "provision.cgk": { perSecond: 0.1, burst: 3 },
  "org.pin": { perSecond: 0.1, burst: 3 },
  "org.head": { perSecond: 0.1, burst: 10 },
  "authority.pin": { perSecond: 0.1, burst: 3 },
  "authority.project": { perSecond: 0.1, burst: 10 },
  "access.record": { perSecond: 2, burst: 10 },
  "disk.provision": { perSecond: 0.1, burst: 3 },
  "boot.share.status": { perSecond: 1, burst: 20 },
  "unlock.wraps": { perSecond: 0.1, burst: 10 },
  "boot.share.commit": { perSecond: 0.1, burst: 10 },
  "disk.backup.sign": { perSecond: 0.1, burst: 10 },
  "disk.keyslot.stage": { perSecond: 0.1, burst: 5 },
  "disk.keyslot.advance": { perSecond: 0.1, burst: 5 },
  "disk.keyslot.report": { perSecond: 1, burst: 20 },
  "cgk.orgAdopt": { perSecond: 0.1, burst: 10 },
  "policy.rename": { perSecond: 0.1, burst: 3 },
  "owner.rotate": { perSecond: 0.1, burst: 10 },
  "rekey.cgk": { perSecond: 0.1, burst: 5 },
  "rekey.swk": { perSecond: 0.1, burst: 5 },
  "archive.create": { perSecond: 0.1, burst: 10 },
  "archive.passcodeSlot": { perSecond: 0.1, burst: 10 },
  "archive.import": { perSecond: 0.1, burst: 10 },
  "archive.restoreOpen": { perSecond: 0.1, burst: 10 },
  "*": { perSecond: 5000, burst: 10000 },
};
