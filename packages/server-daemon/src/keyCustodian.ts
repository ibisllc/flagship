/**
 * KeyCustodian — the daemon's single custody chokepoint for its in-process
 * secret key material.
 *
 * The box holds three raw secrets in daemon memory: the box IDENTITY private
 * seed (STK — 32-byte Ed25519 seed; signs everything the box asserts + opens
 * everything sealed TO the box), the SWK (Server Workload Key — the symmetric
 * root the service/build/backup/TLS-at-rest subkeys derive from), and the CGK
 * (Cloud Gossip Key — the per-cloud symmetric key the leadership gossip is
 * sealed under). Historically each was passed around as raw `Bytes` /
 * `Keypair`, so the reference graph for "who can touch the box's private key"
 * sprawled across the internet-facing proxy, the tunnel client, every SWK-
 * sealed store, and the gossip loop.
 *
 * This module INVERTS that: it OWNS the raw bytes privately and exposes ONLY
 * operations — there is deliberately NO `getSwk()` / `getIdentityPriv()` /
 * `getCgk()`. Every place that used to hold a key now holds a narrow interface
 * slice (`BoxSigner` / `SwkOps` / `GossipOps`) and calls an operation. The raw
 * seeds live in exactly one closure.
 *
 * HONEST BOUNDARY: this is an in-PROCESS custodian. It buys three concrete
 * things —
 *   1. one audited chokepoint for all private-key use (grep for the raw
 *      primitives now yields a single file);
 *   2. a shrunk reference graph — the internet-facing `serviceProxy` /
 *      `tunnelClient` no longer close over a `Keypair`, only a `sign(msg)`;
 *   3. a clean seam for a FUTURE out-of-process split (a signer daemon / TPM /
 *      enclave): every caller already speaks "operations", so the
 *      implementation can move behind an IPC boundary without touching them.
 * It does NOT protect against same-process memory disclosure: a bug that can
 * read arbitrary daemon heap can still recover the seeds. The seam is what
 * makes closing that gap later a localized change rather than a rewrite.
 */

import {
  ed,
  deriveServiceSecret as protocolDeriveServiceSecret,
  deriveBackupManifestKey as protocolDeriveBackupManifestKey,
  encryptChunk,
  decryptChunk,
  sealLlmPayload,
  openLlmPayload,
  sealGossip as protocolSealGossip,
  openGossip as protocolOpenGossip,
  signSecretRequest as protocolSignSecretRequest,
  signInstallService as protocolSignInstallService,
  signBootSuspension as protocolSignBootSuspension,
  signBootAuthWith,
  openSealedFromEd25519Recipient,
  type BootAuthEnvelope,
  type BootSuspensionOrder,
  type Bytes,
  type Keypair,
  type ServerId,
  type SealedBlob,
  type EncryptedChunk,
  type SecretRequest,
  type InstallServiceRequest,
} from "@flagship/protocol";
import { createHmac, hkdfSync } from "node:crypto";
import { deriveTlsKey as protocolDeriveTlsKey } from "./acme.js";

const GOSSIP_MAC_TAG = "flagship/gossip/v2|";
const ACCESS_SYNC_MAC_TAG = "flagship/access-sync/v1|";
const ACCESS_SYNC_KEY_INFO = "flagship/access-sync/key/v1";

/** The CGK MACs only its own two message kinds, the same rule keyd applies. */
function requireTag(msg: Bytes, tag: string): void {
  if (!Buffer.from(msg.subarray(0, tag.length)).equals(Buffer.from(tag))) {
    throw new Error(`KeyCustodian: the gossip key MACs ${tag.slice(0, -1)} messages only`);
  }
}

/**
 * Box-identity (STK) operations. Holds the 32-byte Ed25519 seed; NEVER
 * returns it. This is the slice the internet-facing proxy + tunnel client
 * receive — they can sign and read the pubkey, nothing else.
 */
export type BootAuthArgs = Omit<BootAuthEnvelope, "signatureHex">;

export interface BoxSigner {
  /** The box identity PUBLIC key (safe to publish). */
  boxPublicKey(): Bytes;
  /** Ed25519-sign arbitrary canonical bytes with the box identity seed. */
  signAsBox(msg: Bytes): Bytes;
  /**
   * Sign a `master` identity assertion with the owner's evidence (keyd checks it itself:
   * identityAssertion.ts checkMasterEvidence). Absent: the custodian has no separate key holder.
   */
  signMasterIdentity?(msg: Bytes, evidence: { appId: string; identityPubHex: string; signInPubHex?: string; statement: string; signatureHex: string }): Bytes;
  /**
   * Hand the key holder an owner-signed device revocation or rank order (keyd verifies and keeps it,
   * then refuses master evidence the owner took back). Returns whether keyd's record changed.
   */
  noteEvidence?(n: { statement: string; signatureHex: string; grantStatement?: string; grantSignatureHex?: string }): boolean;
  /** Tell the key holder the owner moved this box to another name in its account (keyd verifies the owner's signed entitlement). */
  moveToName?(e: { username: string; podCanonical: string; issuedAt: number }, signature: Bytes): void;
  /** Open a blob sealed TO the box identity (X25519 via the birational map). */
  unsealToBox(blob: Bytes): Bytes;
  /** Open a pairing order sealed to the box; refuses anything else that was sealed to it. */
  unsealPairingOrder(blob: Bytes): Bytes;
  /** Open a disk re-key's passphrase sealed to the box (`flagship/disk-rekey-key/v1|…`); refuses anything else. */
  unsealDiskRekeyKey?(blob: Bytes): Bytes;
  /** Sign a phone/`.com` SecretRequest as the box (canonical-bytes wrapper). */
  signSecretRequest(req: SecretRequest): Bytes;
  /**
   * The boot-worker `Authorization` header for a request AS THE BOX. The
   * custodian builds the canonical bytes and refuses any role but "box", so
   * this can never be turned into a signing oracle for an owner request.
   */
  signBootAuthHeader(args: BootAuthArgs): string;
  /**
   * Sign a set-only boot suspension AS THE BOX (SEC-LOCK-001). Refuses
   * anything that would clear or lower a lock, or that is not signed by the
   * box: the box's key can lock a server but never unlock one.
   */
  signBootSuspension(order: BootSuspensionOrder): Bytes;
  /**
   * Sign an InstallServiceRequest as the box. A BOX-ORIGINATED build-modes
   * deploy signs with the box identity (the owner IRK private half is phone-
   * held); ServicePlatform accepts the box identity as an additive host signer.
   */
  signInstallService(req: InstallServiceRequest): Bytes;
}

/**
 * SWK-derived symmetric operations. Holds the raw SWK; exposes only seal/open
 * and purpose-scoped subkey derivations. `deriveTlsKey` / `deriveServiceSecret`
 * / `deriveBackupManifestKey` return a DERIVED subkey (not the SWK): a store
 * that needs its own AEAD key gets exactly that key and the SWK never leaves.
 */
export interface SwkOps {
  /** Seal plaintext under the SWK LLM subkey (nonce+ciphertext). */
  sealWithSwk(pt: Bytes): SealedBlob;
  /** Open a `sealWithSwk` blob. Throws (GCM) on a wrong key / tamper. */
  openWithSwk(blob: SealedBlob): Bytes;
  /** Content-addressed chunk encryption under the SWK chunk subkey. */
  encryptChunkWithSwk(pt: Bytes): EncryptedChunk;
  /** Decrypt an `encryptChunkWithSwk` chunk. */
  decryptChunkWithSwk(chunk: EncryptedChunk): Bytes;
  /** Per-service secret (privacy-preserving stable-id root). */
  deriveServiceSecret(serviceId: string): Bytes;
  /** TLS-private-key-at-rest subkey for this server. */
  deriveTlsKey(serverId: ServerId): Bytes;
  /** Peer-backup manifest sealing subkey. */
  deriveBackupManifestKey(): Bytes;
}

/**
 * CGK-derived cloud-gossip operations. Holds the raw CGK; exposes only the
 * content-blind seal/open the gossip fan-out rides on.
 */
export interface GossipOps {
  sealGossip(pt: Bytes): Bytes;
  openGossip(blob: Bytes): Bytes;
  /**
   * A 32-byte key every box of the account derives alike: HKDF-SHA256 over
   * the CGK with `info` (which must start `flagship/app-copy-env/v1|`). Seals
   * an app's env on its way between two of the account's servers (appCopy/).
   */
  deriveAppCopyEnvKey(info: Bytes): Bytes;
  /** HMAC-SHA256 of a gossip frame's canonical bytes (`flagship/gossip/v2|…`) under the CGK, hex. */
  gossipMac(canonical: Bytes): string;
  /**
   * The access-sync MAC of `canonical` (`flagship/access-sync/v1|…`), under the box-to-box key
   * HKDF(CGK, "flagship/access-sync/key/v1"), hex.
   */
  accessSyncMac(canonical: Bytes): string;
}

export interface KeyCustodianInit {
  /** The box identity Ed25519 seed (32-byte private key). Required. */
  identityPriv: Bytes;
  /** The Server Workload Key, when the box is provisioned. Optional. */
  swk?: Bytes | undefined;
  /** The Cloud Gossip Key, when gossip is provisioned. Optional. */
  cgk?: Bytes | undefined;
  /**
   * SWKs an account-key change replaced, oldest first (docs/account-key-rotation.md "Servers"):
   * what they sealed still opens, nothing new is sealed with them, and derivations that must not
   * change (app member ids, TLS-at-rest) keep the first one.
   */
  swkRetired?: readonly Bytes[] | undefined;
}

/**
 * The one object that holds the box's raw private key bytes. Construct it
 * once at boot from the loaded key material and thread the interface slices
 * (`asBoxSigner()` / `asSwkOps()` / `asGossipOps()`) everywhere the raw keys
 * used to go.
 */
export class KeyCustodian implements BoxSigner, SwkOps, GossipOps {
  readonly #identity: Keypair;
  readonly #swk: Bytes | null;
  readonly #cgk: Bytes | null;
  readonly #swkRetired: Bytes[];

  constructor(init: KeyCustodianInit) {
    if (init.identityPriv.length !== 32) {
      throw new Error("KeyCustodian: identity seed must be 32 bytes");
    }
    // Copy so a later mutation of the caller's buffer can't retroactively
    // change what the custodian signs with.
    const seed = init.identityPriv.slice();
    this.#identity = { privateKey: seed, publicKey: ed.getPublicKey(seed) };
    this.#swk = init.swk ? init.swk.slice() : null;
    this.#cgk = init.cgk ? init.cgk.slice() : null;
    this.#swkRetired = (init.swkRetired ?? []).filter((k) => k.length === 32).map((k) => k.slice());
  }

  // ── BoxSigner ─────────────────────────────────────────────────────────
  boxPublicKey(): Bytes {
    return this.#identity.publicKey;
  }
  signAsBox(msg: Bytes): Bytes {
    return ed.sign(msg, this.#identity.privateKey);
  }
  unsealToBox(blob: Bytes): Bytes {
    return openSealedFromEd25519Recipient(blob, this.#identity.privateKey);
  }
  unsealPairingOrder(blob: Bytes): Bytes {
    return this.unsealToBox(blob);
  }
  unsealDiskRekeyKey(blob: Bytes): Bytes {
    return this.unsealToBox(blob);
  }
  signSecretRequest(req: SecretRequest): Bytes {
    return protocolSignSecretRequest(req, this.#identity);
  }
  signBootAuthHeader(args: BootAuthArgs): string {
    if (args.role !== "box") throw new Error("the box key signs boot requests as the box only");
    if (args.pubKeyHex.toLowerCase() !== Buffer.from(this.#identity.publicKey).toString("hex")) {
      throw new Error("boot request names a different key than the box identity");
    }
    return signBootAuthWith(args, (m) => ed.sign(m, this.#identity.privateKey));
  }
  signBootSuspension(order: BootSuspensionOrder): Bytes {
    if (order.signer !== "box" || order.action !== "suspend" || order.seq < 1) {
      throw new Error("the box key may only sign a suspend, as the box");
    }
    return protocolSignBootSuspension(order, this.#identity.privateKey);
  }
  signInstallService(req: InstallServiceRequest): Bytes {
    return protocolSignInstallService(req, this.#identity);
  }

  // ── SwkOps ────────────────────────────────────────────────────────────
  get hasSwk(): boolean {
    return this.#swk !== null;
  }
  #swkOrThrow(): Bytes {
    if (!this.#swk) throw new Error("KeyCustodian: no SWK provisioned (SwkOps unavailable)");
    return this.#swk;
  }
  /** The box's first SWK (derivations that survive an SWK re-key). */
  #identitySwk(): Bytes {
    return this.#swkRetired[0] ?? this.#swkOrThrow();
  }
  /** The current SWK, then the replaced ones, newest first. */
  #withAnySwk<T>(f: (k: Bytes) => T): T {
    const keys = [this.#swkOrThrow(), ...[...this.#swkRetired].reverse()];
    let last: unknown;
    for (const k of keys) {
      try {
        return f(k);
      } catch (e) {
        last = e;
      }
    }
    throw last;
  }
  sealWithSwk(pt: Bytes): SealedBlob {
    return sealLlmPayload(pt, this.#swkOrThrow());
  }
  openWithSwk(blob: SealedBlob): Bytes {
    return this.#withAnySwk((k) => openLlmPayload(blob, k));
  }
  encryptChunkWithSwk(pt: Bytes): EncryptedChunk {
    return encryptChunk(pt, this.#swkOrThrow());
  }
  decryptChunkWithSwk(chunk: EncryptedChunk): Bytes {
    return this.#withAnySwk((k) => decryptChunk(chunk, k));
  }
  deriveServiceSecret(serviceId: string): Bytes {
    return protocolDeriveServiceSecret(this.#identitySwk(), serviceId);
  }
  deriveTlsKey(serverId: ServerId): Bytes {
    return protocolDeriveTlsKey(this.#identitySwk(), serverId);
  }
  deriveBackupManifestKey(): Bytes {
    return protocolDeriveBackupManifestKey(this.#swkOrThrow());
  }

  // ── GossipOps ─────────────────────────────────────────────────────────
  get hasCgk(): boolean {
    return this.#cgk !== null;
  }
  #cgkOrThrow(): Bytes {
    if (!this.#cgk) throw new Error("KeyCustodian: no CGK provisioned (GossipOps unavailable)");
    return this.#cgk;
  }
  sealGossip(pt: Bytes): Bytes {
    return protocolSealGossip(pt, this.#cgkOrThrow());
  }
  openGossip(blob: Bytes): Bytes {
    return protocolOpenGossip(blob, this.#cgkOrThrow());
  }
  deriveAppCopyEnvKey(info: Bytes): Bytes {
    if (!new TextDecoder().decode(info).startsWith("flagship/app-copy-env/v1|")) {
      throw new Error("KeyCustodian: app-copy env key info must be purpose-tagged");
    }
    return new Uint8Array(hkdfSync("sha256", this.#cgkOrThrow(), new Uint8Array(0), info, 32));
  }
  gossipMac(canonical: Bytes): string {
    requireTag(canonical, GOSSIP_MAC_TAG);
    return createHmac("sha256", this.#cgkOrThrow()).update(canonical).digest("hex");
  }
  accessSyncMac(canonical: Bytes): string {
    requireTag(canonical, ACCESS_SYNC_MAC_TAG);
    const key = new Uint8Array(hkdfSync("sha256", this.#cgkOrThrow(), new Uint8Array(0), new TextEncoder().encode(ACCESS_SYNC_KEY_INFO), 32));
    return createHmac("sha256", key).update(canonical).digest("hex");
  }

  // ── Narrowing accessors (structural slices for the reference graph) ────
  asBoxSigner(): BoxSigner {
    return this;
  }
  asSwkOps(): SwkOps {
    return this;
  }
  asGossipOps(): GossipOps {
    return this;
  }
}
