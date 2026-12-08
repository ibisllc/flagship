/**
 * The key custodian when the keys live in flagship-keyd (SECURITY-HARDENING-PLAN.md 5.1).
 *
 * Same interface slices as the in-process `KeyCustodian` (`BoxSigner`, `SwkOps`, `GossipOps`),
 * so no caller changes; the difference is that this process never holds the STK seed, the SWK
 * or the CGK. Each operation is one request to keyd over its Unix socket. Code written for a
 * full `Keypair` is given `identityKeypair()`, whose private half is an opaque stand-in that
 * can sign through keyd and nothing else (protocol/opaqueKey.ts).
 */

import {
  opaqueKey,
  opaqueSecret,
  parseDiskBackupManifest,
  signBootAuthWith,
  signBootSuspension as protocolSignBootSuspension,
  signInstallService as protocolSignInstallService,
  signSecretRequest as protocolSignSecretRequest,
  type AccessExecutionReceipt,
  type Command,
  type ReceiptKeyCertWire,
  type BootAuthEnvelope,
  type BootSuspensionOrder,
  type Bytes,
  type DiskBackupManifestWire,
  type DiskBackupWire,
  type DiskKeyslotReport,
  type EncryptedChunk,
  type InstallServiceRequest,
  type Keypair,
  type SealedBlob,
  type SecretRequest,
  type ServerId,
  type UnlockProjectionBody,
  type UnlockWrapsDepositBody,
  type VaultRequest,
  type VaultWriterEnrollmentV3,
  type VaultWriterReplacementV3,
  type VaultWriteV3,
} from "@flagship/protocol";
import { KeydSyncClient } from "@flagship/keyd";
import type { BoxSigner, GossipOps, SwkOps, BootAuthArgs } from "./keyCustodian.js";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (s: unknown): Bytes => Uint8Array.from(Buffer.from(String(s), "hex"));

/** The owner's signature on a sealed SWK/CGK delivery, as the carrier holds it. */
export interface DeliveryProof {
  serverDomain: string;
  issuedAt: number;
  signature: Bytes;
}

function proofArgs(p: DeliveryProof): { serverDomain: string; issuedAt: number; signature: string } {
  return { serverDomain: p.serverDomain, issuedAt: p.issuedAt, signature: hex(p.signature) };
}

/** Where keyd writes the boot ceremony's token (packages/keyd CEREMONY_TOKEN_FILE). */
export const KEYD_CEREMONY_TOKEN_PATH = "/var/lib/flagship-keyd/provision-ceremony.token";

export interface KeydCustodianOptions {
  socketPath: string;
  component?: string;
  timeoutMs?: number;
}

/** A boot share keyd hands out for `/boot` (hex `kBoot`, 64 bytes). */
export interface BootShareGrant {
  shareGen: number;
  shareId: string;
  kBoot: string;
}
export interface BootShareStatus {
  provisioned: boolean;
  /** The disk passphrase's keyslot generation (§31.2 R2), reported on the heartbeat. */
  keyslotGen?: number;
  shareGen?: number;
  shareId?: string;
  pending?: { shareGen: number; shareId: string };
}
export interface UnlockWrapsResult {
  deposit: { body: UnlockWrapsDepositBody; sig: string };
  rotated: boolean;
  /** Set while a rotation is open (until `boot.share.commit`). */
  newShare?: BootShareGrant;
}

export class KeydCustodian implements BoxSigner, SwkOps, GossipOps {
  readonly #client: KeydSyncClient;
  readonly #pub: Bytes;
  #hasSwk: boolean;
  #hasCgk: boolean;
  readonly #keypair: Keypair;
  #mldsaPubHex: string | null | undefined;
  #kemPubHex: string | null | undefined;

  constructor(opts: KeydCustodianOptions) {
    this.#client = new KeydSyncClient({
      socketPath: opts.socketPath,
      component: opts.component ?? "daemon",
      ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}),
    });
    const hello = this.#client.connect();
    this.#pub = unhex(hello.publicKey);
    this.#hasSwk = hello.hasSwk;
    this.#hasCgk = hello.hasCgk;
    this.#keypair = {
      publicKey: this.#pub,
      privateKey: opaqueKey({
        publicKey: this.#pub,
        sign: (m) => this.signAsBox(m),
      }),
    };
  }

  /**
   * The workload key as a stand-in for code that takes `swk: Bytes`. It derives labelled
   * subkeys through keyd (`hkdfFromSwk` in the protocol) and refuses every other use.
   */
  swkHandle(): Bytes {
    return opaqueSecret({
      derive: (salt, info) => unhex(this.#client.call("swk.hkdf", { salt: hex(salt), info }).key),
    });
  }

  /** The box identity as a `Keypair` whose private half stays in keyd. */
  identityKeypair(): Keypair {
    return this.#keypair;
  }

  close(): void {
    this.#client.close();
  }

  // ── BoxSigner ─────────────────────────────────────────────────────────
  boxPublicKey(): Bytes {
    return this.#pub;
  }
  signAsBox(msg: Bytes): Bytes {
    return unhex(this.#client.call("sign", { msg: hex(msg) }).sig);
  }
  /**
   * The STK's ML-DSA-65 public key (hex), or null when this keyd holds none (an older keyd, or
   * one without `identity-mldsa.key`). Asked once.
   */
  pqPublicKeyHex(): string | null {
    if (this.#mldsaPubHex === undefined) {
      try {
        const r = this.#client.call("pq.status", {});
        this.#mldsaPubHex = typeof r.mldsaPublicKey === "string" ? r.mldsaPublicKey : null;
        this.#kemPubHex = typeof r.kemPublicKey === "string" ? r.kemPublicKey : null;
      } catch {
        this.#mldsaPubHex = null;
        this.#kemPubHex = null;
      }
    }
    return this.#mldsaPubHex;
  }
  /** The box's X-Wing receive key (hex, boxKem.ts), or null when this keyd holds none. */
  kemPublicKeyHex(): string | null {
    this.pqPublicKeyHex();
    return this.#kemPubHex ?? null;
  }
  /** A `master` assertion: keyd signs it only after checking the owner's evidence itself. */
  signMasterIdentity(msg: Bytes, ev: { appId: string; identityPubHex: string; signInPubHex?: string; statement: string; signatureHex: string }): Bytes {
    return unhex(this.#client.call("sign.identity", { msg: hex(msg), ...ev }).sig);
  }

  /** An owner-signed revocation or rank order for keyd's own record (identityAssertion.ts noteRevocation). */
  noteEvidence(n: { statement: string; signatureHex: string; grantStatement?: string; grantSignatureHex?: string }): boolean {
    return this.#client.call("evidence.note", { ...n }).changed === true;
  }

  /** `.com`'s CA-signed revocation list (keyd checks it against root's CA keys; needed, fresh, for master). */
  noteRevocationList(list: unknown): boolean {
    return this.#client.call("evidence.list", { list }).changed === true;
  }

  /** Hybrid-sign (STK AND its ML-DSA key) under the same purpose list as `signAsBox`. */
  signHybridAsBox(msg: Bytes): Bytes {
    return unhex(this.#client.call("sign.hybrid", { msg: hex(msg) }).sig);
  }
  prepareVaultWriterGenerationV3(vaultId: string, generation: number, preparationId: string): string {
    const result = this.#client.call("vault.prepare.v3", {vaultId, generation, preparationId});
    if (result.generation !== generation || typeof result.publicKey !== "string" || !/^[0-9a-f]{3968}$/.test(result.publicKey)) throw new Error("flagship-keyd returned an invalid Vault replacement key");
    return result.publicKey;
  }
  proveVaultWriterReplacementV3(replacement: Omit<VaultWriterReplacementV3, "writerPub">): string {
    const result = this.#client.call("vault.replacement.prove.v3", {...replacement, generation: replacement.newGeneration, preparationId: replacement.challenge});
    if (typeof result.sig !== "string" || !/^[0-9a-f]{6746}$/.test(result.sig)) throw new Error("flagship-keyd returned an invalid Vault replacement proof");
    return result.sig;
  }
  signVaultReplacementRequestV3(request: Omit<VaultWriteV3, "writerPub">, generation: number, preparationId: string): string {
    const result = this.#client.call("vault.replacement.sign.v3", {...request, generation, preparationId});
    if (typeof result.sig !== "string" || !/^[0-9a-f]{6746}$/.test(result.sig)) throw new Error("flagship-keyd returned an invalid Vault replacement signature");
    return result.sig;
  }
  vaultWriterPublicKeyV3(vaultId: string): string {
    const value = this.#client.call("vault.public.v3", { vaultId }).publicKey;
    if (typeof value !== "string" || !/^[0-9a-f]{3968}$/.test(value)) throw new Error("flagship-keyd returned an invalid Vault writer key");
    return value;
  }
  proveVaultWriterV3(enrollment: Omit<VaultWriterEnrollmentV3, "writerPub">): string {
    const value = this.#client.call("vault.prove.v3", { ...enrollment }).sig;
    if (typeof value !== "string" || !/^[0-9a-f]{6746}$/.test(value)) throw new Error("flagship-keyd returned an invalid Vault writer proof");
    return value;
  }
  signVaultWriterRequestV3(request: Omit<VaultWriteV3, "writerPub">): string {
    const value = this.#client.call("vault.sign.v3", { ...request }).sig;
    if (typeof value !== "string" || !/^[0-9a-f]{6746}$/.test(value)) throw new Error("flagship-keyd returned an invalid Vault writer signature");
    return value;
  }

  vaultWriterPublicKey(): string {
    const value = this.#client.call("vault.public", {}).publicKey;
    if (typeof value !== "string" || !/^[0-9a-f]{3968}$/.test(value)) throw new Error("flagship-keyd returned an invalid Vault writer key");
    return value;
  }

  signVaultWriterRequest(request: Omit<VaultRequest, "signerPub">): string {
    const value = this.#client.call("vault.sign", { ...request }).sig;
    if (typeof value !== "string" || !/^[0-9a-f]{6746}$/.test(value)) throw new Error("flagship-keyd returned an invalid Vault writer signature");
    return value;
  }

  /**
   * keyd returns no general plaintext of what is sealed to the box: sealed keys go in with
   * `provisionSwkSealed` / `provisionCgkSealed`, pairing orders come out of `unsealPairingOrder`.
   */
  unsealToBox(_blob: Bytes): Bytes {
    throw new Error("flagship-keyd opens sealed keys itself; it returns only pairing orders");
  }
  unsealPairingOrder(blob: Bytes): Bytes {
    return unhex(this.#client.call("unseal", { blob: hex(blob), purpose: "pairing-order" }).plain);
  }
  unsealDiskRekeyKey(blob: Bytes): Bytes {
    return unhex(this.#client.call("unseal", { blob: hex(blob), purpose: "disk-rekey-key" }).plain);
  }
  signSecretRequest(req: SecretRequest): Bytes {
    return protocolSignSecretRequest(req, this.#keypair);
  }
  signBootAuthHeader(args: BootAuthArgs): string {
    if (args.role !== "box") throw new Error("the box key signs boot requests as the box only");
    return signBootAuthWith(args as Omit<BootAuthEnvelope, "signatureHex">, (m) => this.signAsBox(m));
  }
  signBootSuspension(order: BootSuspensionOrder): Bytes {
    return protocolSignBootSuspension(order, this.#keypair.privateKey);
  }
  signInstallService(req: InstallServiceRequest): Bytes {
    return protocolSignInstallService(req, this.#keypair);
  }

  // ── SwkOps ────────────────────────────────────────────────────────────
  get hasSwk(): boolean {
    return this.#hasSwk;
  }
  sealWithSwk(pt: Bytes): SealedBlob {
    const r = this.#client.call("swk.seal", { pt: hex(pt) });
    return { ciphertext: unhex(r.ciphertext), nonce: unhex(r.nonce) };
  }
  openWithSwk(blob: SealedBlob): Bytes {
    return unhex(this.#client.call("swk.open", { ciphertext: hex(blob.ciphertext), nonce: hex(blob.nonce) }).pt);
  }
  encryptChunkWithSwk(pt: Bytes): EncryptedChunk {
    const r = this.#client.call("swk.encryptChunk", { pt: hex(pt) });
    return { ciphertext: unhex(r.ciphertext), nonce: unhex(r.nonce), contentHash: unhex(r.contentHash) };
  }
  decryptChunkWithSwk(chunk: EncryptedChunk): Bytes {
    return unhex(
      this.#client.call("swk.decryptChunk", { ciphertext: hex(chunk.ciphertext), nonce: hex(chunk.nonce), contentHash: hex(chunk.contentHash) }).pt,
    );
  }
  deriveServiceSecret(serviceId: string): Bytes {
    return unhex(this.#client.call("swk.deriveServiceSecret", { serviceId }).secret);
  }
  deriveTlsKey(serverId: ServerId): Bytes {
    return unhex(this.#client.call("swk.deriveTlsKey", { serverId }).key);
  }
  deriveBackupManifestKey(): Bytes {
    return unhex(this.#client.call("swk.deriveBackupManifestKey").key);
  }

  // ── GossipOps ─────────────────────────────────────────────────────────
  get hasCgk(): boolean {
    return this.#hasCgk;
  }
  sealGossip(pt: Bytes): Bytes {
    return unhex(this.#client.call("cgk.seal", { pt: hex(pt) }).blob);
  }
  openGossip(blob: Bytes): Bytes {
    return unhex(this.#client.call("cgk.open", { blob: hex(blob) }).pt);
  }
  deriveAppCopyEnvKey(info: Bytes): Bytes {
    return unhex(this.#client.call("cgk.deriveAppCopyEnvKey", { info: hex(info) }).key);
  }
  gossipMac(canonical: Bytes): string {
    return String(this.#client.call("cgk.gossipMac", { msg: hex(canonical) }).mac);
  }
  recordAccessExecution(chain: unknown[], command: Command, headReceipt: unknown, receiptKey: ReceiptKeyCertWire): AccessExecutionReceipt {
    return this.#client.call("access.record", { chain, command, headReceipt, receiptKey }).receipt as AccessExecutionReceipt;
  }

  accessSyncMac(canonical: Bytes): string {
    return String(this.#client.call("cgk.accessSyncMac", { msg: hex(canonical) }).mac);
  }

  // ── Provisioning (once; keyd refuses a different key afterwards) ───────
  /**
   * Move in a key this box already held (install blob, legacy file). keyd lets it in only with
   * the boot ceremony's one-time token, which keyd wrote beside its state at this start for root
   * to read (`ceremonyToken`); without it keyd refuses and the key stays where it was.
   */
  provisionSwk(key: Bytes, ceremonyToken: string): void {
    this.#client.call("provision.swk", { key: hex(key), ceremony: ceremonyToken });
    this.#hasSwk = true;
  }
  provisionCgk(key: Bytes, ceremonyToken: string): void {
    this.#client.call("provision.cgk", { key: hex(key), ceremony: ceremonyToken });
    this.#hasCgk = true;
  }
  /** Hand keyd the owner's sealed delivery and its signature; keyd checks both, opens it and keeps the key. */
  provisionSwkSealed(sealed: Bytes, proof: DeliveryProof): void {
    this.#client.call("provision.swk", { sealed: hex(sealed), ...proofArgs(proof) });
    this.#hasSwk = true;
  }
  /**
   * The owner moved this box to another name in its account (a replacement taking the retired server's name): hand keyd
   * the owner's signed root entitlement for this key. keyd checks the signature and the account itself, then keeps the
   * new name for the certificates it will make.
   */
  moveToName(e: { username: string; podCanonical: string; issuedAt: number }, signature: Bytes): void {
    this.#client.call("policy.rename", { username: e.username, podCanonical: e.podCanonical, issuedAt: e.issuedAt, signatureHex: hex(signature) });
  }
  provisionCgkSealed(sealed: Bytes, proof: DeliveryProof): void {
    this.#client.call("provision.cgk", { sealed: hex(sealed), ...proofArgs(proof) });
    this.#hasCgk = true;
  }
  /**
   * The account's key lane (docs/account-key-rotation.md "Servers"): keyd replays it under the admin
   * root it holds and moves its account key and root itself. Events before its position are skipped.
   */
  followOwnerKey(events: readonly { kind: "admin-root-rotation" | "account-key-rotation"; canonical: string; signatureHex: string }[]): { epoch: number | null; moved: boolean } {
    const r = this.#client.call("owner.rotate", { events }) as { epoch?: unknown; moved?: unknown };
    return { epoch: typeof r.epoch === "number" ? r.epoch : null, moved: r.moved === true };
  }
  /** An admin-root-signed CGK or SWK re-key for this box; keyd checks it and switches. "already" when keyd holds that key. */
  rekey(kind: "cgk" | "swk", args: Record<string, unknown>): "stored" | "already" {
    const r = this.#client.call(kind === "swk" ? "rekey.swk" : "rekey.cgk", args) as { stored?: unknown };
    if (kind === "cgk") this.#hasCgk = true;
    return r.stored === true ? "stored" : "already";
  }
  /** Pin this box's org in keyd (`org.json`), with the boot ceremony's token; keyd refuses another org later. */
  pinOrg(pin: { orgId: string; genesisHash: string; serverDomain: string; cgkVersion: number; oarVersion?: number; oarHash?: string }, ceremonyToken: string): void {
    this.#client.call("org.pin", { ...pin, ceremony: ceremonyToken });
  }
  /** Pin the account whose authorization chain decides the `/boot` projection (`authority.json`), with the ceremony token. */
  pinAuthority(pin: { accountId: string; genesisHash: string; headVersion?: number; headHash?: string }, ceremonyToken: string): void {
    this.#client.call("authority.pin", { ...pin, ceremony: ceremonyToken });
  }
  /** The `/boot` unlock projection: keyd verifies the chain from the pinned genesis and signs (keyd authority.ts). */
  projectAuthority(args: { chain: unknown[]; proposal?: unknown }): { projection: { body: UnlockProjectionBody; sig: string }; version: number } {
    return this.#client.call("authority.project", args) as { projection: { body: UnlockProjectionBody; sig: string }; version: number };
  }
  /**
   * Hands keyd the install's LUKS passphrase with the boot ceremony's token (pq-suites.md §30.1). keyd keeps it and
   * makes the first boot share; the returned `kBoot` goes to `/boot` (keyd never returns the passphrase).
   */
  provisionDisk(passphrase: Bytes, ceremonyToken: string): BootShareGrant & { stored: boolean } {
    const r = this.#client.call("disk.provision", { passphrase: hex(passphrase), ceremony: ceremonyToken }) as unknown as BootShareGrant & { stored?: unknown };
    return { shareGen: r.shareGen, shareId: r.shareId, kBoot: r.kBoot, stored: r.stored === true };
  }
  bootShareStatus(): BootShareStatus {
    return this.#client.call("boot.share.status", {}) as unknown as BootShareStatus;
  }
  /** keyd verifies the chain itself, rotates the share when a holder went away, and signs the deposit for `.com`. */
  unlockWraps(args: { chain: unknown[]; proposal?: unknown }): UnlockWrapsResult {
    return this.#client.call("unlock.wraps", args) as unknown as UnlockWrapsResult;
  }
  /**
   * keyd's manifest for a disk-key backup (pq-suites.md §31.2 R2): STK-signed, at keyd's keyslot generation, committing
   * to keyd's P, or with `next` to the passphrase a keyslot change moves to.
   */
  signDiskBackupManifest(backup: DiskBackupWire, next?: Bytes): DiskBackupManifestWire {
    const r = this.#client.call("disk.backup.sign", { backup, ...(next ? { next: hex(next) } : {}) }) as { manifest: DiskBackupManifestWire };
    return parseDiskBackupManifest(r.manifest);
  }
  /** keyd's signed report of the keyslot generation for the heartbeat; null while keyd holds no disk passphrase. */
  diskKeyslotReport(): DiskKeyslotReport | null {
    if (!this.bootShareStatus().provisioned) return null;
    return (this.#client.call("disk.keyslot.report", {}) as { report: DiskKeyslotReport }).report;
  }
  /** While both keyslots open the disk: keyd makes the unlock wraps under `next` from now on. */
  stageKeyslot(current: Bytes, next: Bytes): void {
    this.#client.call("disk.keyslot.stage", { current: hex(current), next: hex(next) });
  }
  /** After the old keyslot is gone: keyd's P is the staged passphrase at the next generation. */
  advanceKeyslot(current: Bytes, next: Bytes): number {
    return Number((this.#client.call("disk.keyslot.advance", { current: hex(current), next: hex(next) }) as { keyslotGen: number }).keyslotGen);
  }
  /** After the new share is on `/boot` and its wraps are at `.com`: keyd forgets the old share. */
  commitBootShare(shareGen: number): { shareGen: number; shareId: string; retired: number } {
    return this.#client.call("boot.share.commit", { shareGen }) as { shareGen: number; shareId: string; retired: number };
  }
  /** The org chain this box pinned: keyd replays it and moves its own pinned head forward (never back). */
  advanceOrgHead(chain: unknown[]): number {
    const r = this.#client.call("org.head", { chain }) as { oarVersion?: number };
    return Number(r.oarVersion);
  }
  /**
   * A rotated org CGK: keyd replays the org chain from the genesis it pinned, checks the ring's org
   * approval, version and commitment itself (packages/keyd/src/orgCgk.ts), then switches.
   */
  adoptOrgCgk(args: { chain: unknown[]; ring: unknown; recipients: unknown[]; approvals: unknown[]; key: Bytes; between?: unknown[] }): number {
    const r = this.#client.call("cgk.orgAdopt", { ...args, key: hex(args.key) }) as { version?: number };
    this.#hasCgk = true;
    return Number(r.version);
  }

  // ── Narrowing accessors ───────────────────────────────────────────────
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
