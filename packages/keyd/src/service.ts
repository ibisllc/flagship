import { hkdfSync } from "node:crypto";
import {
  canonicalVaultWriterReplacementV3,
  TAG_VAULT_WRITER_REPLACEMENT_V3,
  type VaultWriterReplacementV3,
  canonicalVaultWriterEnrollmentV3,
  canonicalVaultWriteV3,
  TAG_VAULT_WRITE_V3,
  type VaultWriteV3,
  TAG_VAULT_WRITER_ENROLLMENT_V3,
  accessExecutionBytes,
  accessExecutionVerdict,
  CA_LEASE_PQ_PIN,
  TAG_ACCESS_EXECUTION,
  type AccessExecutionBody,
  type CommandContext,
  type ReceiptCaPin,
  checkMasterEvidence,
  decryptChunk,
  deriveBackupManifestKey,
  deriveServiceMemberStableId,
  deriveServiceSecret,
  ed,
  encryptChunk,
  hybridSign,
  pqKeyId,
  canonicalJsonBytes,
  TAG_UNLOCK_AUTHORITY,
  TAG_UNLOCK_WRAPS_DEPOSIT,
  hybridSigKeygen,
  hybridSealKeygen,
  boxKemKeyIdHex,
  openAtBox,
  PURPOSE_CGK_DELIVERY_V2,
  PURPOSE_CGK_REKEY_SEAL,
  PURPOSE_DISK_BACKUP_MANIFEST,
  PURPOSE_DISK_KEYSLOT,
  PURPOSE_DISK_REKEY_SEAL,
  diskBackupManifestStatement,
  diskKeyslotStatement,
  PURPOSE_SWK_DELIVERY_V2,
  PURPOSE_SWK_REKEY_SEAL,
  normalizeHeldRevocations,
  noteRevocation,
  openLlmPayload,
  openGossip,
  openSealedFromEd25519Recipient,
  swkCommitHex,
  parseKeydCaKeys,
  REVOCATION_LIST_MAX_AGE_MS,
  REVOCATION_LIST_MAX_IDS,
  sealGossip,
  verifyDeviceRevocationList,
  sealLlmPayload,
  validatePurposeTag,
  parseVaultRequest,
  TAG_VAULT_REQUEST,
  vaultRequestCanonicalBytes,
} from "@flagship/protocol";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { BOX_SIGN_PURPOSES, SWK_HKDF_LABELS, UNSEAL_PURPOSES, checkSign, isDiskRekeyKey, isPairingOrder, isServiceId } from "./policy.js";
import { AcmeAccount, type AcmeRequest } from "./acme.js";
import { ArchiveKeys } from "./archive.js";
import { recordAccessExecution, writeDurable } from "./accessExecution.js";
import { accountZoneOf, namesFor } from "./migrate.js";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { TLS_SLOTS, TlsKeys, isEcdheParams, tls12ServerSignedMessage, tls13ServerSignedMessage, type ActivateSlot } from "./tls.js";
import { KEYD_PROTOCOL_VERSION, KeydError, hexArg, noExtraArgs, pemArg, strArg, toHex, type KeydRequest } from "./wire.js";
import type { HeldRevocationsState } from "@flagship/protocol";
import { OrgCgkError, checkOrgCgkPin, verifyOrgCgkAdoption, verifyOrgHeadForKeyd, type OrgCgkPin } from "./orgCgk.js";
import { AuthorityError, authorityPinJson, checkAuthorityPin, projectForKeyd, verifyChainForKeyd, type AuthorityPin } from "./authority.js";
import {
  advanceKeyslot,
  stageKeyslot,
  BootShareError,
  bootShareJson,
  checkBootShareState,
  commitBootShare,
  diskBackupManifestForKeyd,
  provisionBootShare,
  shareRef,
  wrapsForKeyd,
  type BootShareState,
} from "./bootShare.js";
import { OwnerRotateError, applyLaneEvents, canonicalCgkRekeyText, canonicalSwkRekeyText, loadOwnerKeyState, parseLaneEvents, saveOwnerKeyState, verifyRekeyText, type OwnerKeyState } from "./rekey.js";

/** `org.json`, or null when there is none; a damaged one pins nothing (no adoption, fail closed). */
function loadOrgPin(path: string | null): OrgCgkPin | null {
  if (!path) return null;
  try {
    return checkOrgCgkPin(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return null;
  }
}

function loadAuthorityPin(path: string | null): AuthorityPin | null {
  if (!path) return null;
  try {
    return checkAuthorityPin(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return null;
  }
}

function loadBootShare(path: string | null): BootShareState | null | "unreadable" {
  if (!path) return null;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ENOENT" ? null : "unreadable";
  }
  try {
    return checkBootShareState(JSON.parse(text));
  } catch {
    return "unreadable";
  }
}

const GOSSIP_TAG = "flagship/gossip/v2|";
const ACCESS_SYNC_TAG = "flagship/access-sync/v1|";
const ACCESS_SYNC_KEY_INFO = "flagship/access-sync/key/v1";
const MAX_MAC_BYTES = 64 * 1024;

function vaultWriterKey(seed: Uint8Array): ReturnType<typeof hybridSigKeygen> {
  const edSeed = hkdf(sha256, seed, undefined, "flagship/keyd/vault-writer-ed/v1", 32);
  const mldsaSeed = hkdf(sha256, seed, undefined, "flagship/keyd/vault-writer-mldsa/v1", 32);
  try {
    return hybridSigKeygen(edSeed, mldsaSeed);
  } finally {
    edSeed.fill(0);
    mldsaSeed.fill(0);
  }
}

export interface KeyStore {
  /** Persist a provisioned secret (0400, owned by the keyd user). */
  loadVaultWriterGeneration?(vaultId: string, generation: number, preparationId: string): Uint8Array | undefined;
  prepareVaultWriterGeneration?(vaultId: string, generation: number, preparationId: string): Uint8Array;
  save(name: "swk" | "cgk" | "identity-mldsa" | "identity-kem" | "swk-retired" | "vault-writer", bytes: Uint8Array): void;
}

export interface KeydServiceInit {
  identitySeed: Uint8Array;
  vaultWriterSeed?: Uint8Array;
  /** The STK's ML-DSA-65 seed (`identity-mldsa.key`); absent means no hybrid signing. */
  pqSeed?: Uint8Array | undefined;
  /** The box's X-Wing receive-key seed (`identity-kem.key`, boxKem.ts); absent means no sealed key can come in. */
  kemSeed?: Uint8Array | undefined;
  swk?: Uint8Array | undefined;
  cgk?: Uint8Array | undefined;
  /** SWKs an account-key change replaced (`swk-retired.key`, 32 bytes each, oldest first): opened, never sealed with. */
  swkRetired?: Uint8Array | undefined;
  /** Where keyd keeps the account key and admin root it followed past the boot ceremony's (`owner-key.json`); rekey.ts. */
  ownerKeyPath?: string;
  store?: KeyStore;
  signPurposes?: ReadonlySet<string>;
  /** TLS leaf keys; absent means this keyd serves no TLS operations. */
  tls?: TlsKeys;
  /** The ACME account key; needs `tls`. */
  acme?: AcmeAccount;
  /**
   * The authority a sealed SWK/CGK delivery must be signed by: the owner's account key (IRK) and
   * this box's name, pinned in keyd's state by root at the boot ceremony (`owner.json`, written by
   * `migrate`). Absent: no sealed delivery is accepted.
   */
  owner?: { irkPubHex: string; serverFqdn: string; adminRootPubHex?: string | null } | null;
  /**
   * The boot ceremony's one-time token (root wrote it beside keyd's state at this start) and
   * until when it lets a raw key in. Absent: no raw key is accepted over the socket.
   */
  ceremony?: { token: Uint8Array; notAfter: number } | null;
  /** Where the box's `policy.json` lives, so an owner-signed move to another name can be kept. */
  policyPath?: string;
  /** Where keyd keeps the owner's revocations and rank orders it was handed (`revocations.json`); absent keeps them in memory. */
  revocationsPath?: string;
  /**
   * `.com`'s signed revocation lists (deviceRevocationList.ts): the CA keys root wrote
   * (`ca-keys.json`) and where keyd keeps the newest list's time (`revocation-list.json`). Without
   * `caKeysPath` keyd takes no list, and so signs no master assertion.
   */
  caKeysPath?: string;
  revocationListPath?: string;
  /**
   * The org this box belongs to and the org CGK version keyd holds (`org.json`, pinned with the
   * boot ceremony's token by `org.pin`). Absent: `cgk.orgAdopt` is refused (orgCgk.ts).
   */
  orgPinPath?: string;
  /**
   * The account and genesis this box's unlock projection follows (`authority.json`, pinned with the boot ceremony's
   * token by `authority.pin`). Absent: `authority.project` is refused (authority.ts).
   */
  authorityPinPath?: string;
  /**
   * The disk passphrase and boot share (`boot-share.json`, bootShare.ts), set with the boot ceremony's token by
   * `disk.provision`. Absent: the `disk.*`, `boot.share.*` and `unlock.wraps` operations are refused.
   */
  bootSharePath?: string;
  now?: () => number;
  receiptCaPin?: ReceiptCaPin;
}

/**
 * The operations flagship-keyd answers. Holds the raw STK seed, SWK and CGK in private
 * fields and returns only results: signatures, plaintext of blobs sealed to the box, and
 * purpose-scoped derived subkeys. There is no operation that returns a root key.
 */
export class KeydService {
  readonly #seed: Uint8Array;
  readonly #pub: Uint8Array;
  readonly #pubHex: string;
  readonly #pqSeed: Uint8Array | null;
  readonly #mldsaPubHex: string | null;
  readonly #kemSeed: Uint8Array | null;
  readonly #kemPubHex: string | null;
  readonly #kemKeyIdHex: string | null;
  #swk: Uint8Array | null;
  #cgk: Uint8Array | null;
  /** Replaced SWKs, oldest first. */
  #swkRetired: Uint8Array[];
  readonly #ownerKeyPath: string | null;
  #ownerKey: OwnerKeyState | null;
  readonly #store: KeyStore | undefined;
  #vaultWriter: ReturnType<typeof hybridSigKeygen> | null;
  #vaultWriterSeed: Uint8Array | null;
  readonly #purposes: ReadonlySet<string>;
  readonly #tls: TlsKeys | null;
  readonly #acme: AcmeAccount | null;
  #owner: { irkPub: Uint8Array; serverFqdn: string; adminRootPubHex: string | null } | null;
  readonly #policyPath: string | null;
  #ceremony: { token: Uint8Array; notAfter: number } | null;
  readonly #now: () => number;
  readonly #receiptCaPin: ReceiptCaPin;
  readonly #archive: ArchiveKeys;
  readonly #revocationsPath: string | null;
  /** Null when `revocations.json` is unreadable: every master assertion is refused rather than forgetting a revocation. */
  #held: HeldRevocationsState | null;
  readonly #caKeysPath: string | null;
  readonly #revocationListPath: string | null;
  /** The newest `.com` revocation list keyd took (its issuedAt); null: none yet. */
  #listAt: number | null;
  readonly #orgPinPath: string | null;
  #orgPin: OrgCgkPin | null;
  readonly #authorityPinPath: string | null;
  #authorityPin: AuthorityPin | null;
  readonly #bootSharePath: string | null;
  /** "unreadable": the file exists but does not parse; every boot-share operation is refused. */
  #bootShare: BootShareState | null | "unreadable";

  constructor(init: KeydServiceInit) {
    if (init.identitySeed.length !== 32) throw new Error("keyd: identity seed must be 32 bytes");
    this.#seed = init.identitySeed.slice();
    if (init.vaultWriterSeed && init.vaultWriterSeed.length !== 32) throw new Error("keyd: invalid Vault writer seed");
    this.#vaultWriterSeed = init.vaultWriterSeed?.slice() ?? null;
    this.#vaultWriter = init.vaultWriterSeed ? vaultWriterKey(init.vaultWriterSeed) : null;
    this.#pub = ed.getPublicKey(this.#seed);
    this.#pubHex = toHex(this.#pub);
    if (init.pqSeed !== undefined && init.pqSeed.length !== 32) throw new Error("keyd: ML-DSA seed must be 32 bytes");
    this.#pqSeed = init.pqSeed ? init.pqSeed.slice() : null;
    this.#mldsaPubHex = this.#pqSeed ? toHex(hybridSigKeygen(this.#seed, this.#pqSeed).publicKey.subarray(32)) : null;
    if (init.kemSeed !== undefined && init.kemSeed.length !== 32) throw new Error("keyd: X-Wing seed must be 32 bytes");
    this.#kemSeed = init.kemSeed ? init.kemSeed.slice() : null;
    const kemPub = this.#kemSeed ? hybridSealKeygen(this.#kemSeed).publicKey : null;
    this.#kemPubHex = kemPub ? toHex(kemPub) : null;
    this.#kemKeyIdHex = kemPub ? boxKemKeyIdHex(kemPub) : null;
    this.#swk = init.swk ? init.swk.slice() : null;
    this.#cgk = init.cgk ? init.cgk.slice() : null;
    this.#swkRetired = [];
    if (init.swkRetired && init.swkRetired.length % 32 === 0) {
      for (let i = 0; i < init.swkRetired.length; i += 32) this.#swkRetired.push(init.swkRetired.slice(i, i + 32));
    }
    this.#store = init.store;
    this.#receiptCaPin = init.receiptCaPin ?? CA_LEASE_PQ_PIN;
    this.#purposes = init.signPurposes ?? BOX_SIGN_PURPOSES;
    this.#tls = init.tls ?? null;
    this.#acme = init.acme ?? null;
    this.#owner =
      init.owner && /^[0-9a-f]{64}$/.test(init.owner.irkPubHex) && init.owner.serverFqdn
        ? {
            irkPub: Uint8Array.from(Buffer.from(init.owner.irkPubHex, "hex")),
            serverFqdn: init.owner.serverFqdn.toLowerCase(),
            adminRootPubHex: init.owner.adminRootPubHex && /^[0-9a-f]{64}$/.test(init.owner.adminRootPubHex) ? init.owner.adminRootPubHex : null,
          }
        : null;
    this.#ownerKeyPath = init.ownerKeyPath ?? null;
    this.#ownerKey = loadOwnerKeyState(this.#ownerKeyPath);
    // An account-key change keyd verified after the boot ceremony overrides the ceremony's anchor.
    if (this.#owner && this.#ownerKey) {
      this.#owner = { ...this.#owner, irkPub: Uint8Array.from(Buffer.from(this.#ownerKey.irkPubHex, "hex")), adminRootPubHex: this.#ownerKey.adminRootPubHex };
    }
    this.#ceremony = init.ceremony && init.ceremony.token.length === 32 ? { token: init.ceremony.token.slice(), notAfter: init.ceremony.notAfter } : null;
    this.#policyPath = init.policyPath ?? null;
    this.#now = init.now ?? Date.now;
    this.#archive = new ArchiveKeys(() => this.#kemSeedOrThrow(), this.#now);
    this.#revocationsPath = init.revocationsPath ?? null;
    this.#held = loadHeld(this.#revocationsPath);
    this.#caKeysPath = init.caKeysPath ?? null;
    this.#revocationListPath = init.revocationListPath ?? null;
    this.#listAt = loadListAt(this.#revocationListPath);
    this.#orgPinPath = init.orgPinPath ?? null;
    this.#orgPin = loadOrgPin(this.#orgPinPath);
    this.#authorityPinPath = init.authorityPinPath ?? null;
    this.#authorityPin = loadAuthorityPin(this.#authorityPinPath);
    this.#bootSharePath = init.bootSharePath ?? null;
    this.#bootShare = loadBootShare(this.#bootSharePath);
  }

  get publicKeyHex(): string {
    return this.#pubHex;
  }

  /** Zero the key material (shutdown). */
  destroy(): void {
    this.#vaultWriterSeed?.fill(0);
    this.#vaultWriterSeed = null;
    this.#vaultWriter?.secretKey.fill(0);
    this.#vaultWriter = null;
    this.#seed.fill(0);
    this.#pqSeed?.fill(0);
    this.#kemSeed?.fill(0);
    this.#swk?.fill(0);
    this.#cgk?.fill(0);
    this.#swk = null;
    this.#cgk = null;
    for (const k of this.#swkRetired) k.fill(0);
    this.#swkRetired = [];
    this.#tls?.destroy();
    this.#acme?.destroy();
    this.#archive.destroy();
  }

  /** Which operations a connection may use before it has said hello: none. */
  handle(req: KeydRequest): { result: Record<string, unknown>; purpose?: string } {
    const a = req.args;
    switch (req.op) {
      case "hello": {
        noExtraArgs(a, ["v", "component"]);
        if (a.v !== KEYD_PROTOCOL_VERSION) throw new KeydError("unsupported-version", "keyd speaks protocol 1 only");
        strArg(a, "component", 64);
        return { result: { v: KEYD_PROTOCOL_VERSION, publicKey: this.#pubHex, hasSwk: this.#swk !== null, hasCgk: this.#cgk !== null } };
      }
      case "status":
        noExtraArgs(a, []);
        return { result: { publicKey: this.#pubHex, hasSwk: this.#swk !== null, hasCgk: this.#cgk !== null } };
      case "sign": {
        noExtraArgs(a, ["msg"]);
        const msg = hexArg(a, "msg", { min: 1 });
        const purpose = checkSign(msg, this.#pubHex, this.#purposes);
        return { result: { sig: toHex(ed.sign(msg, this.#seed)) }, purpose };
      }
      case "sign.identity": {
        // A `master` identity assertion (identityAssertion.ts checkMasterEvidence): signed only with
        // the owner's evidence for that very sign-in key, checked here against owner.json and the
        // SWK, never on the daemon's word.
        noExtraArgs(a, ["msg", "appId", "identityPubHex", "statement", "signatureHex", "signInPubHex"]);
        const msg = hexArg(a, "msg", { min: 1, max: 4096 });
        const purpose = checkSign(msg, this.#pubHex, this.#purposes, { masterEvidence: true });
        if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
        const swk = this.#swkOrThrow();
        const ev = {
          appId: strArg(a, "appId", 128),
          identityPubHex: strArg(a, "identityPubHex", 64),
          statement: strArg(a, "statement", 4096),
          signatureHex: strArg(a, "signatureHex", 128),
          ...(a.signInPubHex !== undefined ? { signInPubHex: strArg(a, "signInPubHex", 64) } : {}),
        };
        if (!isServiceId(ev.appId)) throw new KeydError("bad-request", "appId must be <creator>--<slug> or <slug>");
        // A daemon that withholds revocations must not keep master working: keyd needs a recent
        // list of the account's revoked grants from `.com` (evidence.list) to sign master at all.
        if (this.#listAt === null || this.#now() - this.#listAt > REVOCATION_LIST_MAX_AGE_MS) {
          throw new KeydError("forbidden", "master needs a recent revocation list from .com (stale-revocations)");
        }
        const refused = checkMasterEvidence(
          new TextDecoder().decode(msg),
          ev,
          { irkPubHex: toHex(this.#owner.irkPub), adminRootPubHex: this.#owner.adminRootPubHex },
          this.#now(),
          (app, pub) => deriveServiceMemberStableId(deriveServiceSecret(this.#identitySwk(swk), app), pub),
          verifyHex,
          this.#heldOrThrow(),
        );
        if (refused) throw new KeydError("forbidden", `master needs the owner's evidence for this key (${refused})`);
        return { result: { sig: toHex(ed.sign(msg, this.#seed)) }, purpose };
      }
      case "evidence.note": {
        // An owner-signed device revocation or rank order the daemon accepted (identityAssertion.ts
        // noteRevocation): kept on keyd's own disk, so the daemon can't later present evidence the
        // owner took back, nor make keyd forget it.
        noExtraArgs(a, ["statement", "signatureHex", "grantStatement", "grantSignatureHex"]);
        if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
        const note = {
          statement: strArg(a, "statement", 4096),
          signatureHex: strArg(a, "signatureHex", 128),
          ...(a.grantStatement !== undefined ? { grantStatement: strArg(a, "grantStatement", 4096) } : {}),
          ...(a.grantSignatureHex !== undefined ? { grantSignatureHex: strArg(a, "grantSignatureHex", 128) } : {}),
        };
        const r = noteRevocation(this.#heldOrThrow(), note, { irkPubHex: toHex(this.#owner.irkPub), adminRootPubHex: this.#owner.adminRootPubHex }, this.#now(), verifyHex);
        if (typeof r === "string") throw new KeydError("forbidden", `keyd keeps only the owner's own revocations and rank orders (${r})`);
        if (r.changed) {
          if (this.#revocationsPath) {
            writeFileSync(`${this.#revocationsPath}.tmp`, JSON.stringify(r.held), { mode: 0o600 });
            renameSync(`${this.#revocationsPath}.tmp`, this.#revocationsPath);
          }
          this.#held = r.held;
        }
        return { result: { changed: r.changed } };
      }
      case "evidence.list": {
        // `.com`'s CA-signed list of the account's revoked device grants (deviceRevocationList.ts),
        // checked against the CA keys root wrote: its grant ids join what keyd holds (removal
        // only), and its time is what keeps master signing open.
        noExtraArgs(a, ["list"]);
        if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
        const caKeys = this.#caKeysPath ? parseKeydCaKeys(readJsonOrNull(this.#caKeysPath)) : null;
        if (!caKeys) throw new KeydError("forbidden", "root has written no CA keys for keyd");
        const r = verifyDeviceRevocationList(a.list, { irkPubHex: toHex(this.#owner.irkPub), caKeys, now: this.#now() });
        if (!r.ok) throw new KeydError("forbidden", `keyd takes only .com's signed list for this account (${r.code})`);
        if (this.#listAt !== null && r.list.issuedAt <= this.#listAt) return { result: { changed: false } };
        const held = this.#heldOrThrow();
        const fresh = r.list.grantIds.filter((id) => !held.grants.includes(id));
        if (held.grants.length + fresh.length > REVOCATION_LIST_MAX_IDS) throw new KeydError("forbidden", "keyd holds too many revocations (full)");
        if (fresh.length > 0) {
          const next = normalizeHeldRevocations({ ...held, grants: [...held.grants, ...fresh] });
          if (this.#revocationsPath) {
            writeFileSync(`${this.#revocationsPath}.tmp`, JSON.stringify(next), { mode: 0o600 });
            renameSync(`${this.#revocationsPath}.tmp`, this.#revocationsPath);
          }
          this.#held = next;
        }
        if (this.#revocationListPath) {
          writeFileSync(`${this.#revocationListPath}.tmp`, JSON.stringify({ issuedAt: r.list.issuedAt }), { mode: 0o600 });
          renameSync(`${this.#revocationListPath}.tmp`, this.#revocationListPath);
        }
        this.#listAt = r.list.issuedAt;
        return { result: { changed: true, added: fresh.length } };
      }
      case "pq.status":
        noExtraArgs(a, []);
        return {
          result: {
            publicKey: this.#pubHex,
            mldsaPublicKey: this.#mldsaPubHexOrThrow(),
            ...(this.#kemPubHex ? { kemPublicKey: this.#kemPubHex } : {}),
          },
        };
      case "vault.prepare.v3":
      case "vault.replacement.public.v3":
      case "vault.replacement.prove.v3":
      case "vault.replacement.sign.v3": {
        const proof = req.op === "vault.replacement.prove.v3";
        const sign = req.op === "vault.replacement.sign.v3";
        noExtraArgs(a, proof ? ["vaultId", "generation", "preparationId", "genesisDigest", "stateDigest", "grantId", "permissionsDigest", "pairingSession", "challenge", "oldWriterPub", "oldGeneration", "newGeneration"]
          : sign ? ["vaultId", "generation", "preparationId", "genesisDigest", "grantId", "headDigest", "permissionsDigest", "operationId", "op", "target", "payloadDigest", "issuedAt"] : ["vaultId", "generation", "preparationId"]);
        const vaultId = toHex(hexArg(a, "vaultId", {exact: 16}));
        const generation = a.generation;
        if (!Number.isSafeInteger(generation) || typeof generation !== "number" || generation < 1) throw new KeydError("bad-request", "invalid Vault writer generation");
        const preparationId = toHex(hexArg(a, "preparationId", {exact: 32}));
        if (!this.#vaultWriterSeed) throw new KeydError("not-provisioned", "Vault writer key is unavailable");
        const store = this.#store;
        if (!store?.loadVaultWriterGeneration || !store.prepareVaultWriterGeneration) throw new KeydError("not-provisioned", "Vault replacement storage is unavailable");
        let seed: Uint8Array | undefined;
        try { seed = req.op === "vault.prepare.v3" ? store.prepareVaultWriterGeneration(vaultId, generation, preparationId) : store.loadVaultWriterGeneration(vaultId, generation, preparationId); }
        catch { throw new KeydError("failed", "Vault replacement storage failed"); }
        if (!seed) throw new KeydError("not-provisioned", "Vault replacement key is unavailable");
        const context = `flagship/keyd/vault-replacement/v3|${vaultId}|${generation}|${preparationId}`;
        const edSeed = hkdf(sha256, seed, undefined, `${context}|ed25519`, 32);
        const mlSeed = hkdf(sha256, seed, undefined, `${context}|ml-dsa-65`, 32);
        let key: ReturnType<typeof hybridSigKeygen>;
        try { key = hybridSigKeygen(edSeed, mlSeed); } finally { seed.fill(0); edSeed.fill(0); mlSeed.fill(0); }
        try {
          const publicKey = toHex(key.publicKey);
          if (!proof && !sign) return {result: {publicKey, generation}};
          let msg: Uint8Array, purpose: string;
          try {
            if (proof) {
              if (a.newGeneration !== generation || a.challenge !== preparationId) throw new Error("preparation mismatch");
              msg = canonicalVaultWriterReplacementV3({...a, vaultId, writerPub: publicKey} as unknown as VaultWriterReplacementV3);
              purpose = TAG_VAULT_WRITER_REPLACEMENT_V3;
            } else {
              msg = canonicalVaultWriteV3({...a, vaultId, writerPub: publicKey} as unknown as VaultWriteV3);
              purpose = TAG_VAULT_WRITE_V3;
            }
          } catch { throw new KeydError("bad-request", "invalid Vault replacement request"); }
          return {result: {sig: toHex(hybridSign(key.secretKey, purpose, msg))}, purpose};
        } finally {key.secretKey.fill(0);}
      }
      case "vault.public.v3":
      case "vault.sign.v3":
      case "vault.prove.v3": {
        noExtraArgs(a, req.op === "vault.public.v3" ? ["vaultId"] : req.op === "vault.sign.v3" ? ["vaultId", "genesisDigest", "grantId", "headDigest", "permissionsDigest", "operationId", "op", "target", "payloadDigest", "issuedAt"] : ["vaultId", "genesisDigest", "stateDigest", "grantId", "permissionsDigest", "pairingSession", "challenge"]);
        const vaultId = toHex(hexArg(a, "vaultId", { exact: 16 }));
        const root = this.#vaultWriterSeed;
        if (!root) throw new KeydError("not-provisioned", "Vault writer key is unavailable");
        const context = `flagship/keyd/vault-writer/v3|${vaultId}`;
        const edSeed = hkdf(sha256, root, undefined, `${context}|ed25519`, 32);
        const mlSeed = hkdf(sha256, root, undefined, `${context}|ml-dsa-65`, 32);
        let key: ReturnType<typeof hybridSigKeygen>;
        try { key = hybridSigKeygen(edSeed, mlSeed); } finally { edSeed.fill(0); mlSeed.fill(0); }
        try {
          const publicKey = toHex(key.publicKey);
          if (req.op === "vault.public.v3") return { result: { publicKey } };
          if (req.op === "vault.prove.v3") {
            const fields = { vaultId, writerPub: publicKey, genesisDigest: toHex(hexArg(a, "genesisDigest", { exact: 32 })), stateDigest: toHex(hexArg(a, "stateDigest", { exact: 32 })), grantId: toHex(hexArg(a, "grantId", { exact: 16 })), permissionsDigest: toHex(hexArg(a, "permissionsDigest", { exact: 32 })), pairingSession: toHex(hexArg(a, "pairingSession", { exact: 32 })), challenge: toHex(hexArg(a, "challenge", { exact: 32 })) };
            const msg = canonicalVaultWriterEnrollmentV3(fields);
            return { result: { sig: toHex(hybridSign(key.secretKey, TAG_VAULT_WRITER_ENROLLMENT_V3, msg)) }, purpose: TAG_VAULT_WRITER_ENROLLMENT_V3 };
          }
          const request = { ...a, writerPub: publicKey } as unknown as VaultWriteV3;
          let message: Uint8Array;
          try { message = canonicalVaultWriteV3(request); }
          catch { throw new KeydError("bad-request", "invalid Vault writer request"); }
          return { result: { sig: toHex(hybridSign(key.secretKey, TAG_VAULT_WRITE_V3, message)) }, purpose: TAG_VAULT_WRITE_V3 };
        } finally { key.secretKey.fill(0); }
      }
      case "vault.public":
      case "vault.sign": {
        noExtraArgs(a, req.op === "vault.public" ? [] : ["vaultId", "op", "slot", "object", "arg", "issuedAt"]);
        const key = this.#vaultWriter;
        if (!key) throw new KeydError("not-provisioned", "Vault writer key is unavailable");
        const publicKey = toHex(key.publicKey);
        if (req.op === "vault.public") return { result: { publicKey } };
        const request = parseVaultRequest({ ...a, signerPub: publicKey });
        if (!request || request.op === "download" || request.op === "writer-revoke"
          || [a.slot, a.object, a.arg].some((value) => typeof value !== "string")) {
          throw new KeydError("bad-request", "invalid Vault writer request");
        }
        const msg = vaultRequestCanonicalBytes(request);
        return { result: { sig: toHex(hybridSign(key.secretKey, TAG_VAULT_REQUEST, msg)) }, purpose: TAG_VAULT_REQUEST };
      }
      case "sign.hybrid": {
        // The same purpose list as `sign`, signed with the STK AND its ML-DSA-65 key
        // (flagship/hybrid-sig/ed25519-mldsa65/v1, purpose = the message's own tag).
        noExtraArgs(a, ["msg"]);
        const msg = hexArg(a, "msg", { min: 1 });
        const mldsaPubHex = this.#mldsaPubHexOrThrow();
        const purpose = checkSign(msg, this.#pubHex, this.#purposes, { mldsaPubHex, ...(this.#kemKeyIdHex ? { kemKeyIdHex: this.#kemKeyIdHex } : {}) });
        if (!validatePurposeTag(purpose)) throw new KeydError("forbidden", "that purpose has no hybrid form");
        const sk = new Uint8Array(64);
        sk.set(this.#seed, 0);
        sk.set(this.#pqSeed!, 32);
        try {
          return { result: { sig: toHex(hybridSign(sk, purpose, msg)) }, purpose };
        } finally {
          sk.fill(0);
        }
      }
      case "unseal": {
        // Only for a sealed message the daemon must read, checked by its shape once opened:
        // a sealed key (SWK, CGK, ACME account) never comes back out (provision.* and
        // acme.importGranted open those here and keep them).
        noExtraArgs(a, ["blob", "purpose"]);
        const blob = hexArg(a, "blob", { min: 44, max: 1024 * 1024 });
        const purpose = strArg(a, "purpose", 32);
        if (!UNSEAL_PURPOSES.has(purpose)) throw new KeydError("forbidden", "keyd opens no sealed message of that kind");
        let plain: Uint8Array;
        try {
          // A disk passphrase comes hybrid-sealed to the receive key (boxKem.ts); a pairing order still to the STK.
          if (purpose === "disk-rekey-key") {
            if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
            plain = openAtBox({ kemSeed: this.#kemSeedOrThrow(), purpose: PURPOSE_DISK_REKEY_SEAL, serverDomain: this.#owner.serverFqdn, sealed: blob });
          } else {
            plain = openSealedFromEd25519Recipient(blob, this.#seed);
          }
        } catch (e) {
          if (e instanceof KeydError) throw e;
          throw new KeydError("failed", "could not open the blob");
        }
        if (purpose === "disk-rekey-key" ? !isDiskRekeyKey(plain) : !isPairingOrder(plain)) {
          plain.fill(0);
          throw new KeydError("forbidden", purpose === "disk-rekey-key" ? "the sealed message is not a disk re-key" : "the sealed message is not a pairing order");
        }
        return { result: { plain: toHex(plain) } };
      }
      case "swk.hkdf": {
        // Only the two fixed, unsalted subkeys the daemon itself needs (peer-backup key, backup
        // manifest key). The chunk, LLM, app-secret and TLS-at-rest subkeys are used through
        // their own operations, so they never leave keyd.
        noExtraArgs(a, ["salt", "info"]);
        const info = strArg(a, "info", 128);
        if (!SWK_HKDF_LABELS.has(info)) throw new KeydError("forbidden", "that derivation label is not allowed");
        const salt = hexArg(a, "salt", { max: 0 });
        return { result: { key: toHex(hkdf(sha256, this.#swkOrThrow(), salt, new TextEncoder().encode(info), 32)) } };
      }
      case "swk.seal": {
        const b = sealLlmPayload(this.#req(a, "pt"), this.#swkOrThrow());
        return { result: { ciphertext: toHex(b.ciphertext), nonce: toHex(b.nonce) } };
      }
      case "swk.open": {
        noExtraArgs(a, ["ciphertext", "nonce"]);
        const blob = { ciphertext: hexArg(a, "ciphertext", { min: 16, max: 3 * 1024 * 1024 }), nonce: hexArg(a, "nonce", { exact: 12 }) };
        return { result: { pt: toHex(this.#guard(() => this.#withAnySwk((k) => openLlmPayload(blob, k)))) } };
      }
      case "swk.encryptChunk": {
        const c = encryptChunk(this.#req(a, "pt"), this.#swkOrThrow());
        return { result: { ciphertext: toHex(c.ciphertext), nonce: toHex(c.nonce), contentHash: toHex(c.contentHash) } };
      }
      case "swk.decryptChunk": {
        noExtraArgs(a, ["ciphertext", "nonce", "contentHash"]);
        const chunk = {
          ciphertext: hexArg(a, "ciphertext", { min: 16, max: 3 * 1024 * 1024 }),
          nonce: hexArg(a, "nonce", { exact: 12 }),
          contentHash: hexArg(a, "contentHash", { exact: 32 }),
        };
        return { result: { pt: toHex(this.#guard(() => this.#withAnySwk((k) => decryptChunk(chunk, k)))) } };
      }
      case "swk.deriveServiceSecret": {
        noExtraArgs(a, ["serviceId"]);
        const serviceId = strArg(a, "serviceId", 200);
        if (!isServiceId(serviceId)) throw new KeydError("bad-request", "serviceId must be <creator>--<slug> or <slug>");
        return { result: { secret: toHex(deriveServiceSecret(this.#identitySwk(this.#swkOrThrow()), serviceId)) } };
      }
      case "swk.deriveTlsKey": {
        noExtraArgs(a, ["serverId"]);
        const id = strArg(a, "serverId", 253);
        return { result: { key: toHex(hkdf(sha256, this.#identitySwk(this.#swkOrThrow()), new TextEncoder().encode(id), new TextEncoder().encode("flagship.tls.v1"), 32)) } };
      }
      case "swk.deriveBackupManifestKey":
        noExtraArgs(a, []);
        return { result: { key: toHex(deriveBackupManifestKey(this.#swkOrThrow())) } };
      case "cgk.seal":
        return { result: { blob: toHex(sealGossip(this.#req(a, "pt"), this.#cgkOrThrow())) } };
      case "cgk.open":
        return { result: { pt: toHex(this.#guard(() => openGossip(this.#req(a, "blob"), this.#cgkOrThrow()))) } };
      case "cgk.deriveAppCopyEnvKey": {
        noExtraArgs(a, ["info"]);
        const info = hexArg(a, "info", { min: 1, max: 512 });
        if (!new TextDecoder().decode(info).startsWith("flagship/app-copy-env/v1|")) {
          throw new KeydError("forbidden", "app-copy env key info must be purpose-tagged");
        }
        return { result: { key: toHex(new Uint8Array(hkdfSync("sha256", this.#cgkOrThrow(), new Uint8Array(0), info, 32))) } };
      }
      case "cgk.gossipMac":
      case "cgk.accessSyncMac": {
        // A MAC over the box's own two gossip message kinds only, so the CGK is never a general
        // MAC oracle and never leaves keyd.
        noExtraArgs(a, ["msg"]);
        const msg = hexArg(a, "msg", { min: 1, max: MAX_MAC_BYTES });
        const gossip = req.op === "cgk.gossipMac";
        const tag = gossip ? GOSSIP_TAG : ACCESS_SYNC_TAG;
        if (!Buffer.from(msg.subarray(0, tag.length)).equals(Buffer.from(tag))) {
          throw new KeydError("forbidden", `the gossip key MACs ${tag.slice(0, -1)} messages only`);
        }
        const key = gossip ? this.#cgkOrThrow() : hkdf(sha256, this.#cgkOrThrow(), new Uint8Array(0), new TextEncoder().encode(ACCESS_SYNC_KEY_INFO), 32);
        return { result: { mac: toHex(hmac(sha256, key, msg)) } };
      }
      case "policy.rename": {
        // The owner moves this box to another name in the same account (Migrate: the replacement takes the retired
        // server's name). keyd takes the new name only from the owner's own signed root entitlement for THIS key, never
        // on the daemon's word, and only inside the account zone the box already sits in.
        noExtraArgs(a, ["username", "podCanonical", "issuedAt", "signatureHex"]);
        if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
        const username = strArg(a, "username", 64);
        const canonical = strArg(a, "podCanonical", 253).toLowerCase();
        if (typeof a.issuedAt !== "number" || !Number.isSafeInteger(a.issuedAt) || a.issuedAt < 0) throw new KeydError("bad-request", "issuedAt must be a non-negative integer");
        const sig = strArg(a, "signatureHex", 128);
        if (!/^[0-9a-f]{128}$/.test(sig)) throw new KeydError("bad-request", "signatureHex must be 128 hex characters");
        const zone = accountZoneOf(canonical);
        if (zone === null || zone !== accountZoneOf(this.#owner.serverFqdn)) throw new KeydError("forbidden", "a box moves only within its own account");
        const statement = new TextEncoder().encode(["flagship/root-entitlement/v1", username, this.#pubHex, canonical, a.issuedAt].join("|"));
        const signer = this.#owner.adminRootPubHex ?? toHex(this.#owner.irkPub);
        let ok = false;
        try {
          ok = ed.verify(Buffer.from(sig, "hex"), statement, Buffer.from(signer, "hex"));
        } catch {
          ok = false;
        }
        if (!ok) throw new KeydError("forbidden", "the owner did not sign this move for this box");
        if (canonical !== this.#owner.serverFqdn) {
          if (this.#policyPath) {
            writeFileSync(`${this.#policyPath}.tmp`, JSON.stringify({ serverFqdn: canonical }), { mode: 0o400 });
            renameSync(`${this.#policyPath}.tmp`, this.#policyPath);
          }
          this.#owner = { ...this.#owner, serverFqdn: canonical };
          this.#tls?.setAllowedNames(new Set(namesFor(canonical)));
        }
        return { result: { serverFqdn: canonical } };
      }
      case "tls.createKey": {
        noExtraArgs(a, ["names"]);
        if (!Array.isArray(a.names) || a.names.some((n) => typeof n !== "string")) throw new KeydError("bad-request", "names must be a list of strings");
        const r = this.#tlsOrThrow().createKey(a.names as string[]);
        return { result: { handle: r.handle, spki: r.spkiHex } };
      }
      case "tls.csr": {
        noExtraArgs(a, ["handle"]);
        return { result: { csr: toHex(this.#tlsOrThrow().csr(strArg(a, "handle", 32))) } };
      }
      case "tls.install": {
        noExtraArgs(a, ["handle", "chain"]);
        const chain = pemArg(a, "chain");
        const r = this.#tlsOrThrow().install(strArg(a, "handle", 32), chain);
        return { result: { notBefore: r.notBefore, notAfter: r.notAfter, names: r.names } };
      }
      case "tls.activate": {
        noExtraArgs(a, ["handle", "slot"]);
        let slot: ActivateSlot | undefined;
        if (a.slot !== undefined) {
          if (typeof a.slot !== "string" || ![...TLS_SLOTS, "direct"].includes(a.slot)) throw new KeydError("bad-request", "slot must be control, apps or direct");
          slot = a.slot as ActivateSlot;
        }
        this.#tlsOrThrow().activate(strArg(a, "handle", 32), slot);
        return { result: { active: true } };
      }
      case "tls.active": {
        noExtraArgs(a, []);
        const tls = this.#tlsOrThrow();
        return { result: { active: tls.active(), serving: tls.servingCerts() } };
      }
      case "tls.sign": {
        // keyd builds the signed input itself from the TLS fields, so the certificate key signs
        // TLS 1.3 CertificateVerify and TLS 1.2 ServerKeyExchange inputs and nothing else.
        const handle = strArg(a, "handle", 32);
        const version = strArg(a, "tls", 8);
        let message: Uint8Array;
        if (version === "1.3") {
          noExtraArgs(a, ["handle", "tls", "transcriptHash"]);
          const th = hexArg(a, "transcriptHash", { min: 32, max: 48 });
          if (th.length !== 32 && th.length !== 48) throw new KeydError("bad-request", "transcriptHash must be 32 or 48 bytes");
          message = tls13ServerSignedMessage(th);
        } else if (version === "1.2") {
          noExtraArgs(a, ["handle", "tls", "clientRandom", "serverRandom", "params"]);
          const cr = hexArg(a, "clientRandom", { exact: 32 });
          const sr = hexArg(a, "serverRandom", { exact: 32 });
          const params = hexArg(a, "params", { min: 4, max: 4 + 133 });
          if (!isEcdheParams(params)) throw new KeydError("bad-request", "params must be named-curve ECDHE parameters");
          message = tls12ServerSignedMessage(cr, sr, params);
        } else {
          throw new KeydError("bad-request", "tls must be 1.3 or 1.2");
        }
        return { result: { sig: toHex(this.#tlsOrThrow().signHandshake(handle, message)) } };
      }
      case "tls.directNames": {
        // The box's direct names, each one the daemon verified under the owner's signed order. keyd bounds them to
        // its own account's derived names; a name that goes takes its keys with it.
        noExtraArgs(a, ["names"]);
        if (!Array.isArray(a.names) || a.names.some((n) => typeof n !== "string")) throw new KeydError("bad-request", "names must be a list of strings");
        return { result: this.#tlsOrThrow().setDirectNames(a.names as string[]) };
      }
      case "tls.list":
        noExtraArgs(a, []);
        return { result: { keys: this.#tlsOrThrow().list(), allowedNames: this.#tlsOrThrow().names(), directNames: this.#tlsOrThrow().directNames() } };
      case "tls.remove": {
        noExtraArgs(a, ["handle"]);
        this.#tlsOrThrow().remove(strArg(a, "handle", 32));
        return { result: { removed: true } };
      }
      case "acme.create": {
        noExtraArgs(a, []);
        this.#acmeOrThrow().create();
        return { result: { jwk: this.#acmeOrThrow().jwk() } };
      }
      case "acme.importGranted": {
        // The owner sealed the account key to this box's identity; keyd opens it and keeps it.
        noExtraArgs(a, ["blob"]);
        const blob = hexArg(a, "blob", { min: 44, max: 64 * 1024 });
        let pem: string;
        try {
          pem = new TextDecoder().decode(openSealedFromEd25519Recipient(blob, this.#seed));
        } catch {
          throw new KeydError("failed", "could not open the granted account key");
        }
        this.#acmeOrThrow().importPem(pem);
        return { result: { jwk: this.#acmeOrThrow().jwk() } };
      }
      case "acme.jwk": {
        noExtraArgs(a, []);
        const acct = this.#acmeOrThrow();
        return { result: { present: acct.present, ...(acct.present ? { jwk: acct.jwk(), thumbprint: acct.thumbprint() } : {}) } };
      }
      case "acme.sign": {
        noExtraArgs(a, ["kind", "url", "nonce", "kid", "contact", "names", "handle", "certificate", "reason"]);
        const kind = strArg(a, "kind", 24);
        const base = { url: strArg(a, "url", 512), nonce: strArg(a, "nonce", 128) };
        const kid = () => strArg(a, "kid", 512);
        let req: AcmeRequest;
        switch (kind) {
          case "newAccount": req = { kind, ...base, contact: strArg(a, "contact", 256) }; break;
          case "newOrder":
            if (!Array.isArray(a.names) || a.names.some((n) => typeof n !== "string")) throw new KeydError("bad-request", "names must be a list of strings");
            req = { kind, ...base, kid: kid(), names: a.names as string[] };
            break;
          case "postAsGet": req = { kind, ...base, kid: kid() }; break;
          case "challenge": req = { kind, ...base, kid: kid() }; break;
          case "finalize": req = { kind, ...base, kid: kid(), handle: strArg(a, "handle", 32) }; break;
          case "revoke": req = { kind, ...base, kid: kid(), certificateDer: hexArg(a, "certificate", { min: 64, max: 16 * 1024 }), reason: typeof a.reason === "number" ? a.reason : 0 }; break;
          default: throw new KeydError("bad-request", "unknown ACME request kind");
        }
        return { result: this.#acmeOrThrow().sign(req) };
      }
      case "provision.swk":
      case "provision.cgk": {
        // A key slot is filled only on proof of authority, never by whoever writes first:
        // `sealed` is the owner's delivery sealed to this box, with the owner's signature over
        // `flagship/<swk|cgk>-delivery/v1|<server>|<sealed>|<issuedAt>` under the owner key root
        // pinned at the boot ceremony; keyd checks it, opens it and keeps the key, so it never
        // passes through the daemon. `key` is a key the box already held (an install blob or a
        // legacy file), let in only with the boot ceremony's one-time token while it is valid.
        noExtraArgs(a, ["key", "sealed", "serverDomain", "issuedAt", "signature", "ceremony"]);
        const which = req.op === "provision.swk" ? "swk" : "cgk";
        if ((a.key === undefined) === (a.sealed === undefined)) throw new KeydError("bad-request", "give key or sealed");
        let key: Uint8Array;
        if (a.sealed !== undefined) {
          const sealed = hexArg(a, "sealed", { min: 1136, max: 4096 });
          const domain = strArg(a, "serverDomain", 253);
          if (typeof a.issuedAt !== "number" || !Number.isSafeInteger(a.issuedAt) || a.issuedAt < 0) {
            throw new KeydError("bad-request", "issuedAt must be a non-negative integer");
          }
          const signature = hexArg(a, "signature", { exact: 64 });
          if (!this.#owner) throw new KeydError("forbidden", "no owner key is pinned for this box");
          const signed = new TextEncoder().encode(`flagship/${which}-delivery/v2|${domain}|${toHex(sealed)}|${a.issuedAt}`);
          let ok = false;
          try {
            ok = domain.toLowerCase() === this.#owner.serverFqdn && ed.verify(signature, signed, this.#owner.irkPub);
          } catch {
            ok = false;
          }
          if (!ok) throw new KeydError("forbidden", "the owner did not sign this delivery for this box");
          try {
            key = openAtBox({
              kemSeed: this.#kemSeedOrThrow(),
              purpose: which === "swk" ? PURPOSE_SWK_DELIVERY_V2 : PURPOSE_CGK_DELIVERY_V2,
              serverDomain: this.#owner.serverFqdn,
              sealed,
            });
          } catch (e) {
            if (e instanceof KeydError) throw e;
            throw new KeydError("failed", "could not open the sealed key");
          }
          if (key.length !== 32) {
            key.fill(0);
            throw new KeydError("failed", "the sealed key is not 32 bytes");
          }
        } else {
          if (a.serverDomain !== undefined || a.issuedAt !== undefined || a.signature !== undefined) {
            throw new KeydError("bad-request", "a raw key carries only the ceremony token");
          }
          key = hexArg(a, "key", { exact: 32 });
          const token = hexArg(a, "ceremony", { exact: 32 });
          const c = this.#ceremony;
          if (!c || this.#now() > c.notAfter || !Buffer.from(c.token).equals(Buffer.from(token))) {
            key.fill(0);
            throw new KeydError("forbidden", "a raw key is let in only during the boot ceremony");
          }
        }
        const current = which === "swk" ? this.#swk : this.#cgk;
        // A key is provisioned once. Replacing one is a restore or replacement workflow (a new
        // keyd state, made offline by root), never a request over the socket.
        if (current) {
          const same = Buffer.from(current).equals(Buffer.from(key));
          key.fill(0);
          if (same) return { result: { stored: false, already: true } };
          throw new KeydError("forbidden", `${which} is already provisioned`);
        }
        this.#store?.save(which, key);
        if (which === "swk") this.#swk = key.slice();
        else this.#cgk = key.slice();
        key.fill(0);
        // The ceremony token lets each empty slot in once; with both filled it is spent.
        if (this.#swk && this.#cgk && this.#ceremony) {
          this.#ceremony.token.fill(0);
          this.#ceremony = null;
        }
        return { result: { stored: true } };
      }
      case "owner.rotate": {
        // The account's key lane, checked here under the admin root keyd holds (rekey.ts).
        noExtraArgs(a, ["events"]);
        const owner = this.#owner;
        if (!owner?.adminRootPubHex) throw new KeydError("forbidden", "no admin root is pinned for this box");
        const zone = accountZoneOf(owner.serverFqdn);
        if (!zone) throw new KeydError("forbidden", "this box's name names no account");
        const from: OwnerKeyState = this.#ownerKey ?? { irkPubHex: toHex(owner.irkPub), adminRootPubHex: owner.adminRootPubHex, epoch: null, slots: {} };
        let next: OwnerKeyState;
        try {
          next = applyLaneEvents(from, zone.split(".")[0]!, parseLaneEvents(a.events));
        } catch (e) {
          if (e instanceof OwnerRotateError) throw new KeydError("forbidden", e.message);
          throw new KeydError("failed", "internal error");
        }
        const moved = next.irkPubHex !== from.irkPubHex || next.adminRootPubHex !== from.adminRootPubHex || next.epoch !== from.epoch;
        if (moved || !this.#ownerKey) {
          saveOwnerKeyState(this.#ownerKeyPath, next);
          this.#ownerKey = next;
          this.#owner = { ...owner, irkPub: Uint8Array.from(Buffer.from(next.irkPubHex, "hex")), adminRootPubHex: next.adminRootPubHex };
        }
        return { result: { irkPubHex: next.irkPubHex, adminRootPubHex: next.adminRootPubHex, epoch: next.epoch, moved } };
      }
      case "rekey.cgk":
      case "rekey.swk": {
        // A key replaced after an account-key change: signed by the admin root keyd holds, for this box
        // and the epoch keyd reached, once per epoch (rekey.ts).
        const which = req.op === "rekey.swk" ? "swk" : "cgk";
        noExtraArgs(a, which === "swk" ? ["serverDomain", "toEpoch", "oldSwkCommit", "sealed", "issuedAt", "signature"] : ["serverDomain", "toEpoch", "sealed", "issuedAt", "signature"]);
        const owner = this.#owner;
        const state = this.#ownerKey;
        if (!owner?.adminRootPubHex || !state || state.epoch === null) throw new KeydError("forbidden", "keyd has not followed an account-key change");
        const domain = strArg(a, "serverDomain", 253);
        const sealed = hexArg(a, "sealed", { min: 1136, max: 4096 });
        const signature = hexArg(a, "signature", { exact: 64 });
        const num = (x: unknown) => (typeof x === "number" && Number.isSafeInteger(x) && x >= 0 ? x : null);
        const toEpoch = num(a.toEpoch);
        const issuedAt = num(a.issuedAt);
        if (toEpoch === null || issuedAt === null) throw new KeydError("bad-request", "toEpoch and issuedAt must be non-negative integers");
        const commit = which === "swk" ? strArg(a, "oldSwkCommit", 64) : "";
        if (which === "swk" && !/^[0-9a-f]{64}$/.test(commit)) throw new KeydError("bad-request", "oldSwkCommit must be 32 bytes hex");
        const text = which === "swk" ? canonicalSwkRekeyText(domain, toEpoch, commit, toHex(sealed), issuedAt) : canonicalCgkRekeyText(domain, toEpoch, toHex(sealed), issuedAt);
        if (domain.toLowerCase() !== owner.serverFqdn || !verifyRekeyText(text, toHex(signature), owner.adminRootPubHex)) {
          throw new KeydError("forbidden", "the admin root did not sign this re-key for this box");
        }
        if (toEpoch !== state.epoch) throw new KeydError("forbidden", "the re-key is not for the account key keyd holds");
        let key: Uint8Array;
        try {
          key = openAtBox({
            kemSeed: this.#kemSeedOrThrow(),
            purpose: which === "swk" ? PURPOSE_SWK_REKEY_SEAL : PURPOSE_CGK_REKEY_SEAL,
            serverDomain: owner.serverFqdn,
            toEpoch,
            sealed,
          });
        } catch (e) {
          if (e instanceof KeydError) throw e;
          throw new KeydError("failed", "could not open the sealed key");
        }
        if (key.length !== 32) {
          key.fill(0);
          throw new KeydError("failed", "the sealed key is not 32 bytes");
        }
        const current = which === "swk" ? this.#swk : this.#cgk;
        if (current && Buffer.from(current).equals(Buffer.from(key))) {
          key.fill(0);
          return { result: { stored: false, already: true } };
        }
        if ((state.slots[which] ?? -1) >= toEpoch) {
          key.fill(0);
          throw new KeydError("forbidden", `${which} was already replaced for this account key`);
        }
        if (which === "swk") {
          if (!current) {
            key.fill(0);
            throw new KeydError("forbidden", "no SWK to replace");
          }
          if (swkCommitHex(current) !== commit) {
            key.fill(0);
            throw new KeydError("forbidden", "the re-key does not replace the SWK this box holds");
          }
          const retired = [...this.#swkRetired, current];
          const all = new Uint8Array(retired.length * 32);
          retired.forEach((k, i) => all.set(k, i * 32));
          this.#store?.save("swk-retired", all);
          this.#store?.save("swk", key);
          this.#swkRetired = retired;
          this.#swk = key.slice();
        } else {
          this.#store?.save("cgk", key);
          this.#cgk?.fill(0);
          this.#cgk = key.slice();
        }
        key.fill(0);
        const next: OwnerKeyState = { ...state, slots: { ...state.slots, [which]: toEpoch } };
        saveOwnerKeyState(this.#ownerKeyPath, next);
        this.#ownerKey = next;
        return { result: { stored: true } };
      }
      case "org.pin": {
        // The org this box belongs to, set once with the boot ceremony's token (as a raw key is).
        noExtraArgs(a, ["orgId", "genesisHash", "serverDomain", "cgkVersion", "oarVersion", "oarHash", "ceremony"]);
        const token = hexArg(a, "ceremony", { exact: 32 });
        const c = this.#ceremony;
        if (!c || this.#now() > c.notAfter || !Buffer.from(c.token).equals(Buffer.from(token))) {
          throw new KeydError("forbidden", "an org is pinned only during the boot ceremony");
        }
        let pin: OrgCgkPin;
        try {
          pin = checkOrgCgkPin({
            orgId: a.orgId,
            genesisHash: a.genesisHash,
            serverDomain: a.serverDomain,
            cgkVersion: a.cgkVersion,
            ...(a.oarVersion !== undefined || a.oarHash !== undefined ? { oarVersion: a.oarVersion, oarHash: a.oarHash } : {}),
          });
        } catch (e) {
          throw new KeydError("bad-request", (e as Error).message);
        }
        if (this.#orgPin) {
          const same = this.#orgPin.orgId === pin.orgId && this.#orgPin.genesisHash === pin.genesisHash && this.#orgPin.serverDomain === pin.serverDomain;
          if (same) return { result: { stored: false, already: true } };
          throw new KeydError("forbidden", "this box is already pinned to an org");
        }
        this.#saveOrgPin(pin);
        return { result: { stored: true } };
      }
      case "org.head": {
        // The org chain the daemon pinned: keyd replays it and moves its head forward, never back, so a chain
        // later cut below it is refused (05c review F4).
        noExtraArgs(a, ["chain"]);
        if (!this.#orgPin) throw new KeydError("forbidden", "no org is pinned for this box");
        let head: { oarVersion: number; oarHash: string };
        try {
          head = verifyOrgHeadForKeyd(a.chain, this.#orgPin, this.#now());
        } catch (e) {
          if (e instanceof OrgCgkError) throw new KeydError(e.code === "malformed" ? "bad-request" : "forbidden", e.message);
          throw new KeydError("failed", "internal error");
        }
        const held = this.#orgPin.oarVersion;
        if (held === undefined || head.oarVersion > held) this.#saveOrgPin({ ...this.#orgPin, ...head });
        return { result: { oarVersion: Math.max(head.oarVersion, held ?? 0) } };
      }
      case "authority.pin": {
        // The account whose authorization chain decides the unlock projection, set once with the boot ceremony's
        // token; the recipe's head (optional) is where the first chain must reach.
        noExtraArgs(a, ["accountId", "genesisHash", "headVersion", "headHash", "ceremony"]);
        const token = hexArg(a, "ceremony", { exact: 32 });
        const c = this.#ceremony;
        if (!c || this.#now() > c.notAfter || !Buffer.from(c.token).equals(Buffer.from(token))) {
          throw new KeydError("forbidden", "the account is pinned only during the boot ceremony");
        }
        let pin: AuthorityPin;
        try {
          if ((a.headVersion === undefined) !== (a.headHash === undefined)) throw new AuthorityError("malformed", "headVersion and headHash go together");
          pin = checkAuthorityPin({
            v: 1,
            accountId: a.accountId,
            genesisHash: a.genesisHash,
            ...(a.headVersion !== undefined ? { head: { version: a.headVersion, stateHash: a.headHash } } : {}),
          });
        } catch (e) {
          throw new KeydError("bad-request", (e as Error).message);
        }
        if (this.#authorityPin) {
          const same = this.#authorityPin.accountId === pin.accountId && this.#authorityPin.genesisHash === pin.genesisHash;
          if (same) return { result: { stored: false, already: true } };
          throw new KeydError("forbidden", "this box is already pinned to an account");
        }
        this.#saveAuthorityPin(pin);
        return { result: { stored: true } };
      }
      case "authority.project": {
        // The /boot unlock projection, from a chain keyd verifies itself from the pinned genesis (authority.ts), for
        // the boot share keyd holds now.
        noExtraArgs(a, ["chain", "proposal"]);
        if (!this.#authorityPin) throw new KeydError("forbidden", "no account is pinned for this box");
        const share = this.#bootShareOrThrow();
        const serverId = this.#serverId();
        let r: ReturnType<typeof projectForKeyd>;
        try {
          r = projectForKeyd(this.#authorityPin, serverId, { chain: a.chain, proposal: a.proposal }, shareRef(share.current), this.#now());
        } catch (e) {
          throw this.#authorityFailure(e);
        }
        const sig = this.#stkHybridSign(TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(r.body));
        this.#saveAuthorityPin(r.pin);
        return { result: { projection: { body: r.body, sig }, version: r.body.version } };
      }
      case "access.record": {
        noExtraArgs(a, ["chain", "command", "headReceipt", "receiptKey"]);
        if (!this.#authorityPin || !this.#authorityPinPath) throw new KeydError("forbidden", "no account is pinned for this box");
        const now = this.#now();
        const serverId = this.#serverId();
        let verified: ReturnType<typeof verifyChainForKeyd>;
        try {
          verified = verifyChainForKeyd(this.#authorityPin, { chain: a.chain }, now);
        } catch (e) {
          throw this.#authorityFailure(e);
        }
        const body: AccessExecutionBody = {
          v: 1, executedAt: now,
          headReceipt: a.headReceipt as AccessExecutionBody["headReceipt"],
          receiptKey: a.receiptKey as AccessExecutionBody["receiptKey"],
        };
        const context: CommandContext = {
          head: verified.head, records: Object.fromEntries(verified.head.records), serverId, now, freshness: () => "fresh",
        };
        const command = accessExecutionVerdict(a.command, body, context, this.#receiptCaPin);
        if (!command || !this.#mldsaPubHex) throw new KeydError("forbidden", "access execution refused");
        const receipt = recordAccessExecution(this.#authorityPinPath, command, context, { ed: this.#pubHex, mldsa: this.#mldsaPubHex }, this.#receiptCaPin, () => {
          this.#saveAuthorityPin(verified.pin);
          return { ...body, signature: this.#stkHybridSign(TAG_ACCESS_EXECUTION, accessExecutionBytes(command, body)) };
        });
        return { result: { receipt } };
      }
      case "disk.provision": {
        // The install's LUKS passphrase P and the first boot share, once, with the boot ceremony's token (bootShare.ts).
        // The share goes back to the caller for /boot; P never leaves keyd.
        noExtraArgs(a, ["passphrase", "ceremony"]);
        this.#ceremonyOrThrow(hexArg(a, "ceremony", { exact: 32 }), "the disk passphrase is set only during the boot ceremony");
        const passphrase = hexArg(a, "passphrase", { exact: 64 });
        if (!this.#bootSharePath) throw new KeydError("not-provisioned", "this keyd keeps no boot share");
        if (this.#bootShare === "unreadable") throw new KeydError("forbidden", "the boot share file is unreadable");
        if (this.#bootShare) {
          if (Buffer.from(this.#bootShare.P, "hex").equals(Buffer.from(passphrase))) {
            return { result: { stored: false, already: true, ...shareRef(this.#bootShare.current), kBoot: this.#bootShare.current.key } };
          }
          throw new KeydError("forbidden", "this box already holds a disk passphrase");
        }
        const st = provisionBootShare(passphrase);
        passphrase.fill(0);
        this.#saveBootShare(st);
        return { result: { stored: true, ...shareRef(st.current), kBoot: st.current.key } };
      }
      case "boot.share.status": {
        noExtraArgs(a, []);
        const st = this.#bootShare;
        if (st === "unreadable") throw new KeydError("forbidden", "the boot share file is unreadable");
        if (!st) return { result: { provisioned: false } };
        return { result: { provisioned: true, keyslotGen: st.keyslotGen, ...shareRef(st.current), ...(st.pending ? { pending: shareRef(st.pending) } : {}) } };
      }
      case "unlock.wraps": {
        // Every unlock holder's wrap of S = P xor K_boot, from a chain keyd verifies itself, signed for .com. Starts a
        // new boot share when a credential that received S is no longer a holder (bootShare.ts).
        noExtraArgs(a, ["chain", "proposal"]);
        if (!this.#authorityPin) throw new KeydError("forbidden", "no account is pinned for this box");
        const share = this.#bootShareOrThrow();
        const serverId = this.#serverId();
        const now = this.#now();
        let v: ReturnType<typeof verifyChainForKeyd>;
        try {
          v = verifyChainForKeyd(this.#authorityPin, { chain: a.chain, proposal: a.proposal }, now);
        } catch (e) {
          throw this.#authorityFailure(e);
        }
        if (!v.head.body.servers.some((x) => x.serverId === serverId)) throw new KeydError("forbidden", "wrong-server");
        let w: ReturnType<typeof wrapsForKeyd>;
        try {
          w = wrapsForKeyd(share, v.head, serverId, now);
        } catch (e) {
          throw new KeydError("failed", e instanceof BootShareError ? e.message : "could not make the wraps");
        }
        const sig = this.#stkHybridSign(TAG_UNLOCK_WRAPS_DEPOSIT, canonicalJsonBytes(w.body));
        this.#saveBootShare(w.state);
        this.#saveAuthorityPin(v.pin);
        return {
          result: {
            deposit: { body: w.body, sig },
            rotated: w.rotated,
            ...(w.newShare ? { newShare: { shareGen: w.newShare.gen, shareId: w.body.shareId, kBoot: w.newShare.key } } : {}),
          },
        };
      }
      case "boot.share.commit": {
        // The open rotation's share is on /boot and its wraps are at .com: it becomes the box's share.
        noExtraArgs(a, ["shareGen"]);
        const share = this.#bootShareOrThrow();
        let c: ReturnType<typeof commitBootShare>;
        try {
          c = commitBootShare(share, a.shareGen);
        } catch (e) {
          if (e instanceof BootShareError) throw new KeydError(e.code === "malformed" ? "bad-request" : "forbidden", e.code === "malformed" ? e.message : e.code);
          throw e;
        }
        this.#saveBootShare(c.state);
        return { result: { ...shareRef(c.state.current), retired: c.retired } };
      }
      case "disk.backup.sign": {
        // The box-signed disk-backup manifest (pq-suites.md §31.2 R2) over a backup the daemon sealed, at keyd's own
        // keyslot generation and committing to keyd's P (install) or to the passphrase a keyslot change moves to.
        noExtraArgs(a, ["backup", "next"]);
        const share = this.#bootShareOrThrow();
        const serverId = this.#serverId();
        const next = a.next === undefined ? undefined : hexArg(a, "next", { exact: 64 });
        let fields: ReturnType<typeof diskBackupManifestForKeyd>;
        try {
          fields = diskBackupManifestForKeyd(share, a.backup, next, this.#now());
        } catch (e) {
          throw new KeydError("bad-request", e instanceof Error ? e.message : "bad backup");
        } finally {
          next?.fill(0);
        }
        if (fields.serverId !== serverId) throw new KeydError("forbidden", "wrong-server");
        if (this.#authorityPin && fields.accountId !== this.#authorityPin.accountId) throw new KeydError("forbidden", "wrong-account");
        const sig = this.#stkHybridSign(PURPOSE_DISK_BACKUP_MANIFEST, diskBackupManifestStatement(fields));
        return { result: { manifest: { v: 1, ...fields, sig } } };
      }
      case "disk.keyslot.report": {
        // The disk's keyslot generation, signed for the heartbeat (§31.2 R2): the daemon cannot state a lower one.
        noExtraArgs(a, []);
        const share = this.#bootShareOrThrow();
        const r = { serverId: this.#serverId(), keyslotGen: share.keyslotGen, issuedAt: this.#now() };
        return { result: { report: { ...r, sig: this.#stkHybridSign(PURPOSE_DISK_KEYSLOT, diskKeyslotStatement(r)) } } };
      }
      case "disk.keyslot.stage":
      case "disk.keyslot.advance": {
        // stage: both keyslots open the disk and the wraps move to the new passphrase; advance: the old keyslot is
        // gone and the staged passphrase is keyd's P at the next generation (bootShare.ts).
        noExtraArgs(a, ["current", "next"]);
        const share = this.#bootShareOrThrow();
        const current = hexArg(a, "current", { exact: 64 });
        const next = hexArg(a, "next", { exact: 64 });
        let r: ReturnType<typeof advanceKeyslot>;
        try {
          r = (req.op === "disk.keyslot.stage" ? stageKeyslot : advanceKeyslot)(share, current, next);
        } catch (e) {
          if (e instanceof BootShareError) throw new KeydError(e.code === "malformed" ? "bad-request" : "forbidden", e.code === "malformed" ? e.message : e.code);
          throw e;
        } finally {
          current.fill(0);
          next.fill(0);
        }
        if (!r.already) this.#saveBootShare(r.state);
        return { result: { keyslotGen: r.state.keyslotGen, already: r.already } };
      }
      case "cgk.orgAdopt": {
        // A rotated org CGK, only on evidence keyd checks itself (orgCgk.ts): never the daemon's word.
        noExtraArgs(a, ["chain", "ring", "recipients", "approvals", "key", "between"]);
        if (!this.#orgPin) throw new KeydError("forbidden", "no org is pinned for this box");
        let adopted: ReturnType<typeof verifyOrgCgkAdoption>;
        try {
          adopted = verifyOrgCgkAdoption(a, this.#orgPin, this.#now());
        } catch (e) {
          if (e instanceof OrgCgkError) throw new KeydError(e.code === "malformed" ? "bad-request" : "forbidden", e.message);
          throw new KeydError("failed", "internal error");
        }
        this.#store?.save("cgk", adopted.key);
        this.#cgk?.fill(0);
        this.#cgk = adopted.key;
        // The head and the ring keyd now holds: a later chain must reach this head, the next ring link to this one.
        const keepHead = this.#orgPin.oarVersion !== undefined && this.#orgPin.oarVersion > adopted.oarVersion;
        this.#saveOrgPin({
          ...this.#orgPin,
          cgkVersion: adopted.version,
          cgkRingSha256: adopted.ringSha256,
          ...(keepHead ? {} : { oarVersion: adopted.oarVersion, oarHash: adopted.oarHash }),
        });
        return { result: { version: adopted.version } };
      }
      case "archive.create":
      case "archive.passcodeSlot":
      case "archive.import":
      case "archive.restoreOpen":
      case "archive.sealFrame":
      case "archive.openFrame":
      case "archive.sealBody":
      case "archive.openBody":
      case "archive.close":
        return { result: this.#archive.handle(req.op, a) };
      default:
        throw new KeydError("unknown-op", "unknown operation");
    }
  }

  #saveAuthorityPin(pin: AuthorityPin): void {
    if (this.#authorityPinPath) {
      writeDurable(this.#authorityPinPath, authorityPinJson(pin));
    }
    this.#authorityPin = pin;
  }

  #saveBootShare(st: BootShareState): void {
    if (this.#bootSharePath) {
      const tmp = `${this.#bootSharePath}.tmp`;
      writeFileSync(tmp, bootShareJson(st), { mode: 0o600 });
      renameSync(tmp, this.#bootSharePath);
    }
    this.#bootShare = st;
  }

  #bootShareOrThrow(): BootShareState {
    if (this.#bootShare === "unreadable") throw new KeydError("forbidden", "the boot share file is unreadable");
    if (!this.#bootShare) throw new KeydError("forbidden", "no-boot-share");
    return this.#bootShare;
  }

  #ceremonyOrThrow(token: Uint8Array, why: string): void {
    const c = this.#ceremony;
    if (!c || this.#now() > c.notAfter || !Buffer.from(c.token).equals(Buffer.from(token))) throw new KeydError("forbidden", why);
  }

  /** This box's serverId: the key id of the STK hybrid key (§28.1). */
  #serverId(): string {
    const stkPub = Buffer.from(this.#pubHex + this.#mldsaPubHexOrThrow(), "hex");
    return toHex(pqKeyId(0x0002, stkPub));
  }

  #stkHybridSign(purpose: string, payload: Uint8Array): string {
    const sk = new Uint8Array(64);
    sk.set(this.#seed, 0);
    sk.set(this.#pqSeed!, 32);
    try {
      return toHex(hybridSign(sk, purpose, payload));
    } finally {
      sk.fill(0);
    }
  }

  #authorityFailure(e: unknown): KeydError {
    if (e instanceof AuthorityError) {
      // A proposal seen for the first time on a refused call still starts keyd's own delay.
      if (e.pin) this.#saveAuthorityPin(e.pin);
      return new KeydError(e.code === "malformed" ? "bad-request" : "forbidden", e.code === "malformed" ? e.message : e.code);
    }
    return new KeydError("failed", "internal error");
  }

  #saveOrgPin(pin: OrgCgkPin): void {
    if (this.#orgPinPath) {
      const tmp = `${this.#orgPinPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(pin), { mode: 0o600 });
      renameSync(tmp, this.#orgPinPath);
    }
    this.#orgPin = pin;
  }

  #req(a: Record<string, unknown>, name: string): Uint8Array {
    noExtraArgs(a, [name]);
    return hexArg(a, name, { min: 0, max: 3 * 1024 * 1024 });
  }

  #guard<T>(f: () => T): T {
    try {
      return f();
    } catch (e) {
      if (e instanceof KeydError) throw e;
      throw new KeydError("failed", "authentication failed");
    }
  }

  #kemSeedOrThrow(): Uint8Array {
    if (!this.#kemSeed) throw new KeydError("not-provisioned", "no receive key provisioned");
    return this.#kemSeed;
  }

  #mldsaPubHexOrThrow(): string {
    if (!this.#mldsaPubHex) throw new KeydError("not-provisioned", "no ML-DSA key provisioned");
    return this.#mldsaPubHex;
  }

  #acmeOrThrow(): AcmeAccount {
    if (!this.#acme) throw new KeydError("not-provisioned", "this keyd serves no ACME account");
    return this.#acme;
  }

  #tlsOrThrow(): TlsKeys {
    if (!this.#tls) throw new KeydError("not-provisioned", "this keyd serves no TLS keys");
    return this.#tls;
  }

  #heldOrThrow(): HeldRevocationsState {
    if (!this.#held) throw new KeydError("failed", "keyd's revocations file is damaged, so it signs no master assertion");
    return this.#held;
  }

  /** The box's first SWK: derivations that must survive an SWK re-key (app member ids, TLS-at-rest). */
  #identitySwk(current: Uint8Array): Uint8Array {
    return this.#swkRetired[0] ?? current;
  }

  /** Opens with the current SWK, then the replaced ones, newest first. */
  #withAnySwk<T>(f: (k: Uint8Array) => T): T {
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

  #swkOrThrow(): Uint8Array {
    if (!this.#swk) throw new KeydError("not-provisioned", "no SWK provisioned");
    return this.#swk;
  }
  #cgkOrThrow(): Uint8Array {
    if (!this.#cgk) throw new KeydError("not-provisioned", "no CGK provisioned");
    return this.#cgk;
  }
}

function verifyHex(sig: string, m: Uint8Array, pub: string): boolean {
  try {
    return ed.verify(Buffer.from(sig, "hex"), m, Buffer.from(pub, "hex"));
  } catch {
    return false;
  }
}

function readJsonOrNull(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch {
    return null;
  }
}

/** `revocation-list.json`'s issuedAt; null when missing or damaged (master waits for the next list). */
function loadListAt(path: string | null): number | null {
  if (!path) return null;
  const v = readJsonOrNull(path) as { issuedAt?: unknown } | null;
  return v && typeof v.issuedAt === "number" && Number.isSafeInteger(v.issuedAt) && v.issuedAt > 0 ? v.issuedAt : null;
}

/** keyd's `revocations.json`: empty when missing, null when unreadable. */
function loadHeld(path: string | null): HeldRevocationsState | null {
  if (!path) return normalizeHeldRevocations({});
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ENOENT" ? normalizeHeldRevocations({}) : null;
  }
  try {
    const v = JSON.parse(text) as unknown;
    if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
    const o = v as Record<string, unknown>;
    const strs = (x: unknown) => (x === undefined ? [] : Array.isArray(x) && x.every((y) => typeof y === "string") ? (x as string[]) : null);
    const grants = strs(o.grants);
    const keys = strs(o.keys);
    const ranksRaw = o.ranks ?? {};
    if (!grants || !keys || typeof ranksRaw !== "object" || ranksRaw === null || Array.isArray(ranksRaw)) return null;
    const ranks: HeldRevocationsState["ranks"] = {};
    for (const [k, r] of Object.entries(ranksRaw as Record<string, unknown>)) {
      const x = r as { issuedAt?: unknown; rank?: unknown } | null;
      if (!x || typeof x.issuedAt !== "number" || !Number.isSafeInteger(x.issuedAt) || x.issuedAt < 0 || typeof x.rank !== "string") return null;
      ranks[k] = { issuedAt: x.issuedAt, rank: x.rank };
    }
    return normalizeHeldRevocations({ grants, keys, ranks });
  } catch {
    return null;
  }
}
