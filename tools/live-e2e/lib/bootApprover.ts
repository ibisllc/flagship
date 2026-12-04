/**
 * The owner's phone answering a LUKS box's start-up, simulated in node for the ISO lanes (a gym fleet box has
 * no encrypted disk and never asks). Mirrors the webapp's lib/bootApproval.js (the co-equal client):
 *
 *   1. POST /api/secret-requests on `.com` with an IRK-signed mailbox claim: the account's pending requests.
 *   2. Keep only this server's, signed by the key they name (the STK, or the boot key a disk unlock is signed
 *      with; the lane's own box, so the binding to the directory STK is reported, not enforced).
 *   3. unlock-key: GET the disk key `.com` holds (`/sealed-luks-key`, read token), open it with the account
 *      receive key (pq-suites.md §24; a pre-0.5 X25519 copy with the IRK seed), answer with a v2 reply (strict from
 *      genesis, B-1: the box's v2 material verified under its STK binding, the request's v2 extension under the boot
 *      key's hybrid key, the reply hybrid-sealed to the per-boot reply key and signed by the account key's hybrid
 *      key), POST it to the boot worker under an owner-IRK `Flagship-Boot-v1` header. A request without v2 (a box
 *      whose daemon has not run and whose installer made none) gets the classical v1 answer, as the webapp's. entitlement: answer with an admin-root-signed
 *      RootEntitlement carrier. After the first unlock, deposit the entitlement too (consent to boot is
 *      consent to serve), as the apps do.
 *
 * Never used against a box the lane did not make; the keys are the lane's throwaway account's.
 */
import { randomBytes } from "node:crypto";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  buildAutoUnlockLeaseV2,
  buildBootReplyV2,
  buildSealedSecretResponse,
  sealLeaseV3,
  verifiedBootKey,
  verifyBootPq,
  verifySecretRequestV2,
  type VerifiedBootPq,
  isHybridDeposit,
  openDiskDeposit,
  openSealedFromEd25519Recipient,
  signAutoUnlockLeaseV2,
  signBootAuth,
  signBootSuspension,
  signDeviceEndpointClaim,
  signRootEntitlement,
  verifySecretRequest,
  hybridSign,
  signAccountKemBinding,
  type RootEntitlement,
  type SecretPurpose,
} from "@flagship/protocol";
import { accountReadHeaders } from "../readToken.js";
import { bindingWire, boxBinding, hybridKeyFor, type HybridKey } from "./pqPhone.js";
import type { Account } from "./fleet.js";
import { CONTROL, assert, http, postJson, short, sleep, tryHttp } from "./harness.js";

/** The boot worker host `.com`'s CONTROL_APEX names (boot.<apex>), as the gym's bootHost does. */
export const BOOT_HOST = process.env.GYM_BOOT_HOST || `boot.${CONTROL}`;

export interface PendingBootRequest {
  serverDomain: string;
  stkPub: string;
  purpose: string;
  requestNonceHex: string;
  requestSignature: string;
  issuedAt: number;
  pq?: unknown;
}

/** The IRK-signed DeviceEndpointClaim `.com`'s mailbox lanes take (`auth` + `authSignature`). */
export function mailboxClaim(acct: Account, now = Date.now()): { auth: Record<string, unknown>; authSignature: string } {
  const nonce = new Uint8Array(randomBytes(32));
  const claim = { username: acct.username, endpointLabel: "device", phoneIrkPub: acct.keys.irk.publicKey, issuedAt: now, expiresAt: now + 120_000, nonce };
  return {
    auth: { ...claim, phoneIrkPub: bytesToHex(claim.phoneIrkPub), nonce: bytesToHex(nonce) },
    authSignature: bytesToHex(signDeviceEndpointClaim(claim, acct.keys.irk)),
  };
}

/** Whether a pending request is signed by the key it names (the webapp's step 2). */
export function requestIsSigned(r: PendingBootRequest): boolean {
  try {
    return verifySecretRequest(
      { serverDomain: r.serverDomain, stkPub: hexToBytes(r.stkPub), purpose: r.purpose as SecretPurpose, nonce: hexToBytes(r.requestNonceHex), issuedAt: r.issuedAt },
      hexToBytes(r.requestSignature),
      hexToBytes(r.stkPub),
    );
  } catch {
    return false;
  }
}

/** The disk key sealed to the request's key, bound to its (nonce, purpose): the `sealed` hex of a boot response. */
export function sealedUnlockReply(diskKey: Uint8Array, r: Pick<PendingBootRequest, "serverDomain" | "stkPub" | "purpose" | "requestNonceHex" | "issuedAt">): string {
  const resp = buildSealedSecretResponse(diskKey, {
    serverDomain: r.serverDomain,
    stkPub: hexToBytes(r.stkPub),
    purpose: r.purpose as SecretPurpose,
    nonce: hexToBytes(r.requestNonceHex),
    issuedAt: r.issuedAt,
  });
  return bytesToHex(resp.sealed);
}

/**
 * The public EntitlementBundle carrier a box presents at the relay HELLO, hex of its JSON (the webapp's
 * buildEntitlementCarrier; the daemon's serializeEntitlementBundle). Signed by the admin root on a pinned account.
 */
export function entitlementCarrierHex(username: string, stkPubHex: string, serverDomain: string, signer: Account["keys"]["adminRoot"], issuedAt = Date.now()): string {
  for (const v of [username, serverDomain]) if (/[|\x00-\x1f\x7f]/.test(v)) throw new Error("root entitlement: a separator or control character");
  const c: RootEntitlement = { username, podPubKey: hexToBytes(stkPubHex), podCanonical: serverDomain, issuedAt };
  const json = JSON.stringify({
    rootEntitlement: { username, podPubKey: stkPubHex.toLowerCase(), podCanonical: serverDomain, issuedAt },
    rootEntitlementSig: bytesToHex(signRootEntitlement(c, signer)),
    serviceEntitlement: null,
    serviceEntitlementSig: null,
  });
  return bytesToHex(new TextEncoder().encode(json));
}

export interface ApproverEvent {
  at: number;
  purpose: string;
  nonce: string;
  outcome: "answered" | "refused" | "skipped";
  detail: string;
}

/**
 * Answers every start-up request of one server, in the background, until stopped. `events` records each
 * answer (the lane reads how many unlocks it approved, and when).
 */
export class BootApprover {
  readonly events: ApproverEvent[] = [];
  private seen = new Set<string>();
  private running = false;
  private loop: Promise<void> | null = null;
  private deposited = false;
  /** While paused the phone is out of reach: unlock requests are seen (recorded "skipped") but not answered. */
  private paused = false;
  /** The key the box's last start-up request was signed with (its boot key on a LUKS box). */
  lastRequestKey: string | null = null;

  /** The account key's hybrid key (Ed25519 IRK ‖ a fresh ML-DSA seed), bound on `.com` by `bindAccountKey`. */
  readonly irkHybrid: HybridKey;
  private accountKeyBound = false;

  constructor(private readonly acct: Account, private readonly serverDomain: string, private readonly log: (s: string) => void = () => undefined) {
    this.irkHybrid = hybridKeyFor(acct.keys.irk.privateKey);
  }

  /**
   * Binds the account key's ML-DSA half on `.com` (first key per Ed25519 key wins), as the creating phone does at
   * create: the installer waits for it to write the owner's key to /boot. Call before the box installs. False when
   * another key already holds the account key (then no v2 reply can be signed here).
   */
  async bindAccountKey(): Promise<boolean> {
    if (this.accountKeyBound) return true;
    const r = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(this.acct.username)}/pq-key-bindings`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(bindingWire("account-irk", this.acct.username, this.irkHybrid)),
    }, 20_000);
    this.accountKeyBound = r.status === 200 || r.status === 201;
    if (!this.accountKeyBound) this.log(`approver: the account key's hybrid binding ${r.status}: ${short(r.text)}`);
    // The account receive key the installer seals the disk key's copy to (pq-suites.md §24), as the creating device
    // publishes it before a recipe exists.
    const kem = signAccountKemBinding({ username: this.acct.username, umkSeed: this.acct.keys.umk, irkPubHex: bytesToHex(this.acct.keys.irk.publicKey), issuedAt: Date.now(), irkSign: (m) => ed25519.sign(m, this.acct.keys.irk.privateKey) });
    const k = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(this.acct.username)}/account-kem`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(kem),
    }, 20_000);
    if (k.status !== 200) this.log(`approver: the account receive key ${k.status}: ${short(k.text)}`);
    return this.accountKeyBound;
  }

  /** The box's v2 material, verified as a phone does: the STK binding under `/pods`' STK, the boot key under the STK. */
  async material(): Promise<VerifiedBootPq | null> {
    const headers = await accountReadHeaders(CONTROL, this.acct.username, this.acct.keys.irk);
    const pods = await tryHttp(`https://${CONTROL}/api/users/${encodeURIComponent(this.acct.username)}/pods`, { headers }, 20_000);
    const stk = ((pods.json?.pods ?? []) as Array<{ serverDomain?: string; identityPubKey?: string }>).find((p) => p.serverDomain === this.serverDomain)?.identityPubKey?.toLowerCase();
    if (!stk) return null;
    const stkBinding = await boxBinding(`https://${CONTROL}`, this.serverDomain, stk).catch(() => null);
    const w = await tryHttp(`https://${CONTROL}/api/server/${encodeURIComponent(this.serverDomain)}/boot-key`, {}, 20_000);
    if (!stkBinding || w.status !== 200 || !w.json?.pq) return null;
    const bootPubHex = verifiedBootKey(w.json, { serverDomain: this.serverDomain, stkPubHex: stk });
    if (!bootPubHex) return null;
    return verifyBootPq(w.json.pq, { serverDomain: this.serverDomain, bootPubHex, stkBinding, now: Date.now() });
  }

  private ownerSign = (purpose: string, payload: Uint8Array): Uint8Array => hybridSign(this.irkHybrid.secretKey, purpose, payload);

  start(everyMs = 8_000): void {
    if (this.running) return;
    this.running = true;
    this.loop = (async () => {
      // What the creating phone does at create: the installer waits for both before it seals and reboots.
      await this.bindAccountKey().catch((e) => this.log(`approver: binding the account key: ${(e as Error).message}`));
      while (this.running) {
        await this.tick().catch((e) => this.log(`approver: ${(e as Error).message}`));
        await sleep(everyMs);
      }
    })();
  }

  async stop(): Promise<void> {
    this.running = false;
    await this.loop;
  }

  /** The owner's phone goes out of reach (true) or comes back (false). */
  setPaused(p: boolean): void {
    this.paused = p;
  }

  /** Unlock requests the box made since `t` (ms) that a paused phone did not answer. */
  unansweredSince(t: number): ApproverEvent[] {
    return this.events.filter((e) => e.at >= t && e.purpose === "unlock-key" && e.outcome === "skipped" && e.detail === "phone out of reach");
  }

  /**
   * The owner turns on auto-unlock: an IRK-signed box-sealed lease (v2, the disk key sealed to the boot key
   * the box's start-up requests are signed with) deposited on `.com`, as the apps' "Unlock by itself" does.
   */
  async depositLease(bootPubHex: string, hours = 6): Promise<string> {
    const now = Date.now();
    const leaseId = randomBytes(16).toString("hex");
    const diskKey = await this.diskKey();
    const lease = buildAutoUnlockLeaseV2({ serverDomain: this.serverDomain, stkPub: hexToBytes(bootPubHex), leaseId, luksKey: diskKey, issuedAt: now, expiresAt: now + hours * 3_600_000 });
    // Strict from genesis (B-1): the sealed key is a v3 lease (hybrid-sealed to the box's lease key, signed by the
    // account key's hybrid key inside); the outer v2 JSON and its classical signature are what the worker checks.
    const material = await this.material();
    if (!material || !(await this.bindAccountKey())) throw new Error("no v3 lease: the box has no verified v2 material or the account key is not bound here");
    lease.sealedKey = sealLeaseV3({
      lease: { serverDomain: this.serverDomain, bootPubHex, leaseId, issuedAt: lease.issuedAt, expiresAt: lease.expiresAt },
      leaseKemPublicKey: material.leaseKemPublicKey,
      diskKey,
      ownerHybridPublicKey: this.irkHybrid.publicKey,
      sign: this.ownerSign,
    });
    const r = await postJson(`https://${CONTROL}/api/server/${encodeURIComponent(this.serverDomain)}/unlock-key/lease-v2`, {
      lease: { serverDomain: this.serverDomain, stkPub: bootPubHex, leaseId, sealedKey: bytesToHex(lease.sealedKey), issuedAt: lease.issuedAt, expiresAt: lease.expiresAt },
      signature: bytesToHex(signAutoUnlockLeaseV2(lease, this.acct.keys.irk)),
    });
    assert(r.status === 200, `lease-v2 deposit ${r.status}: ${short(r.text)}`);
    return leaseId;
  }

  private ownerAuth(method: string, path: string): string {
    return signBootAuth(
      { role: "owner", serverDomain: this.serverDomain, method, path, pubKeyHex: bytesToHex(this.acct.keys.irk.publicKey), nonceHex: randomBytes(32).toString("hex"), issuedAt: Date.now() },
      this.acct.keys.irk.privateKey,
    );
  }

  /** The boot worker's lock record for this server (SEC-LOCK-001). */
  async suspension(): Promise<{ suspended: boolean; epoch: number; reason?: string }> {
    const path = `/api/boot/suspension/${this.serverDomain}`;
    const r = await tryHttp(`https://${BOOT_HOST}${path}`, { headers: { authorization: this.ownerAuth("GET", path) } }, 20_000);
    assert(r.status === 200 && typeof r.json?.suspended === "boolean", `suspension ${r.status}: ${short(r.text)}`);
    return r.json;
  }

  /**
   * The apps' "Resume" on a locked server: an owner order for the next epoch. A Lock and restart leaves the server
   * suspended until the owner resumes it, and no auto-unlock lease is released before.
   */
  async resume(): Promise<string> {
    const cur = await this.suspension();
    if (!cur.suspended) return "not locked";
    const order = { serverDomain: this.serverDomain, epoch: cur.epoch + 1, seq: 0, action: "resume" as const, reason: "owner-resume" as const, signer: "owner" as const, issuedAt: Date.now() };
    const path = "/api/boot/suspension";
    const r = await http(`https://${BOOT_HOST}${path}`, {
      method: "PUT",
      headers: { "content-type": "application/json", authorization: this.ownerAuth("PUT", path) },
      body: JSON.stringify({ order, signature: bytesToHex(signBootSuspension(order, this.acct.keys.irk.privateKey)) }),
    }, 20_000);
    assert(r.status === 200 && r.json?.durable === true, `resume ${r.status}: ${short(r.text)}`);
    return `resumed (${cur.reason ?? "locked"}, epoch ${cur.epoch} → ${order.epoch})`;
  }

  /** Unlocks answered since `t` (ms). */
  unlocksSince(t: number): ApproverEvent[] {
    return this.events.filter((e) => e.at >= t && e.purpose === "unlock-key" && e.outcome === "answered");
  }

  async tick(): Promise<void> {
    const r = await postJson(`https://${CONTROL}/api/secret-requests`, mailboxClaim(this.acct), {}, 20_000);
    if (r.status !== 200) throw new Error(`secret-requests ${r.status}: ${short(r.text)}`);
    for (const req of (r.json?.requests ?? []) as PendingBootRequest[]) {
      if (String(req.serverDomain).toLowerCase() !== this.serverDomain) continue;
      const key = `${req.purpose}#${req.requestNonceHex}`;
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      const ev = (outcome: ApproverEvent["outcome"], detail: string) => {
        this.events.push({ at: Date.now(), purpose: req.purpose, nonce: req.requestNonceHex, outcome, detail });
        this.log(`approver: ${req.purpose} ${req.requestNonceHex.slice(0, 8)} ${outcome}${detail ? ` (${detail})` : ""}`);
      };
      if (!requestIsSigned(req)) {
        ev("refused", "not signed by the key it names");
        continue;
      }
      if (req.purpose === "unlock-key") this.lastRequestKey = String(req.stkPub).toLowerCase();
      if (this.paused && req.purpose === "unlock-key") {
        this.seen.delete(key); // answered once the phone is back
        if (!this.events.some((e) => e.nonce === req.requestNonceHex && e.detail === "phone out of reach")) ev("skipped", "phone out of reach");
        continue;
      }
      try {
        if (req.purpose === "unlock-key") {
          const v2 = req.pq ? await this.v2Reply(req) : null;
          await this.post(req, v2 ?? sealedUnlockReply(await this.diskKey(), req));
          ev("answered", v2 ? "v2 (hybrid)" : "v1: the box had no v2 material");
          await this.depositEntitlement().catch((e) => this.log(`approver: entitlement deposit: ${(e as Error).message}`));
        } else if (req.purpose === "entitlement") {
          await this.post(req, entitlementCarrierHex(this.acct.username, req.stkPub, this.serverDomain, this.acct.keys.adminRoot));
          ev("answered", "");
        } else {
          ev("skipped", `purpose ${req.purpose}`);
        }
      } catch (e) {
        this.seen.delete(key); // try again next tick
        ev("refused", (e as Error).message);
      }
    }
  }

  /** The v2 reply to a request that carries the v2 extension; throws when its material or signature does not verify. */
  private async v2Reply(req: PendingBootRequest): Promise<string> {
    const material = await this.material();
    if (!material) throw new Error("box-has-no-v2: the request carries v2 but the box's material does not verify");
    if (!(await this.bindAccountKey())) throw new Error("phone-cannot-sign-hybrid: the account key is bound to another ML-DSA key");
    const replyKem = verifySecretRequestV2(
      { serverDomain: req.serverDomain, bootPubHex: req.stkPub, purpose: req.purpose, nonceHex: req.requestNonceHex, issuedAt: req.issuedAt },
      req.pq,
      material,
    );
    const sealed = buildBootReplyV2({
      ctx: { serverDomain: req.serverDomain, bootPubHex: req.stkPub, nonceHex: req.requestNonceHex, replyKemPubHex: bytesToHex(replyKem) },
      diskKey: await this.diskKey(),
      ownerHybridPublicKey: this.irkHybrid.publicKey,
      sign: this.ownerSign,
      issuedAt: Date.now(),
    });
    return bytesToHex(sealed);
  }

  private async diskKey(): Promise<Uint8Array> {
    const headers = await accountReadHeaders(CONTROL, this.acct.username, this.acct.keys.irk);
    const r = await tryHttp(`https://${CONTROL}/api/server/${encodeURIComponent(this.serverDomain)}/sealed-luks-key`, { headers }, 20_000);
    assert(r.status === 200 && typeof r.json?.sealedKey === "string", `sealed-luks-key ${r.status}: ${short(r.text)}`);
    const sealed = hexToBytes(r.json.sealedKey);
    return isHybridDeposit(sealed)
      ? openDiskDeposit({ umkSeed: this.acct.keys.umk, serverDomain: this.serverDomain, sealed })
      : openSealedFromEd25519Recipient(sealed, this.acct.keys.irk.privateKey);
  }

  private async post(req: PendingBootRequest, sealedHex: string): Promise<void> {
    const path = "/api/boot/response";
    const now = Date.now();
    const auth = signBootAuth(
      { role: "owner", serverDomain: req.serverDomain, method: "POST", path, pubKeyHex: bytesToHex(this.acct.keys.irk.publicKey), nonceHex: randomBytes(32).toString("hex"), issuedAt: now },
      this.acct.keys.irk.privateKey,
    );
    const r = await postJson(
      `https://${BOOT_HOST}${path}`,
      { response: { serverDomain: req.serverDomain, requestNonceHex: req.requestNonceHex, purpose: req.purpose, sealed: sealedHex, issuedAt: now } },
      { authorization: auth },
      20_000,
    );
    // 409: already answered (another tick, or a re-announce of the same request).
    assert([200, 201, 204, 409].includes(r.status), `boot response ${r.status}: ${short(r.text)}`);
  }

  /** The folded-in "authorize it to serve" (the apps' depositEntitlement), once per run. */
  private async depositEntitlement(): Promise<void> {
    if (this.deposited) return;
    const headers = await accountReadHeaders(CONTROL, this.acct.username, this.acct.keys.irk);
    const pods = await tryHttp(`https://${CONTROL}/api/users/${encodeURIComponent(this.acct.username)}/pods`, { headers }, 20_000);
    const row = ((pods.json?.pods ?? []) as Array<{ serverDomain?: string; identityPubKey?: string }>).find((p) => p.serverDomain === this.serverDomain);
    if (!row?.identityPubKey) return; // not registered yet; the box asks for its entitlement itself
    const r = await postJson(`https://${CONTROL}/api/server/${encodeURIComponent(this.serverDomain)}/entitlement-deposit`, {
      ...mailboxClaim(this.acct),
      deposit: {
        serverDomain: this.serverDomain,
        requestNonceHex: randomBytes(32).toString("hex"),
        stkPub: row.identityPubKey.toLowerCase(),
        sealed: entitlementCarrierHex(this.acct.username, row.identityPubKey, this.serverDomain, this.acct.keys.adminRoot),
        issuedAt: Date.now(),
      },
    });
    assert(r.status === 200, `entitlement-deposit ${r.status}: ${short(r.text)}`);
    this.deposited = true;
  }
}
