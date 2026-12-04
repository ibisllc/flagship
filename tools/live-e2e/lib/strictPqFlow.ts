// Strict by default (pq-suites.md §21), the admin phone's pass as the gym plays it: the readiness `.com` checks (a
// signed recovery record carrying a passkey key, the admin root and account key bound to fresh ML-DSA keys, a companion
// on every device grant), then the default strict change for one never-changed scope signed hybrid by the admin root,
// a classical-only change refused, and leaving strict (a classical-only leave refused, the hybrid one taken). The
// phone's passkey is lib/softPasskey.ts. Scopes: a box's `installation` scope live; a device scope offline, where
// tests/strictPq.test.ts runs every step against the Worker.
import { createHash, randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha256";
import {
  DEFAULT_STRICT_ACKNOWLEDGED_LOSS,
  TAG_ASSURANCE_POLICY,
  canonicalAssurancePolicyChange,
  canonicalPqKeyBinding,
  canonicalRecoveryRecord,
  ciphertextDigestHex,
  defaultStrictChange,
  hybridSign,
  hybridSigKeygen,
  signDeviceGrantPq,
  signRecoveryRecord,
  type AssurancePolicyChange,
  type PolicyScope,
  type PolicyState,
  type RecoveryRecordV2,
} from "@flagship/protocol";
import { softPasskey } from "./softPasskey.js";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const HYBRID = "hybrid-ed25519-mldsa65/v1";
export const LEAVING_STRICT_LOSS = ["browser-without-pq-authentication", "classical-key-exchange-accepted", "classical-signatures-accepted"] as const;

export interface StrictPqFlowOptions {
  /** `https://<control apex>` */
  control: string;
  controlApex: string;
  username: string;
  /** Seeds (32 bytes): the account key (IRK) and the pinned admin root. */
  irkSeed: Uint8Array;
  adminRootSeed: Uint8Array;
  /** The admin root's ML-DSA seed when `.com` already holds its binding (a demo account's is derived at provisioning,
   *  `deriveDemoAdminRootMldsaSeed`; the first ML-DSA key per Ed25519 key wins). Absent: a fresh one, bound here. */
  adminRootMldsaSeed?: Uint8Array;
  /** Headers that read the account (a read token for a real account; none for a demo one). */
  readHeaders?: () => Promise<Record<string, string>>;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

type Json = { status: number; body: any };

export function strictPqFlow(o: StrictPqFlowOptions) {
  const f = o.fetchImpl ?? ((...a) => fetch(...a));
  const now = o.now ?? (() => Date.now());
  const base = o.control.replace(/\/+$/, "");
  const u = o.username.toLowerCase();
  const call = async (method: string, path: string, body?: unknown, read = false): Promise<Json> => {
    const headers: Record<string, string> = { "content-type": "application/json", ...(read && o.readHeaders ? await o.readHeaders() : {}) };
    const r = await f(`${base}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(30_000) });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: r.status, body: parsed };
  };
  const want = (r: Json, status: number, what: string) => {
    if (r.status !== status) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 220)}`);
    return r;
  };
  const rootPub = hex(ed25519.getPublicKey(o.adminRootSeed));
  const irkPub = hex(ed25519.getPublicKey(o.irkSeed));
  const hybridKey = (edSeed: Uint8Array) => hybridSigKeygen(edSeed, new Uint8Array(randomBytes(32)));
  const hybrid = (edSeed: Uint8Array) => hybridKey(edSeed).secretKey;
  const root = o.adminRootMldsaSeed ? hybridSigKeygen(o.adminRootSeed, o.adminRootMldsaSeed) : hybridKey(o.adminRootSeed);
  const irk = hybridKey(o.irkSeed);
  const rootSecret = root.secretKey;
  const irkSecret = irk.secretKey;
  const binding = (role: "admin-root" | "account-irk" | "device", subjectId: string, k: { publicKey: Uint8Array; secretKey: Uint8Array }) => {
    const st = { role, subjectId, ed25519PubHex: hex(k.publicKey.subarray(0, 32)), mldsaPubHex: hex(k.publicKey.subarray(32)), issuedAt: now() - 60_000 };
    return { v: 1 as const, ...st, signature: hex(hybridSign(k.secretKey, "flagship/pq-key-binding/v1", canonicalPqKeyBinding(st as never))) };
  };
  const passkey = softPasskey(o.controlApex);

  const sign = (change: AssurancePolicyChange) => ({ suite: HYBRID, signature: hex(hybridSign(rootSecret, TAG_ASSURANCE_POLICY, canonicalAssurancePolicyChange(change))) });
  const post = (change: AssurancePolicyChange, signature: { suite: string; signature: string }) => call("POST", `/api/accounts/${u}/assurance-policy`, { change, signature });

  return {
    passkey,
    /** The admin root's hybrid key (Ed25519 seed ‖ ML-DSA seed), for the hybrid halves of deposits. */
    adminRootHybrid: root,

    /** A signed (v2) recovery record whose passkey key `.com` keeps: under strict only the passkey path releases it. */
    async recoveryWithPasskey(extra: Partial<RecoveryRecordV2> = {}, body: Record<string, unknown> = {}): Promise<string> {
      const meta = await call("GET", `/api/recovery/by-username/${u}`);
      const gen = Number(meta.body?.generation ?? 0);
      const wrappedUmk = randomBytes(60);
      const claim = {
        op: "put",
        username: u,
        irkPubHex: irkPub,
        adminRootPubHex: rootPub,
        credentialIdHex: passkey.credentialIdHex,
        wrappedUmkDigestHex: ciphertextDigestHex(wrappedUmk),
        adminRoot: { change: "none" },
        acmeKey: { change: "none" },
        fetchTokenHashHex: hex(sha256(randomBytes(32))),
        prfSaltHashHex: hex(randomBytes(32)),
        kdfVersion: 1,
        algVersion: 1,
        policy: "passkey-and-passphrase",
        generation: gen + 1,
        nonceHex: hex(randomBytes(16)),
        priorDigestHex: gen > 0 ? String(meta.body.digestHex) : "genesis",
        issuedAt: now(),
        ...extra,
      } as RecoveryRecordV2;
      const r = await call("POST", "/api/recovery", {
        claim,
        signature: hex(signRecoveryRecord(claim, { publicKey: ed25519.getPublicKey(o.irkSeed), privateKey: o.irkSeed })),
        // An account that pins an admin root also needs the admin's signature over the same bytes.
        adminSignature: hex(ed25519.sign(canonicalRecoveryRecord(claim), o.adminRootSeed)),
        wrappedUmk: wrappedUmk.toString("base64"),
        passkeyAttestationObject: passkey.attestationObject,
        ...body,
      });
      if (r.status !== 200 || r.body?.passkeyChecked !== true) throw new Error(`the recovery record with a passkey: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
      return `generation ${claim.generation}, passkey ${passkey.credentialIdHex.slice(0, 8)}… kept`;
    },

    /** The admin root and the account key bound to fresh ML-DSA keys (first key per Ed25519 key wins on `.com`). */
    async bindRoots(): Promise<string> {
      for (const [role, k, pub] of [["admin-root", root, rootPub], ["account-irk", irk, irkPub]] as const) {
        const r = await call("PUT", `/api/accounts/${u}/pq-key-bindings`, binding(role, u, k));
        // A demo account's admin root was bound at provisioning under the same derived key: the same binding again.
        if (r.status === 409 && role === "admin-root" && o.adminRootMldsaSeed) continue;
        if (r.status !== 200 && r.status !== 201) throw new Error(`${role} binding for ${pub.slice(0, 8)}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
      }
      return "admin root and account key bound";
    },

    /** A device bound to a fresh ML-DSA key (a device scope's own evidence). */
    async bindDevice(deviceId: string, deviceSeed: Uint8Array, key = hybridKey(deviceSeed)): Promise<void> {
      want(await call("PUT", `/api/accounts/${u}/pq-key-bindings`, binding("device", deviceId, key)), 200, "device binding");
    },

    /** A companion on every live grant without one, by the root that signed it (pq-suites.md §21.2). */
    async companions(): Promise<string> {
      const r = want(await call("GET", `/api/users/${u}/device-grants`, undefined, true), 200, "the device grants");
      const grants = (Array.isArray(r.body?.grants) ? r.body.grants : []) as Array<Record<string, any>>;
      let added = 0;
      for (const g of grants) {
        if (g.revokedAt || g.pqSignature || (typeof g.expiresAt === "number" && g.expiresAt <= now())) continue;
        const grant = { grantId: g.grantId, username: g.username, deviceId: g.deviceId, devicePubKey: Uint8Array.from(Buffer.from(String(g.devicePubHex), "hex")), scopes: g.scopes, issuedAt: g.issuedAt, expiresAt: g.expiresAt };
        const pqSignature = signDeviceGrantPq(grant as never, g.signerRoot === "admin-root" ? rootSecret : irkSecret);
        const p = await call("POST", `/api/accounts/${u}/device-grants/${g.grantId}/pq-signature`, { pqSignature });
        if (p.status === 200) added++;
        else if (p.status !== 409) throw new Error(`companion for grant ${g.grantId}: HTTP ${p.status} ${JSON.stringify(p.body).slice(0, 160)}`);
      }
      return `${added} companion(s) added over ${grants.length} grant(s)`;
    },

    /** The scope's state, chain and what `.com` sees of its readiness. */
    async state(scope: PolicyScope): Promise<{ state: PolicyState; evidence: { recoveryChecked: boolean } }> {
      const r = want(await call("GET", `/api/accounts/${u}/assurance-policy/${scope.kind}/${encodeURIComponent(scope.id)}`, undefined, true), 200, "the scope's state");
      return r.body;
    },

    /** A strict change signed only classically is refused (a classical signature can't move a scope to strict). */
    async classicalRefused(scope: PolicyScope, peers: readonly string[]): Promise<string> {
      const { state } = await this.state(scope);
      const c = defaultStrictChange({ account: u, state, affectedPeersDigest: peersDigest(peers), signerKind: "admin-root", signerKeyId: rootPub, issuedAt: now() });
      if (!c) throw new Error(`the scope is not eligible for the default (generation ${state.generation}, ${state.profile})`);
      const classical = { ...c, suite: "ed25519/v1" as const };
      const r = await post(classical, { suite: "ed25519/v1", signature: hex(ed25519.sign(canonicalAssurancePolicyChange(classical), o.adminRootSeed)) });
      if (r.status === 200) throw new Error("a classical-only strict change was taken");
      const forged = await post(c, { suite: HYBRID, signature: hex(hybridSign(hybrid(o.adminRootSeed), TAG_ASSURANCE_POLICY, canonicalAssurancePolicyChange(c))) });
      if (forged.status === 200) throw new Error("a hybrid change under an unbound ML-DSA key was taken");
      return `classical-only ${r.status} ${r.body?.code ?? r.body?.error ?? ""}; an unbound ML-DSA half ${forged.status}`;
    },

    /** The default strict change (generation 1, browsers the one acknowledged loss), hybrid by the admin root. */
    async goStrict(scope: PolicyScope, peers: readonly string[]): Promise<string> {
      const { state, evidence } = await this.state(scope);
      const c = defaultStrictChange({ account: u, state, affectedPeersDigest: peersDigest(peers), signerKind: "admin-root", signerKeyId: rootPub, issuedAt: now() });
      if (!c) throw new Error(`not eligible for the default: generation ${state.generation}, ${state.profile}`);
      const r = await post(c, sign(c));
      if (r.status !== 200) throw new Error(`the default strict change: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)} (rollout ${state.rollout}, recovery checked ${evidence?.recoveryChecked})`);
      const after = (await this.state(scope)).state;
      if (after.profile !== "strict" || after.generation !== 1) throw new Error(`after the change: ${JSON.stringify(after)}`);
      return `strict at generation 1 (rollout ${after.rollout}); acknowledged: ${DEFAULT_STRICT_ACKNOWLEDGED_LOSS.join(", ")}`;
    },

    /**
     * No way back (0.5-RESUME §13, `ee9f58951`): a leave is refused whichever way it is signed, the hybrid one with
     * `compatibility-withdrawn`, and the scope stays strict.
     */
    async leaveStrict(scope: PolicyScope, peers: readonly string[]): Promise<string> {
      const { state } = await this.state(scope);
      if (state.profile !== "strict") throw new Error(`the scope is ${state.profile}`);
      const c: AssurancePolicyChange = {
        account: u,
        scope,
        prior: "strict",
        next: "compatibility",
        generation: state.generation + 1,
        prevDigest: state.headDigest,
        affectedPeersDigest: peersDigest(peers),
        acknowledgedLoss: [...LEAVING_STRICT_LOSS],
        signerKind: "admin-root",
        signerKeyId: rootPub,
        suite: HYBRID,
        issuedAt: now(),
      };
      const classical = { ...c, suite: "ed25519/v1" as const };
      const weak = await post(classical, { suite: "ed25519/v1", signature: hex(ed25519.sign(canonicalAssurancePolicyChange(classical), o.adminRootSeed)) });
      if (weak.status === 200) throw new Error("a classical-only leave was taken");
      const hybridLeave = want(await post(c, sign(c)), 403, "the hybrid leave");
      if (hybridLeave.body?.error !== "compatibility-withdrawn") throw new Error(`the hybrid leave: ${JSON.stringify(hybridLeave.body).slice(0, 160)}`);
      const after = (await this.state(scope)).state;
      if (after.profile !== "strict" || after.generation !== state.generation) throw new Error(`after the refused leave: ${JSON.stringify(after)}`);
      return `classical-only leave ${weak.status}; the hybrid leave 403 compatibility-withdrawn (still strict at generation ${after.generation})`;
    },
  };
}

/** SHA-256 of the sorted, distinct, lower-case peers joined by `|` (every port computes it alike). */
export function peersDigest(peers: readonly string[]): string {
  return createHash("sha256").update([...new Set(peers.map((p) => p.toLowerCase()))].sort().join("|")).digest("hex");
}

