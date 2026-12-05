// The recovery surface end to end (pq-suites.md §28, §32, §34.4; owner decision D1; Q01 P12): the webapp's client
// (public/webapp/lib/recoverySurface.js) against the surface's flows (public/recovery/rsFlows.js) over a stand-in
// postMessage channel, the surface talking to the real `.com` handlers (signup, head, read token, chain, hops,
// checkpoint) over in-memory storage, with a stand-in WebAuthn whose PRF is an HMAC under the passkey's secret.
//
// The app origin is treated as compromised throughout: everything the surface hands it is collected and checked
// for the UMK, the PRF outputs and the recovery seeds; its own requests for more power are refused.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import { InMemoryCommandReplayStore } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryRecoveryRecordV4Storage, InMemoryStorage } from "@flagship/storage";
import { setMldsaWasmBytesForTests as webMldsa } from "../public/webapp/lib/mldsaWasm.js";
import { setMldsaWasmBytesForTests as surfaceMldsa } from "../public/recovery/lib/mldsaWasm.js";
import { enrolThroughSurface, RecoverySurfaceError } from "../public/webapp/lib/recoverySurface.js";
import { generateBrowserCredential, openBrowserCredential, signCredential } from "../public/webapp/lib/credential.js";
import { runEnrol, runSignup } from "../public/recovery/rsFlows.js";
import { openRecordV4, recoveryRecipientKeyId } from "../public/recovery/rsSurface.js";
import { handleRecoverySignup } from "../../../packages/control-plane/src/recoverySignup.js";
import { handleGetAuthState, handleGetAuthStateHead, handlePostAuthState, handlePostCheckpoint } from "../../../packages/control-plane/src/authStateService.js";
import { handleMintAccountReadToken } from "../../../packages/control-plane/src/accountReadToken.js";
import { recoveryPasskeyPolicy } from "../../../packages/control-plane/src/passkeyAssertion.js";

const ROOT = join(__dirname, "../../..");
const PV = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/recovery-passkey/vectors.json"), "utf8"));
const PASSKEY = PV.entries[0] as { credentialIdHex: string; attestationObject: string };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

beforeAll(() => {
  const wasm = new Uint8Array(readFileSync(join(__dirname, "../public/webapp/vendor/mldsa-wasm/mldsa65.wasm")));
  webMldsa(wasm);
  surfaceMldsa(wasm);
});

class Nonces {
  seen = new Set<string>();
  async claim(k: string) {
    if (this.seen.has(k)) return false;
    this.seen.add(k);
    return true;
  }
}

/** `.com` over in-memory storage, as the surface's `api`. */
function com() {
  const storage = new InMemoryStorage();
  const store = new InMemoryAuthStateStorage();
  const replay = new InMemoryCommandReplayStore();
  const authState = { store, replay: () => replay };
  const records = new InMemoryRecoveryRecordV4Storage();
  const readDeps = { secret: "test-secret", usernames: storage.usernames, servers: storage.servers, demoUsers: storage.demoUsers, nonces: new Nonces(), authStates: store, commandReplay: () => replay };
  let served: ((hops: unknown[]) => unknown[]) | null = null;
  const api = {
    signup: (body: unknown) => handleRecoverySignup({ usernames: storage.usernames, offers: storage.usernameOffers, authState, records, passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com") }, body),
    head: (id: string) => handleGetAuthStateHead(authState, id),
    readToken: (id: string, command: unknown) => handleMintAccountReadToken(readDeps, id, { body: { command } }),
    chain: async (id: string, token: string) => {
      expect(token).toMatch(/\S{20,}/);
      const r = await handleGetAuthState(authState, id, "0");
      const b = r.body as { hops: unknown[] };
      return served ? { ...r, body: { ...b, hops: served(b.hops) } } : r;
    },
    postHops: (id: string, hops: unknown[]) => handlePostAuthState(authState, id, { hops }),
    postCheckpoint: (id: string, cp: unknown) => handlePostCheckpoint(authState, id, cp),
  };
  return { storage, store, records, api, serve: (f: typeof served) => (served = f) };
}

/** A platform authenticator: one passkey (the vector's attestation, RP ID recovery.flagshipserver.com), PRF = HMAC. */
function authenticator() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const prf = (salt: Uint8Array) => new Uint8Array(createHmac("sha256", secret).update(salt).digest());
  const calls = { create: 0, get: 0 };
  return {
    calls,
    prf,
    webauthn: {
      async create({ first, second }: { first: Uint8Array; second: Uint8Array }) {
        calls.create++;
        return { credentialId: Uint8Array.from(Buffer.from(PASSKEY.credentialIdHex, "hex")), attestationObject: PASSKEY.attestationObject, prf: { first: prf(first), second: prf(second) } };
      },
      async get({ first, second }: { first?: Uint8Array; second: Uint8Array }) {
        calls.get++;
        return first ? { first: prf(first), second: prf(second) } : { second: prf(second) };
      },
    },
  };
}

function idbStandIn() {
  const m = new Map<string, unknown>();
  return { get: async (k: string) => structuredClone(m.get(k)), put: async (k: string, v: unknown) => void m.set(k, structuredClone(v)), m };
}

/**
 * The postMessage channel between the webapp client and the surface, with the page's confirm step. Everything the
 * surface sends the app is kept in `toApp` (the compromised origin's view).
 */
function channel(surface: (start: Record<string, unknown>, proofFrom: (c: unknown) => Promise<unknown>) => Promise<{ result: unknown }>) {
  const toApp: unknown[] = [];
  let appHandler: (m: unknown) => void = () => {};
  let pendingProof: ((m: unknown) => void) | null = null;
  const sendToApp = (m: unknown) => {
    toApp.push(m);
    queueMicrotask(() => appHandler(m));
  };
  const win = {
    post(msg: Record<string, unknown>) {
      if (msg.type === "flagship-recovery-msg" && pendingProof) {
        const p = pendingProof;
        pendingProof = null;
        p(msg.msg);
        return;
      }
      void surface(msg, (challenge) => new Promise((resolve) => {
        pendingProof = resolve;
        sendToApp({ type: "flagship-recovery-msg", msg: challenge });
      })).then(
        (out) => sendToApp({ type: "flagship-recovery-msg", msg: out.result }),
        (e) => sendToApp({ type: "flagship-recovery-status", op: "x", ok: false, code: e.code ?? "failed" }),
      );
    },
    onMessage(h: (m: unknown) => void) {
      appHandler = h;
      queueMicrotask(() => h({ type: "flagship-recovery-ready", mode: "signup" }));
      return () => {};
    },
    close() {},
  };
  return { win, toApp };
}

const PASS = "a whole sentence I will remember";

async function signUp(w: ReturnType<typeof com>, auth = authenticator(), store = idbStandIn(), opts: { keep?: string[]; requested?: string[]; credential?: Awaited<ReturnType<typeof generateBrowserCredential>> } = {}) {
  await w.storage.usernameOffers.record("quiet-harbour", "browser", Date.now() - 1000);
  const seen: unknown[] = [];
  const { win, toApp } = channel((start, proofFrom) => runSignup({
    username: String(start.username),
    request: start.msg,
    proofFrom,
    confirm: async (req: unknown) => {
      seen.push(req);
      return { permissions: opts.keep ?? (req as { requested: string[] }).requested, passphrase: PASS };
    },
    deps: { api: w.api, webauthn: auth.webauthn, store, now: () => Date.now() },
  }));
  const out = await enrolThroughSurface({ mode: "signup", username: "quiet-harbour", label: "Laptop", win, ...(opts.requested ? { requested: opts.requested } : {}), ...(opts.credential ? { credential: opts.credential } : {}) });
  return { out, toApp, seen, auth, store };
}

describe("signup on the recovery surface", () => {
  it("makes the account, enrols the webapp's credential and escrows the UMK, handing the app only public data", async () => {
    const w = com();
    const { out, toApp, seen, auth, store } = await signUp(w);
    expect(out.permissions).toEqual(["order:apps", "order:lifecycle", "order:members", "unlock:*"]);
    expect(out.state.body.version).toBe(2);
    expect(out.subRoots && Object.keys(out.subRoots).sort()).toEqual(["directoryKey", "householdKey", "threadSeedRoot", "vaultRoot", "visitorRoot"]);
    expect(out.walletKey).toBeUndefined();
    expect(seen[0]).toMatchObject({ label: "Laptop", username: "quiet-harbour", fingerprint: expect.stringMatching(/^[0-9a-f]{4}( [0-9a-f]{4}){3}$/) });
    expect(auth.calls.create).toBe(1);

    // .com: name, chain head = the app's state, the escrow sealed under the passphrase-salted PRF.
    expect((await w.store.head(out.accountId))?.stateHash).toBe(out.state.stateHash);
    const rec = (await w.records.get(out.accountId))!;
    const { recoveryMaster, recoveryPrfSalt } = await import("../public/recovery/rsSurface.js");
    const prfOut = auth.prf(recoveryPrfSalt(recoveryMaster(PASS, out.accountId)));
    const plain = openRecordV4(rec.blob, prfOut, out.accountId, recoveryRecipientKeyId(Buffer.from(PASSKEY.credentialIdHex, "hex")));
    expect(plain.head).toEqual({ version: 2, stateHash: out.state.stateHash });
    expect(plain.genesisHash).toBe((out.result as { genesisHash: string }).genesisHash);

    // The compromised origin's view: nothing secret, no UMK field, no seed.
    const leak = JSON.stringify(toApp);
    for (const secret of [plain.umk, plain.raEdSeed, plain.raMldsaXi, hex(prfOut)]) expect(leak).not.toContain(secret);
    expect(leak).not.toMatch(/"umk"|"wallet"|adminRoot/);
    expect([...store.m.keys()].sort()).toEqual([`key-surface-name:quiet-harbour`, `key-surface:${out.accountId}`]);
  });

  it("enrols only what the user kept ticked", async () => {
    const w = com();
    const { out } = await signUp(w, undefined, undefined, { keep: ["unlock:*"] });
    expect(out.permissions).toEqual(["unlock:*"]);
  });

  it("refuses a request for admin power before showing anything", async () => {
    const w = com();
    await expect(signUp(w, undefined, undefined, { requested: ["admin", "order:apps"] })).rejects.toMatchObject({ code: "permission-denied" });
    expect(await w.store.accountIdFor("quiet-harbour")).toBeUndefined();
  });

  it("refuses a proof by a key the request does not name", async () => {
    const w = com();
    const real = await generateBrowserCredential();
    const other = await generateBrowserCredential();
    // The app sends one record, then answers the challenge with another credential's seeds.
    const forged = { ...real, stored: other.stored };
    await expect(signUp(w, undefined, undefined, { credential: forged })).rejects.toBeInstanceOf(RecoverySurfaceError);
    expect(await w.store.accountIdFor("quiet-harbour")).toBeUndefined();
  });
});

describe("enrolling another browser with the key surface", () => {
  async function enrolSecond(w: ReturnType<typeof com>, prev: Awaited<ReturnType<typeof signUp>>) {
    const { win, toApp } = channel((start, proofFrom) => runEnrol({
      account: String(start.account),
      request: start.msg,
      proofFrom,
      confirm: async (req: unknown) => ({ permissions: (req as { requested: string[] }).requested }),
      deps: { api: w.api, webauthn: prev.auth.webauthn, store: prev.store, now: () => Date.now() },
    }));
    const out = await enrolThroughSurface({ mode: "enrol", account: "quiet-harbour", label: "Desktop", win, requested: ["order:apps"] });
    return { out, toApp };
  }

  it("verifies the chain from its pin, adds the browser and checkpoints the new head", async () => {
    const w = com();
    const first = await signUp(w);
    const before = first.auth.calls.get;
    const { out } = await enrolSecond(w, first);
    expect(first.auth.calls.get).toBe(before + 1);
    expect(out.state.body.version).toBe(3);
    expect(out.state.body.credentials.filter((c: { kind: string }) => c.kind === "browser")).toHaveLength(2);
    expect((await w.store.head(first.out.accountId))?.version).toBe(3);
  });

  it("refuses a chain .com rolled back below its pin, or forked at it", async () => {
    const w = com();
    const first = await signUp(w);
    w.serve((hops) => hops.slice(0, 1));
    await expect(enrolSecond(w, first)).rejects.toMatchObject({ code: "auth-state-rollback" });
    w.serve((hops) => [hops[0], { ...(hops[1] as object), body: { ...(hops[1] as { body: object }).body, issuedAt: 1 } }]);
    await expect(enrolSecond(w, first)).rejects.toBeInstanceOf(RecoverySurfaceError);
    expect((await w.store.head(first.out.accountId))?.version).toBe(2);
  });

  it("a browser credential cannot sign a change hop: only the key surface's admin credential can", async () => {
    const w = com();
    const first = await signUp(w);
    const head = first.out.state;
    const body = { ...head.body, version: 3, prevHash: head.stateHash, transition: "change", issuedAt: head.body.issuedAt + 10 };
    const secrets = await openBrowserCredential(first.out.stored);
    const s = await signCredential(secrets, "flagship/auth-state/v1", new TextEncoder().encode(JSON.stringify(body)));
    const r = await w.api.postHops(first.out.accountId, [{ body, sigs: [{ role: "credential", cred: first.out.credId, ed: s.ed, mldsa: s.mldsa }], records: [] }]);
    expect(r.status).toBeGreaterThanOrEqual(400);
  });
});
