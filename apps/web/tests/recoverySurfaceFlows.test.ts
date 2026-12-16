// The recovery surface end to end (pq-suites.md §28, §32, §34.4; owner decision D1; Q01 P12): the webapp's client
// (public/webapp/lib/recoverySurface.js) against the surface's flows (public/recovery/rsFlows.js) over a stand-in
// postMessage channel, the surface talking to the real `.com` handlers (signup, head, read token, chain, hops,
// R2: no checkpoint) over in-memory storage, with a stand-in WebAuthn whose PRF is an HMAC under the passkey's secret.
//
// The app origin is treated as compromised throughout: everything the surface hands it is collected and checked
// for the UMK, the PRF outputs and the recovery seeds; its own requests for more power are refused.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, createHmac } from "node:crypto";
import { InMemoryCommandReplayStore, verifyChain, verifyRecipeAuthPin } from "@flagship/protocol";
import { receiptKeyFromSecret, signHeadReceipt } from "../../../packages/protocol/src/headReceipt.js";
import { InMemoryAuthStateStorage, InMemoryRecoveryRecordV4Storage, InMemoryStorage } from "@flagship/storage";
import { setMldsaWasmBytesForTests as webMldsa } from "../public/webapp/lib/mldsaWasm.js";
import { setMldsaWasmBytesForTests as surfaceMldsa } from "../public/recovery/lib/mldsaWasm.js";
import { addDeviceThroughSurface, createServerThroughSurface, editThroughSurface, enrolThroughSurface, RecoverySurfaceError } from "../public/webapp/lib/recoverySurface.js";
import { deriveAccountProfileKey, decryptProfile } from "../public/webapp/lib/accountMetadata.js";
import { openCredentialLabel } from "../public/webapp/lib/subRoots.js";
import { InMemoryCredentialDirectoryStorage, InMemoryUmkRotationStorage } from "@flagship/storage";
import { handleGetDeliveries, handlePostGrantDelivery } from "../../../packages/control-plane/src/umkRotationService.js";
import { handlePostProfile } from "../../../packages/control-plane/src/credentialDirectory.js";
import { joinWithQr, parseJoinLink } from "../public/webapp/lib/enrolJoin.js";
import { actionState } from "../public/webapp/lib/browserSession.js";
import { setReceiptKeysForTests } from "../public/webapp/lib/receiptStore.js";
import { credentialFromSecrets, generateBrowserCredential, openBrowserCredential, signCredential } from "../public/webapp/lib/credential.js";
import { runAddDevice, runCheckRecovery, runCredentialEdit, runEnrol, runServerCreate, runSetRecovery, runSignup } from "../public/recovery/rsFlows.js";
import { ceilingRefusal, confirmChallenge, openEscrowUmk, openRecordV4, recoveryRecipientKeyId, recoveryTxId, TX_WINDOW_MS } from "../public/recovery/rsSurface.js";
import { handleRecoverySignup } from "../../../packages/control-plane/src/recoverySignup.js";
import { handleGetAuthState, handleGetAuthStateHead, handlePostAuthState } from "../../../packages/control-plane/src/authStateService.js";
import { handleMintAccountReadToken } from "../../../packages/control-plane/src/accountReadToken.js";
import { recoveryPasskeyPolicy } from "../../../packages/control-plane/src/passkeyAssertion.js";
import { handleNameChange } from "../../../packages/control-plane/src/nameChange.js";
import { issueVoucher } from "../../../packages/control-plane/src/voucher.js";
import { InMemoryVoucherStorage } from "@flagship/storage";
import { OPS } from "../../../packages/protocol/src/commandOps.js";
import { canonicalJson } from "../../../packages/protocol/src/webEnvelope.js";
import { recordHash, verifyCredentialSignature } from "../../../packages/protocol/src/credential.js";
import { installBlobDigest } from "../../../packages/protocol/src/installBlob.js";
import { TAG_RECIPE_DELEGATION } from "../../../packages/protocol/src/recipeTrust.js";
import { COMMAND_OP_RULES } from "../public/webapp/lib/command.js";
import {
  forgetCredential,
  lockCredentialWithPin,
  openCredentialSession,
  refreshAuthState,
  saveEnrolment,
  sessionReadToken,
  signSessionCommand,
  unlockCredentialWithPin,
} from "../public/webapp/lib/browserSession.js";

const ROOT = join(__dirname, "../../..");
const PV = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/recovery-passkey/vectors.json"), "utf8"));
const PASSKEY = PV.entries[0] as { credentialIdHex: string; attestationObject: string };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

beforeAll(() => {
  const wasm = new Uint8Array(readFileSync(join(__dirname, "../public/webapp/vendor/mldsa-wasm/mldsa65.wasm")));
  webMldsa(wasm);
  surfaceMldsa(wasm);
  // No certified receipt key yet (release/head-receipt-keys.json is empty): the interim applies, without a network read.
  setReceiptKeysForTests([]);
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
  const records = new InMemoryRecoveryRecordV4Storage();
  const store = new InMemoryAuthStateStorage(records);
  const replay = new InMemoryCommandReplayStore();
  const authState = { store, replay: () => replay, escrow: { records, passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com") } };
  const readDeps = { secret: "test-secret", usernames: storage.usernames, servers: storage.servers, demoUsers: storage.demoUsers, nonces: new Nonces(), authStates: store, commandReplay: () => replay };
  let served: ((hops: unknown[]) => unknown[]) | null = null;
  const directory = new InMemoryCredentialDirectoryStorage();
  const umk = new InMemoryUmkRotationStorage();
  const api = {
    postDelivery: (id: string, body: unknown) => handlePostGrantDelivery({ ...authState, umk }, id, body),
    deliveries: (id: string, cred: string) => handleGetDeliveries({ ...authState, umk }, id, cred),
    profileWrite: (id: string, body: unknown) => handlePostProfile({ ...authState, directory, pushTokens: storage.pushTokens }, id, body),
    signup: (body: unknown) => handleRecoverySignup({ usernames: storage.usernames, offers: storage.usernameOffers, authState, records, passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com") }, body),
    head: (id: string) => handleGetAuthStateHead(authState, id),
    readToken: (id: string, command: unknown) => handleMintAccountReadToken(readDeps, id, { body: { command } }),
    chain: async (id: string, token: string) => {
      expect(token).toMatch(/\S{20,}/);
      const r = await handleGetAuthState(authState, id, "0");
      const b = r.body as { hops: unknown[] };
      return served ? { ...r, body: { ...b, hops: served(b.hops) } } : r;
    },
    postHops: (id: string, hops: unknown[], recovery?: unknown[]) => handlePostAuthState(authState, id, recovery ? { hops, recovery } : { hops }),
    // The gated download's passkey check is covered by control-plane tests/recoveryEscrow.test.ts; here a stand-in
    // that requires the assertion the surface sends and returns the person's active record.
    escrowChallenge: async () => ({ status: 200, body: { challenge: "Y2hhbGxlbmdl" } }),
    escrowFetch: async (id: string, person: string, body: { passkey?: { challenge?: string; assertion?: unknown } }) => {
      if (body.passkey?.challenge !== "Y2hhbGxlbmdl" || !body.passkey.assertion) return { status: 403, body: { code: "passkey-invalid" } };
      const row = await records.active(id, person);
      return row ? { status: 200, body: { ...row } } : { status: 404, body: { code: "recovery-retired" } };
    },
  };
  return { storage, store, records, api, authState, directory, serve: (f: typeof served) => (served = f) };
}

/** A platform authenticator: one passkey (the vector's attestation, RP ID recovery.flagshipserver.com), PRF = HMAC. */
function authenticator() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const prf = (salt: Uint8Array) => new Uint8Array(createHmac("sha256", secret).update(salt).digest());
  const calls = { create: 0, get: 0, challenges: [] as unknown[] };
  return {
    calls,
    prf,
    webauthn: {
      async create({ first, second, challenge, personId }: { first: Uint8Array; second: Uint8Array; challenge: Uint8Array; personId: string }) {
        calls.create++;
        calls.challenges.push(challenge);
        expect(personId).toMatch(/^[0-9a-f]{32}$/);
        return { credentialId: Uint8Array.from(Buffer.from(PASSKEY.credentialIdHex, "hex")), attestationObject: PASSKEY.attestationObject, prf: { first: prf(first), second: prf(second) } };
      },
      async get({ first, second, challenge }: { first?: Uint8Array; second?: Uint8Array; challenge?: unknown }) {
        calls.get++;
        calls.challenges.push(challenge);
        const assertion = typeof challenge === "string" ? { stand: "in" } : undefined;
        if (first && second) return { first: prf(first), second: prf(second), assertion };
        return first ? { first: prf(first), assertion } : { second: prf(second!), assertion };
      },
    },
  };
}

function idbStandIn() {
  const m = new Map<string, unknown>();
  return { get: async (k: string) => structuredClone(m.get(k)), put: async (k: string, v: unknown) => void m.set(k, structuredClone(v)), del: async (k: string) => void m.delete(k), m };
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
        (e) => (sendToApp({ type: "flagship-recovery-status", op: "x", ok: false, code: e.code ?? "failed" })),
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
const APP = "https://webapp.flagshipserver.com";
const newTx = (readyAt = Date.now()) => ({ surfaceNonce: crypto.getRandomValues(new Uint8Array(32)), appOrigin: APP, readyAt });

async function signUp(w: ReturnType<typeof com>, auth = authenticator(), store = idbStandIn(), opts: { keep?: string[]; requested?: string[]; credential?: Awaited<ReturnType<typeof generateBrowserCredential>>; tx?: ReturnType<typeof newTx>; displayName?: string } = {}) {
  const tx = opts.tx ?? newTx();
  await w.storage.usernameOffers.record("quiet-harbour", "browser", Date.now() - 1000);
  const seen: unknown[] = [];
  const { win, toApp } = channel((start, proofFrom) => runSignup({
    username: String(start.username),
    request: start.msg,
    proofFrom,
    confirm: async (req: unknown) => {
      seen.push(req);
      return { permissions: opts.keep ?? (req as { requested: string[] }).requested, passphrase: PASS, ...(opts.displayName ? { displayName: opts.displayName } : {}) };
    },
    deps: { api: w.api, webauthn: auth.webauthn, store, now: () => Date.now() },
    tx,
  }));
  const out = await enrolThroughSurface({ mode: "signup", username: "quiet-harbour", label: "Laptop", win, ...(opts.requested ? { requested: opts.requested } : {}), ...(opts.credential ? { credential: opts.credential } : {}) });
  return { out, toApp, seen, auth, store, tx };
}

describe("signup on the recovery surface", () => {
  it("makes the account, enrols the webapp's credential and escrows the UMK, handing the app only public data", async () => {
    const w = com();
    const { out, toApp, seen, auth, store, tx } = await signUp(w);
    expect(out.permissions).toEqual(["order:apps", "order:lifecycle", "order:members", "unlock:*", "use:apps", "use:directory", "wallet"]);
    expect(out.state.body.version).toBe(2);
    // §34.5 (finding 5): a browser receives a sub-root only for its use:* permission. The defaults (P14 part 2) are
    // use:apps, use:directory and the wallet: the visitor root, the directory key and the wallet key arrive sealed.
    expect(Object.keys(out.secrets).sort()).toEqual(["directory-key", "visitor-root", "wallet"]);
    expect(out.secrets.wallet).toBeInstanceOf(Uint8Array);
    expect(out.enrolSecrets).toMatchObject({ v: 1, accountId: out.accountId, credId: out.credId, channel: "none" });
    expect(seen[0]).toMatchObject({ label: "Laptop", username: "quiet-harbour", fingerprint: expect.stringMatching(/^[0-9a-f]{4}( [0-9a-f]{4}){3}$/) });
    expect(auth.calls.create).toBe(1);

    // .com: name, chain head = the app's state, the founder's record (per person) under the passphrase-salted PRF.
    expect((await w.store.head(out.accountId))?.stateHash).toBe(out.state.stateHash);
    const person = out.state.body.people[0]!.id;
    const rec = (await w.records.active(out.accountId, person))!;
    expect(out.state.body.people[0]!.recovery!.escrowDigest).toBe(rec.escrowDigest);
    const { recoveryMaster, recoveryPrfSalt } = await import("../public/recovery/rsSurface.js");
    const prfOut = auth.prf(recoveryPrfSalt(recoveryMaster(PASS, out.accountId, person)));
    const plain = openRecordV4(rec.blob, prfOut, out.accountId, person, recoveryRecipientKeyId(Buffer.from(PASSKEY.credentialIdHex, "hex")));
    // §32.1 anchor fix: the founder's record names the empty state it was written against.
    expect(plain.head).toEqual({ version: 0, stateHash: "0".repeat(64) });
    const { umk, srk } = openEscrowUmk(Buffer.from(plain.escrowKemSeed, "hex"), out.accountId, person, 1, rec.umkSeal);
    // Step 6: the passkey ceremony signed this transaction with the final permissions.
    const txId = recoveryTxId({ surfaceNonce: tx.surfaceNonce, recordHash: out.result.hops.at(-1).records[0] ? (await import("../public/webapp/lib/credential.js")).recordHash(out.result.hops.at(-1).records[0]) : "", requested: ["order:apps", "order:lifecycle", "order:members", "unlock:*", "use:apps", "use:directory", "wallet"], label: "Laptop", appOrigin: APP });
    expect(hex(auth.calls.challenges[0] as Uint8Array)).toBe(hex(confirmChallenge(txId, out.permissions)));

    // The compromised origin's view: nothing secret, no UMK field, no seed.
    const leak = JSON.stringify(toApp);
    for (const secret of [hex(umk), hex(srk), plain.raEdSeed, plain.raMldsaXi, plain.escrowKemSeed, hex(prfOut)]) expect(leak).not.toContain(secret);
    expect(leak).not.toMatch(/"umk"|adminRoot/);
    // The wallet key travels only sealed to the browser's kemBackup: its plaintext is nowhere in the posts.
    expect(leak).not.toContain(hex(out.secrets.wallet!));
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

describe("the ceiling and the transaction (§32.5 R2)", () => {
  it("holds every app message to the browser ceiling, whatever its type claims", () => {
    expect(ceilingRefusal({ type: "flagship-recovery-msg", msg: { t: "enrol-proof", record: { kind: "phone", custody: "hardware" } } })).toBe("enrol-mismatch");
    expect(ceilingRefusal({ type: "anything", msg: { requested: ["restore-unlock"] } })).toBe("permission-denied");
    expect(ceilingRefusal({ type: "x", permissions: ["admin"] })).toBe("permission-denied");
    expect(ceilingRefusal({ type: "flagship-recovery-msg", msg: { record: { kind: "browser", custody: "hardware" } } })).toBe("enrol-mismatch");
    expect(ceilingRefusal({ type: "flagship-recovery-signup", msg: { record: { kind: "browser", custody: "software" }, requested: ["use:apps", "unlock:*", "wallet"] } })).toBeNull();
  });

  it("refuses a transaction past its 10-minute window", async () => {
    const w = com();
    await expect(signUp(w, undefined, undefined, { tx: newTx(Date.now() - TX_WINDOW_MS - 1) })).rejects.toMatchObject({ code: "expired" });
    expect(await w.store.accountIdFor("quiet-harbour")).toBeUndefined();
  });

  it("delivers a sub-root only for its use:* permission, never the UMK or SRK", async () => {
    const w = com();
    const { out } = await signUp(w, undefined, undefined, { requested: ["unlock:*", "use:apps"] });
    expect(Object.keys(out.secrets)).toEqual(["visitor-root"]);
  });
});

describe("check and set my recovery on the surface (§32.1 R2)", () => {
  it("Check my recovery opens the record and seal and compares every key with the head", async () => {
    const w = com();
    const first = await signUp(w);
    const deps = { api: w.api, webauthn: first.auth.webauthn, store: first.store, now: () => Date.now() };
    await expect(runCheckRecovery({ account: "quiet-harbour", passphrase: PASS, deps })).resolves.toMatchObject({ ok: true, version: 2 });
    await expect(runCheckRecovery({ account: "quiet-harbour", passphrase: "not the passphrase", deps })).rejects.toMatchObject({ code: "decrypt-failed" });
  });

  it("Set my recovery replaces this person's factors at once, staged beside the change, and the new ones check", async () => {
    const w = com();
    const first = await signUp(w);
    const deps = { api: w.api, webauthn: first.auth.webauthn, store: first.store, now: () => Date.now() };
    const person = first.out.state.body.people[0]!.id;
    const before = (await w.records.active(first.out.accountId, person))!;
    const out = await runSetRecovery({ account: "quiet-harbour", oldPassphrase: PASS, newPassphrase: "another sentence entirely", deps });
    expect(out.version).toBe(3);
    const after = (await w.records.active(first.out.accountId, person))!;
    expect(after.escrowDigest).toBe(out.escrowDigest);
    expect(after.escrowDigest).not.toBe(before.escrowDigest);
    expect((await w.store.head(first.out.accountId))?.version).toBe(3);
    await expect(runCheckRecovery({ account: "quiet-harbour", passphrase: "another sentence entirely", deps })).resolves.toMatchObject({ ok: true, version: 3 });
    await expect(runCheckRecovery({ account: "quiet-harbour", passphrase: PASS, deps })).rejects.toMatchObject({ code: "decrypt-failed" });
  });

  it("a forgotten passphrase: the key surface's own UMK ‖ SRK and the passkey set new factors (§32.5)", async () => {
    const w = com();
    const first = await signUp(w);
    const deps = { api: w.api, webauthn: first.auth.webauthn, store: first.store, now: () => Date.now() };
    // At rest the UMK ‖ SRK sits beside the credential under the passkey's wrap, never in the clear.
    const saved = first.store.m.get(`key-surface:${first.out.accountId}`) as Record<string, unknown>;
    expect(saved.v).toBe(3);
    expect(Object.keys(saved).filter((k) => /umk|srk|subRoots|walletKey/i.test(k))).toEqual([]);
    expect((saved.secretsCt as Uint8Array).length).toBe(64 + 16);
    const out = await runSetRecovery({ account: "quiet-harbour", oldPassphrase: null, newPassphrase: "a brand new sentence here", deps });
    expect(out.version).toBe(3);
    await expect(runCheckRecovery({ account: "quiet-harbour", passphrase: "a brand new sentence here", deps })).resolves.toMatchObject({ ok: true, version: 3 });
    // Another authenticator (no passkey of this surface) opens nothing.
    const stranger = { ...deps, webauthn: authenticator().webauthn };
    await expect(runSetRecovery({ account: "quiet-harbour", oldPassphrase: null, newPassphrase: "a brand new sentence here", deps: stranger })).rejects.toMatchObject({ code: "decrypt-failed" });
  });
});

/** The webapp's `editThroughSurface` against the surface's `runCredentialEdit` over a stand-in window. */
async function editViaSurface(w: ReturnType<typeof com>, prev: { auth: ReturnType<typeof authenticator>; store: ReturnType<typeof idbStandIn> }, edit: Record<string, unknown>, opts: { tamper?: (msg: any) => any; seen?: unknown[] } = {}) {
  let handler: (m: unknown) => void = () => {};
  const win = {
    post(msg: any) {
      if (msg.type !== "flagship-recovery-edit") return;
      const request = opts.tamper ? opts.tamper(structuredClone(msg.msg)) : msg.msg;
      void runCredentialEdit({
        account: msg.account,
        request,
        confirm: async (view: unknown) => (opts.seen?.push(view), true),
        deps: { api: w.api, webauthn: prev.auth.webauthn, store: prev.store, now: () => Date.now() },
        tx: newTx(),
      }).then(
        (out) => queueMicrotask(() => handler({ type: "flagship-recovery-edited", version: out.version, stateHash: out.stateHash, revoked: out.revoked, rotation: out.report.rotation })),
        (e) => queueMicrotask(() => handler({ type: "flagship-recovery-status", op: "edit", ok: false, code: e.code ?? "failed" })),
      );
    },
    onMessage(h: (m: unknown) => void) {
      handler = h;
      queueMicrotask(() => h({ type: "flagship-recovery-ready", mode: "edit" }));
      return () => {};
    },
    close() {},
  };
  return editThroughSurface({ account: "quiet-harbour", edit: edit as never, win });
}

describe("revoking and editing credentials on the key surface (§33.1; Q01 P28)", () => {
  it("signup writes the account display name with com.profile-write under the directory sub-root", async () => {
    const w = com();
    const { out } = await signUp(w, undefined, undefined, { displayName: "Harbour family" });
    const row = (await w.directory.getProfile(out.accountId))!;
    expect(row.revision).toBe(1);
    const key = await deriveAccountProfileKey(out.secrets["directory-key"]!);
    expect(await decryptProfile({ ...row, accountId: out.accountId, recordType: "account-profile" }, key)).toBe("Harbour family");
  });

  it("narrows, names and removes the webapp's browser; what the owner confirmed is what the head says", async () => {
    const w = com();
    const prev = await signUp(w);
    const device = { credId: prev.out.credId, kind: "browser", custody: "software", permissions: prev.out.permissions };
    const seen: any[] = [];
    // A widening stays within the kind's limits (§28.4): a browser never holds admin, whatever the app origin asks.
    await expect(editViaSurface(w, prev, { op: "permissions", device, keep: ["admin"] })).rejects.toMatchObject({ code: "permission-denied" });
    // What the webapp claims must match the head, or nothing is published.
    await expect(editViaSurface(w, prev, { op: "revoke", device }, { tamper: (m) => ({ ...m, claimed: { ...m.claimed, kind: "watch" } }) })).rejects.toMatchObject({ code: "enrol-mismatch" });

    const narrowed = await editViaSurface(w, prev, { op: "permissions", device, keep: ["unlock:*", "use:directory"] }, { seen });
    expect(seen[0]).toMatchObject({ op: "permissions", kind: "browser", keep: ["unlock:*", "use:directory"], report: { rotation: "offered" } });
    let head = (await w.store.head(prev.out.accountId))!;
    expect(head.version).toBe(narrowed.version);
    const entryOf = async () => JSON.parse((await w.store.head(prev.out.accountId))!.hopJson).body.credentials.find((c: { id: string }) => c.id === prev.out.credId);
    expect((await entryOf()).permissions).toEqual(["unlock:*", "use:directory"]);

    // P28 follow-up: widening shows what is added, and the secrets it newly allows are delivered for the browser to fetch.
    const widenedTo = ["unlock:*", "use:directory", "use:vault", "wallet"];
    await editViaSurface(w, prev, { op: "permissions", device: { ...device, permissions: ["unlock:*", "use:directory"] }, keep: widenedTo }, { seen });
    expect(seen.at(-1)).toMatchObject({ op: "permissions", added: ["use:vault", "wallet"] });
    expect((await entryOf()).permissions).toEqual(widenedTo);
    const waiting = (await w.api.deliveries(prev.out.accountId, prev.out.credId)).body as { grants: { secrets: { name: string }[] }[] };
    expect(waiting.grants.map((g) => g.secrets.map((x) => x.name))).toEqual([["vault-root", "wallet"]]);
    await editViaSurface(w, prev, { op: "permissions", device: { ...device, permissions: widenedTo }, keep: ["unlock:*", "use:directory"] });

    await editViaSurface(w, prev, { op: "label", device: { ...device, permissions: ["unlock:*", "use:directory"] }, name: "Kitchen laptop" });
    expect(openCredentialLabel(prev.out.secrets["directory-key"]!, prev.out.accountId, prev.out.credId, (await entryOf()).label)).toBe("Kitchen laptop");

    const removed = await editViaSurface(w, prev, { op: "revoke", device: { ...device, permissions: ["unlock:*", "use:directory"] } }, { seen });
    expect(removed.revoked).toEqual([prev.out.credId]);
    expect(removed.rotation).toBe("offered");
    expect(seen.at(-1)).toMatchObject({ op: "revoke", self: false, report: { items: [{ item: "directory-key", action: "umk-rotate" }, { item: "unlock-wraps", action: "automatic" }] } });
    expect(await entryOf()).toBeUndefined();
    head = (await w.store.head(prev.out.accountId))!;
    expect(head.version).toBe(removed.version);
  });

  it("the last admin cannot remove itself", async () => {
    const w = com();
    const prev = await signUp(w);
    const body = JSON.parse((await w.store.head(prev.out.accountId))!.hopJson).body;
    const ks = body.credentials.find((c: { kind: string }) => c.kind === "key-surface");
    await expect(editViaSurface(w, prev, { op: "revoke", device: { credId: ks.id, kind: ks.kind, custody: ks.custody, permissions: ks.permissions } })).rejects.toMatchObject({ code: "no-admin-left" });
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
      tx: newTx(),
    }));
    const out = await enrolThroughSurface({ mode: "enrol", account: "quiet-harbour", label: "Desktop", win, requested: ["order:apps"] });
    return { out, toApp };
  }

  it("verifies the chain from its pin, adds the browser on the new head", async () => {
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

/** IndexedDB stand-in with `del`, as lib/browserSession.js takes it. */
function kvStandIn() {
  const m = new Map<string, unknown>();
  return { get: async (k: string) => structuredClone(m.get(k)), put: async (k: string, v: unknown) => void m.set(k, structuredClone(v)), del: async (k: string) => void m.delete(k), m };
}

/** `fetch` onto the `.com` handlers the session uses (read token by accountId, the chain after a version). */
function comFetch(w: ReturnType<typeof com>) {
  return async (url: string, init?: RequestInit) => {
    const u = new URL(url);
    let r: { status: number; body: unknown };
    const mint = u.pathname.match(/^\/api\/accounts\/([^/]+)\/read-token$/);
    const chain = u.pathname.match(/^\/api\/accounts\/([^/]+)\/auth-state$/);
    if (mint) r = await w.api.readToken(decodeURIComponent(mint[1]!), JSON.parse(String(init!.body)).command);
    else if (chain) r = await handleGetAuthState(w.authState, decodeURIComponent(chain[1]!), u.searchParams.get("after"));
    else r = { status: 404, body: {} };
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
  };
}

describe("the webapp's own credential is its session (Q01 P14)", () => {
  it("opens from IndexedDB with no account key and signs commands .com accepts, naming the account by its id", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    // Nothing kept here can recover the account: the credential's seeds (under a non-extractable key) and public data.
    expect([...kv.m.keys()].sort()).toEqual([`authChain:${out.accountId}`, `credential:${out.accountId}`]);
    expect(JSON.stringify([...kv.m.values()].map((v) => ({ ...(v as object), wrapKey: undefined })))).not.toMatch(/"umk"/);
    const s = await openCredentialSession({ accountId: out.accountId, username: "quiet-harbour", kv });
    expect(s.permissions).toEqual(["order:apps", "order:lifecycle", "order:members", "unlock:*", "use:apps", "use:directory", "wallet"]);
    const token = await sessionReadToken(s, { fetchImpl: comFetch(w) as typeof fetch, apex: "https://flagshipserver.com" });
    expect(token).toMatch(/^art1\./);
  });

  it("refuses an order the credential was not granted before opening any key", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    const s = await openCredentialSession({ accountId: out.accountId, kv });
    // A browser never holds admin (§28.4): an admin op is refused with the sentence, the credential untouched.
    const opened = { n: 0 };
    const credential = new Proxy(s.credential, { get: (t, k) => (k === "ct" && opened.n++, (t as never)[k]) });
    await expect(signSessionCommand({ ...s, credential }, { op: "keys.cgk-deliver", payload: { sealedDigest: "a".repeat(64), epoch: 1 } })).rejects.toMatchObject({ code: "needs-admin-device" });
    expect(opened.n).toBe(0);
  });

  it("a PIN wraps the credential: locked it cannot open, the PIN opens it, too many wrong PINs erase it", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    const pinKv = kvStandIn();
    const pinDeps = { kv: pinKv, pepper: new Uint8Array(32).fill(9), profileId: "p" };
    await saveEnrolment(out as never, kv);
    await lockCredentialWithPin(out.accountId, "2468", { kv, pinDeps });
    await expect(openCredentialSession({ accountId: out.accountId, kv })).rejects.toMatchObject({ code: "locked" });
    await expect(unlockCredentialWithPin(out.accountId, "1111", { kv, pinDeps })).rejects.toMatchObject({ remaining: 4 });
    const stored = await unlockCredentialWithPin(out.accountId, "2468", { kv, pinDeps });
    const s = await openCredentialSession({ accountId: out.accountId, kv, stored });
    const cmd = await signSessionCommand(s, { op: "com.read-token", payload: { scope: "account" } });
    expect(cmd.sig.cred).toBe(s.credId);
    for (let i = 0; i < 4; i++) await unlockCredentialWithPin(out.accountId, "0000", { kv, pinDeps }).catch(() => null);
    await expect(unlockCredentialWithPin(out.accountId, "0000", { kv, pinDeps })).rejects.toMatchObject({ lockedOut: true });
    expect(kv.m.has(`credential:${out.accountId}`)).toBe(false);
    await forgetCredential(out.accountId, { kv });
  });

  it("refreshes from its own head through .com, verifying what it relays", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    const s = await openCredentialSession({ accountId: out.accountId, kv });
    // Nothing new: the head stays.
    const same = await refreshAuthState(s, { fetchImpl: comFetch(w) as typeof fetch, apex: "https://flagshipserver.com", kv });
    expect(same.authState.stateHash).toBe(s.authState.stateHash);
  });

  it("renames its account with a com.account-rename command: no account key, payment beside it", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    const s = await openCredentialSession({ accountId: out.accountId, kv });
    const vouchers = new InMemoryVoucherStorage();
    const code = (await issueVoucher({ vouchers, now: () => Date.now() }, { kind: "name-change" })).code;
    const deps = {
      usernames: w.storage.usernames, nameChanges: w.storage.nameChanges, vouchers, claims: w.storage.nameDibsClaims,
      servers: w.storage.servers, offers: w.storage.usernameOffers, aliases: w.storage.usernameAliases,
      window: {}, fetch: async () => ({ ok: true, status: 200, text: async () => "", json: async () => ({ Status: 3 }) }), authState: w.authState,
    };
    const command = await signSessionCommand(s, { op: "com.account-rename", payload: { from: "quiet-harbour", to: "brave-otter" } });
    const r = await handleNameChange(deps as never, { command, voucherCode: code });
    expect(r, JSON.stringify(r.body)).toMatchObject({ status: 200 });
    expect((r.body as { newUsername: string }).newUsername).toBe("brave-otter");
    expect(await w.storage.usernames.get("brave-otter")).toBeTruthy();
    // The same signed bytes again run nothing twice; a forged signature is refused before any payment.
    const again = await handleNameChange(deps as never, { command, voucherCode: code });
    expect(again.status).toBe(200);
    const forged = { ...command, sig: { ...command.sig, ed: "00".repeat(64) } };
    const bad = await handleNameChange(deps as never, { command: forged, voucherCode: code });
    expect(bad.status).toBe(403);
  });
});

describe("the webapp's op table", () => {
  it("names every op of the protocol table with its target, permission and window", () => {
    expect(Object.keys(COMMAND_OP_RULES).sort()).toEqual(Object.keys(OPS).sort());
    for (const [op, spec] of Object.entries(OPS)) expect(COMMAND_OP_RULES[op as keyof typeof COMMAND_OP_RULES]).toEqual([spec.target, spec.permission, spec.window, spec.fresh]);
  });
});

/** An in-memory /qr-pipe v3: frames between the displayer and the scanner of one sid, as apps/com/src/buildRelay.ts v3. */
function relayHub() {
  type Side = { frames: string[]; waiters: { resolve: (t: string) => void; reject: (e: Error) => void }[]; joined: boolean; joinW: (() => void)[]; ended: string | null };
  const sessions = new Map<string, Partial<Record<"displayer" | "scanner", Side>>>();
  const seen: string[] = [];
  const relay = async (sid: Uint8Array, role: "displayer" | "scanner") => {
    const k = hex(sid);
    const s = sessions.get(k) ?? {};
    sessions.set(k, s);
    const me: Side = { frames: [], waiters: [], joined: false, joinW: [], ended: null };
    s[role] = me;
    const other = () => s[role === "displayer" ? "scanner" : "displayer"];
    if (role === "scanner") {
      if (!s.displayer) throw Object.assign(new Error("peer-missing"), { code: "session-closed" });
      s.displayer.joined = true;
      s.displayer.joinW.splice(0).forEach((f) => f());
    }
    const end = () => {
      for (const x of [s.displayer, s.scanner]) {
        if (!x || x.ended) continue;
        x.ended = "session-closed";
        x.waiters.splice(0).forEach((w) => w.reject(Object.assign(new Error("session-closed"), { code: "session-closed" })));
      }
    };
    const send = (f: unknown) => {
      if (me.ended) throw Object.assign(new Error(me.ended), { code: me.ended });
      const t = typeof f === "string" ? f : JSON.stringify(f);
      seen.push(t);
      const o = other();
      if (o) {
        const w = o.waiters.shift();
        if (w) w.resolve(t);
        else o.frames.push(t);
      }
      if (JSON.parse(t).t === "abort") end();
    };
    return {
      send,
      next: () => (me.frames.length ? Promise.resolve(me.frames.shift()!) : me.ended ? Promise.reject(Object.assign(new Error(me.ended), { code: me.ended })) : new Promise<string>((resolve, reject) => me.waiters.push({ resolve, reject }))),
      peerJoined: () => (me.joined ? Promise.resolve() : new Promise<void>((r) => me.joinW.push(r))),
      abort: () => {
        if (!me.ended) send({ t: "abort" });
        end();
      },
      close: () => end(),
    };
  };
  return { relay, seen };
}

/** The webapp's Add a device bridge against the surface's runAddDevice, over a stand-in popup window. */
function addWindow(w: ReturnType<typeof com>, prev: Awaited<ReturnType<typeof signUp>>, confirm: (req: { sas: string; requested: string[] }) => Promise<unknown>) {
  let appHandler: (m: unknown) => void = () => {};
  const toApp = (m: unknown) => queueMicrotask(() => appHandler(m));
  const frames: string[] = [];
  const waiters: ((t: string) => void)[] = [];
  let joined: (() => void) | null = null;
  let isJoined = false;
  const pipe = {
    showQr: async (url: string) => toApp({ type: "flagship-recovery-qr", url }),
    peerJoined: () => (isJoined ? Promise.resolve() : new Promise<void>((r) => (joined = r))),
    send: (frame: unknown) => toApp({ type: "flagship-recovery-pipe", frame }),
    next: () => (frames.length ? Promise.resolve(frames.shift()!) : new Promise<string>((r) => waiters.push(r))),
  };
  const win = {
    post(msg: Record<string, unknown>) {
      if (msg.type === "flagship-recovery-add") {
        void runAddDevice({ account: String(msg.account), pipe, confirm, deps: { api: w.api, webauthn: prev.auth.webauthn, store: prev.store, now: () => Date.now() }, tx: newTx(), apexHost: "flagshipserver.com" }).then(
          (out) => toApp({ type: "flagship-recovery-status", op: "add", ok: true, credId: out.credId }),
          (e) => toApp({ type: "flagship-recovery-status", op: "add", ok: false, code: e.code ?? "failed" }),
        );
      } else if (msg.type === "flagship-recovery-pipe") {
        if (msg.event === "peer-joined") {
          isJoined = true;
          joined?.();
        } else if (typeof msg.frame === "string") {
          const r = waiters.shift();
          if (r) r(msg.frame);
          else frames.push(msg.frame);
        }
      }
    },
    onMessage(h: (m: unknown) => void) {
      appHandler = h;
      queueMicrotask(() => h({ type: "flagship-recovery-ready", mode: "add" }));
      return () => {};
    },
    close() {},
  };
  return win;
}

describe("Add a device and Join over QR pipe v3 (§34; Q01 P14 part 2)", () => {
  it("the surface shows the QR's code, the other browser joins with what §34.5 allows and signs an order", async () => {
    const w = com();
    const first = await signUp(w);
    const hub = relayHub();
    let shownUrl: (u: string) => void = () => {};
    const url = new Promise<string>((r) => (shownUrl = r));
    let surfaceSas = "";
    const win = addWindow(w, first, async (req) => {
      surfaceSas = req.sas;
      return { permissions: req.requested.filter((p) => p !== "order:lifecycle") };
    });
    const adding = addDeviceThroughSurface({ account: first.out.accountId, win, onQr: shownUrl, relay: hub.relay, parseQr: parseJoinLink, apexHost: "flagshipserver.com" });
    const link = await url;
    expect(link).toMatch(/^https:\/\/flagshipserver\.com\/join#v=3&c=enrol&s=/);
    let joinerSas = "";
    const joined = await joinWithQr({ link, label: "Desktop", relay: hub.relay, onSas: async (sas: string) => ((joinerSas = sas), true) });
    await expect(adding).resolves.toMatchObject({ credId: joined.credId });
    expect(joinerSas).toMatch(/^\d{6}$/);
    expect(joinerSas).toBe(surfaceSas);
    expect(joined.state.body.version).toBe(3);
    expect(joined.permissions).not.toContain("order:lifecycle");
    expect(Object.keys(joined.secrets).sort()).toEqual(["directory-key", "visitor-root", "wallet"]);
    // The relay carried only key-agreement frames and boxes: no secret, no record in the clear after the encap.
    expect(hub.seen.slice(2).every((t) => JSON.parse(t).t === "box")).toBe(true);
    const kv = kvStandIn();
    await saveEnrolment(joined as never, kv);
    const s = await openCredentialSession({ accountId: joined.accountId, kv });
    expect(s.receipt).toMatchObject({ version: 3, interim: true });
    expect(actionState(s, "app.install", "a".repeat(64))).toBe("ok");
    expect(actionState(s, "server.update", "a".repeat(64))).toBe("needs-approval");
    const cmd = await signSessionCommand(s, { op: "app.install", serverId: "a".repeat(64), payload: { manifestDigest: "b".repeat(64) } });
    expect(cmd.sig.cred).toBe(joined.credId);
  });

  it("the recovery window adds a phone (a browser-only owner's first admin phone): it gets admin, the UMK and the SRK", async () => {
    const w = com();
    const first = await signUp(w);
    const hub = relayHub();
    let shownUrl: (u: string) => void = () => {};
    const url = new Promise<string>((r) => (shownUrl = r));
    let shownKind = "";
    const win = addWindow(w, first, async (req) => {
      shownKind = (req as { kind?: string }).kind ?? "";
      return { permissions: req.requested };
    });
    const adding = addDeviceThroughSurface({ account: first.out.accountId, win, onQr: shownUrl, relay: hub.relay, parseQr: parseJoinLink, apexHost: "flagshipserver.com" });
    // A phone-kind credential in the browser's stored form (iOS and Android hold theirs in their own key stores).
    const fields = ["edSeed", "mldsaSeed", "kemUnlockSeed", "kemBackupSeed"];
    const secrets = Object.fromEntries(fields.map((f) => [f, crypto.getRandomValues(new Uint8Array(32))]));
    const p = await credentialFromSecrets(secrets, "phone", "hardware-wrapped", Date.now());
    const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = new Uint8Array(128);
    fields.forEach((f, i) => plain.set(secrets[f], i * 32));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: Buffer.from(p.credId, "hex") }, wrapKey, plain));
    const credential = { stored: { v: 2, record: p.record, credId: p.credId, wrapKey, iv, ct }, record: p.record, credId: p.credId, recordHash: p.recordHash };
    const joined = await joinWithQr({ link: await url, label: "Harbour phone", relay: hub.relay, credential, requested: ["admin", "order:apps", "use:apps", "wallet"], onSas: async () => true });
    await expect(adding).resolves.toMatchObject({ credId: p.credId });
    expect(shownKind).toBe("phone");
    expect(joined.permissions).toEqual(["admin", "order:apps", "use:apps", "wallet"]);
    expect(Object.keys(joined.secrets).sort()).toEqual(["srk", "umk", "visitor-root", "wallet"]);
  });

  it("a No on either screen ends the session for both, with nothing added", async () => {
    const w = com();
    const first = await signUp(w);
    const hub = relayHub();
    let shownUrl: (u: string) => void = () => {};
    const url = new Promise<string>((r) => (shownUrl = r));
    const win = addWindow(w, first, async (req) => ({ permissions: req.requested }));
    const adding = addDeviceThroughSurface({ account: first.out.accountId, win, onQr: shownUrl, relay: hub.relay, parseQr: parseJoinLink, apexHost: "flagshipserver.com" });
    await expect(joinWithQr({ link: await url, label: "Desktop", relay: hub.relay, onSas: async () => false })).rejects.toMatchObject({ code: "session-closed" });
    await expect(adding).rejects.toMatchObject({ code: "session-closed" });
    expect((await w.store.head(first.out.accountId))?.version).toBe(2);
  });

  it("an F order waits for a fresh receipt: a stale one is refreshed first, and refused in words when it cannot be", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    const s = await openCredentialSession({ accountId: out.accountId, kv });
    s.receipt = { ...s.receipt, firstVerifiedAt: Date.now() - 25 * 3_600_000, issuedAt: Date.now() - 25 * 3_600_000 };
    expect(actionState(s, "app.install", "a".repeat(64))).toBe("needs-fresh");
    const offline = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    await expect(signSessionCommand(s, { op: "app.install", serverId: "a".repeat(64), payload: {}, fetchImpl: offline, kv })).rejects.toMatchObject({ code: "auth-state-stale" });
    const cmd = await signSessionCommand(s, { op: "app.install", serverId: "a".repeat(64), payload: {}, fetchImpl: comFetch(w) as typeof fetch, apex: "https://flagshipserver.com", kv });
    expect(cmd.op).toBe("app.install");
    expect(actionState(s, "app.install", "a".repeat(64))).toBe("ok");
  });
});

describe("the session's head receipt (P46, §26.7)", () => {
  const keyOf = (secret: Uint8Array) => {
    const k = receiptKeyFromSecret(secret);
    return { secret, key: { keyId: k.keyId, edPub: k.edPub, mldsaPub: k.mldsaPub, publicKey: k.publicKey, notBefore: Date.now() - 60_000, notAfter: Date.now() + 86_400_000 } };
  };
  const withReceipt = (w: ReturnType<typeof com>, sign: (head: { accountId: string; version: number; stateHash: string }) => unknown) => {
    const base = comFetch(w);
    return (async (url: string, init?: RequestInit) => {
      const r = await base(url, init);
      if (!/\/auth-state\?/.test(url)) return r;
      const body = await r.json();
      const head = { accountId: new URL(url).pathname.split("/")[3]!, version: body.head.version, stateHash: body.head.stateHash };
      return new Response(JSON.stringify({ ...body, receipt: sign(head) }), { status: r.status, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
  };

  it("keeps a receipt signed by a certified key; once a key is certified the interim stops and a forged one leaves it stale", async () => {
    const w = com();
    const { out } = await signUp(w);
    const kv = kvStandIn();
    await saveEnrolment(out as never, kv);
    const good = keyOf(crypto.getRandomValues(new Uint8Array(64)));
    const forger = keyOf(crypto.getRandomValues(new Uint8Array(64)));
    try {
      setReceiptKeysForTests([good.key]);
      const s = await openCredentialSession({ accountId: out.accountId, kv });
      const signed = await refreshAuthState(s, { kv, apex: "https://flagshipserver.com", fetchImpl: withReceipt(w, (h) => signHeadReceipt({ ...h, pending: "none", issuedAt: Date.now() }, good.secret)) });
      expect(signed.receipt).toMatchObject({ version: 2, interim: false });
      expect(actionState({ ...s, ...signed }, "app.install", "a".repeat(64))).toBe("ok");
      const forged = await refreshAuthState(s, { kv, apex: "https://flagshipserver.com", fetchImpl: withReceipt(w, (h) => signHeadReceipt({ ...h, pending: "none", issuedAt: Date.now() }, forger.secret)) });
      const none = await refreshAuthState(s, { kv, apex: "https://flagshipserver.com", fetchImpl: comFetch(w) as typeof fetch });
      for (const r of [forged, none]) {
        const stale = { ...s, ...r, receipt: { ...s.receipt, firstVerifiedAt: 0, issuedAt: 0 } };
        expect(r.receipt?.interim ?? true).toBe(true);
        expect(actionState(stale, "app.install", "a".repeat(64))).toBe("needs-fresh");
      }
    } finally {
      setReceiptKeysForTests([]);
    }
  });
});


/** The webapp's `createServerThroughSurface` against the surface's `runServerCreate` over a stand-in window. */
async function createViaSurface(w: ReturnType<typeof com>, prev: { auth: ReturnType<typeof authenticator>; store: ReturnType<typeof idbStandIn> }, create: Record<string, unknown>, opts: { seen?: unknown[]; confirm?: boolean; apex?: string } = {}) {
  let handler: (m: unknown) => void = () => {};
  const win = {
    post(msg: any) {
      if (msg.type !== "flagship-recovery-create") return;
      void runServerCreate({
        account: msg.account,
        request: msg.msg,
        confirm: async (view: unknown) => (opts.seen?.push(view), opts.confirm ?? true),
        deps: { api: w.api, webauthn: prev.auth.webauthn, store: prev.store, now: () => Date.now(), servicesApex: opts.apex ?? "flagship.services" },
        tx: newTx(),
      }).then(
        (out) => queueMicrotask(() => handler({ type: "flagship-recovery-created", authPin: out.authPin, delegation: out.delegation, credential: out.credential, blob: out.blob, serverCreate: out.serverCreate, rckRegister: out.rckRegister, authCode: out.authCode, version: out.version, stateHash: out.stateHash })),
        (e) => queueMicrotask(() => handler({ type: "flagship-recovery-status", op: "create", ok: false, code: e.code ?? "failed" })),
      );
    },
    onMessage(h: (m: unknown) => void) {
      handler = h;
      queueMicrotask(() => h({ type: "flagship-recovery-ready", mode: "create" }));
      return () => {};
    },
    close() {},
  };
  return createServerThroughSurface({ account: "quiet-harbour", create: create as never, win });
}

describe("a browser-only owner creates a server (Q01 P34; owner decision 2026-12-05)", () => {
  const newRequest = async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const { joinKeyPublic } = await import("../public/webapp/lib/browserCreate.js");
    const now = Date.now();
    return {
      secret,
      create: {
        name: "home", serial: "01ABCDEF0123456789", delegatedPubKey: "11".repeat(32), issuedAt: now, expiresAt: now + 3_600_000, unlockMode: "approve",
        joinKey: await joinKeyPublic(secret), rckPub: "22".repeat(32), installerGitRef: "c".repeat(40),
      },
    };
  };

  it("one passkey confirmation reserves the slot, pins the recipe and signs both commands, which .com admits", async () => {
    const w = com();
    const prev = await signUp(w);
    const before = prev.auth.calls.get;
    const { create } = await newRequest();
    const seen: any[] = [];
    const out = await createViaSurface(w, prev, create, { seen });
    expect(prev.auth.calls.get - before).toBe(1);
    expect(seen[0]).toMatchObject({ domain: "home.quiet-harbour.flagship.services", unlockMode: "approve", username: "quiet-harbour" });

    const head = (await w.store.head(prev.out.accountId))!;
    expect(head.version).toBe(out.version);
    const body = JSON.parse(head.hopJson).body;
    expect(body.slots).toHaveLength(1);
    expect(body.slots[0]).toMatchObject({ domain: "home.quiet-harbour.flagship.services", unlockMode: "approve", expiresAt: create.expiresAt });
    // What an installer checks (§31.9): the pin signs exactly the blob the surface built, and the account key signed
    // the delegation to the credential that signed the pin.
    const blob = out.blob as Record<string, any>;
    const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
    const typed = {
      ...blob, phoneDelegatedPubKey: bytes(blob.phoneDelegatedPubKey), rckPubKey: bytes(blob.rckPubKey), authCodeUserSignature: bytes(blob.authCodeUserSignature),
      authCode: { ...blob.authCode, delegatedPubKey: bytes(blob.authCode.delegatedPubKey), userPubKey: bytes(blob.authCode.userPubKey) },
    };
    const pin = out.authPin as Record<string, any>;
    expect(pin.blobDigest).toBe(installBlobDigest(typed as never));
    const { sig, ...delegation } = out.delegation as Record<string, any>;
    expect(verifyCredentialSignature(body.umkProofKey, TAG_RECIPE_DELEGATION, new TextEncoder().encode(canonicalJson(delegation)), sig)).toBe("ok");
    expect(delegation.credId).toBe(pin.sig.cred);
    expect(recordHash(out.credential as never)).toBe(delegation.recordHash);
    expect(out.authPin).toMatchObject({ v: 1, accountId: prev.out.accountId, headVersion: out.version, headHash: out.stateHash, serial: create.serial, joinKeyId: body.slots[0].enrolKey.id });
    // The account has no account key: the code carries its no-key marker, and the pin verifies on the head it names.
    expect(out.authCode.userPubKey).toBe(Buffer.from(createHash("sha256").update(`flagship/no-account-key/v1|${prev.out.accountId}`).digest()).toString("hex"));
    const chain = ((await w.api.chain(prev.out.accountId, "x".repeat(24))).body as { hops: Array<{ body: { issuedAt: number } }> }).hops;
    const verified = verifyChain(chain, Date.now(), { gym: true });
    const first = verifyChain(chain.slice(0, 1), Date.now(), { gym: true });
    if (!verified.ok || !first.ok) throw new Error("the served chain does not verify");
    expect(out.authPin.genesisHash).toBe(first.state.stateHash);
    expect(verifyRecipeAuthPin(out.authPin, { serverDomain: out.authCode.serverDomain, serial: create.serial }, verified.state, Date.now())).toBe("ok");
    expect(verifyRecipeAuthPin({ ...out.authPin, serial: "other" }, { serverDomain: out.authCode.serverDomain, serial: create.serial }, verified.state, Date.now())).toBe("wrong-order");

    // `.com` admits both commands: the code is stored with the zero marker, the routing key is registered.
    const replay = new InMemoryCommandReplayStore();
    const { handleAuthCodeIssue, COMMAND_AUTH_CODE_SIGNATURE } = await import("../../../packages/control-plane/src/authCode.js");
    const { handleRegisterRck } = await import("../../../packages/control-plane/src/routing.js");
    const issued = await handleAuthCodeIssue({ storage: w.storage.authCodes, usernames: w.storage.usernames, authState: { store: w.store, replay: () => w.authState.replay("") }, now: () => Date.now() }, { code: out.authCode as never, command: out.serverCreate });
    expect(issued.status).toBe(200);
    expect((await w.storage.authCodes.get(create.serial))?.userSignatureHex).toBe(COMMAND_AUTH_CODE_SIGNATURE);
    const reg = await handleRegisterRck({ routing: w.storage.routing, usernames: w.storage.usernames, authState: { store: w.store, replay: () => replay }, now: () => Date.now() }, { command: out.rckRegister, subdomain: out.authCode.serverDomain });
    expect(reg.status).toBe(200);
    void replay;
  });

  it("holds the app origin to the account it holds: no other domain, no long recipe, no bad keys, no consent no signature", async () => {
    const w = com();
    const prev = await signUp(w);
    const { create } = await newRequest();
    const version = (await w.store.head(prev.out.accountId))!.version;
    const refused = (over: Record<string, unknown>, code: string, opts = {}) => expect(createViaSurface(w, prev, { ...create, ...over }, opts)).rejects.toMatchObject({ code });
    await refused({ name: "Home.evil" }, "bad-encoding");
    await refused({ expiresAt: (create.issuedAt as number) + 25 * 3_600_000 }, "bad-encoding");
    await refused({ unlockMode: "never" }, "bad-encoding");
    await refused({ joinKey: { ...(create.joinKey as object), mldsaPub: "00" } }, "bad-encoding");
    await refused({ issuedAt: (create.issuedAt as number) - 10 * 60_000 }, "expired");
    await expect(createViaSurface(w, prev, create, { apex: "evil.example" })).rejects.toMatchObject({ code: "bad-encoding" });
    await expect(createViaSurface(w, prev, create, { confirm: false })).rejects.toMatchObject({ code: "cancelled" });
    expect((await w.store.head(prev.out.accountId))!.version).toBe(version);
  });
});
