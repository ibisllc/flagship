// `.com`'s boot-unlock v3 mailbox (pq-suites.md §30.4-§30.9; Q01 P18 5e): request, reply and lease against the
// in-memory mailbox. The fixture chain gives the account's head; the box's keys are made here.
import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import {
  buildBootReplyV3,
  hybridSealKeygen,
  hybridSigKeygen,
  recordHash,
  sealLeaseV4,
  signCredential,
  signSecretRequestV3,
  sigKeyId,
  stateHash,
  unlockProjection,
  type AuthHop,
  type AuthState,
  type CredentialRecord,
} from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryBootUnlockV3Storage, type AuthStateStorage } from "@flagship/storage";
import {
  handleDeleteLeasesV3,
  handleGetLeasesV3,
  handleGetReplyV3,
  handleListPendingV3,
  handlePostReplyV3,
  handlePostRequestV3,
  handlePutLeaseV3,
  type BootUnlockV3Deps,
} from "../src/bootUnlockV3Service.js";
import { Chain, type Cred } from "../../server-daemon/tests/authState/fixture.js";

const T0 = 1_780_000_000_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

async function append(store: AuthStateStorage, hop: AuthHop): Promise<void> {
  const ok = await store.appendState(
    { accountId: hop.body.accountId, version: hop.body.version, stateHash: stateHash(hop.body), transition: hop.body.transition, hopJson: JSON.stringify(hop), acceptedAt: hop.body.issuedAt },
    hop.records.map((r: CredentialRecord) => ({ recordHash: recordHash(r), recordJson: JSON.stringify(r) })),
  );
  if (!ok) throw new Error("append refused");
}

async function world(unlockMode: "approve" | "lease" = "approve") {
  const c = new Chain(T0);
  if (unlockMode === "lease") {
    c.change({
      servers: [{ ...c.server.entry, unlockMode: "lease" }],
      credentials: [c.entry(c.admin, ["admin", "unlock:*", `lease:${c.server.entry.serverId}`]), c.entry(c.member, ["unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
  } else c.change();
  const authStates = new InMemoryAuthStateStorage();
  for (const h of c.hops) await append(authStates, h);
  const now = c.head.body.issuedAt + 1000;
  const domain = c.server.entry.domain;
  const boot = hybridSigKeygen(randomBytes(32), randomBytes(32));
  const leaseSeed = new Uint8Array(randomBytes(32));
  const leaseKemPub = hybridSealKeygen(leaseSeed).publicKey;
  const stkEd = c.server.entry.stkEd;
  const bootKeyPubHex = hex(boot.publicKey.subarray(0, 32));
  const mailbox = new InMemoryBootUnlockV3Storage();
  const pushes: string[] = [];
  const deps: BootUnlockV3Deps = {
    mailbox,
    authStates,
    servers: { get: async (d: string) => (d === domain ? { identityPubKeyHex: stkEd, revokedAt: null } : null) } as never,
    serverBootKeys: { get: async () => ({ serverDomain: domain, stkPubHex: stkEd, bootKeyPubHex }) } as never,
    pqTrust: {
      getBootPq: async () => ({ serverDomain: domain, stkPubHex: stkEd, bootKeyPubHex, wireJson: JSON.stringify({ bootMldsaPubHex: hex(boot.publicKey.subarray(32)), leaseKemPubHex: hex(leaseKemPub) }) }),
    } as never,
    accountForDomain: async (d) => (d === domain ? c.accountId : null),
    notify: async (x) => void pushes.push(x.nonce),
    now: () => now,
  };
  // The box's shares are not .com's business, but `lease` needs the wraps head: a deposit stand-in.
  await authStates.replaceUnlockWraps(c.server.entry.serverId, [{ serverId: c.server.entry.serverId, credId: c.admin.id, accountId: c.accountId, authVersion: c.head.body.version, shareGen: 1, wrapJson: "{}", updatedAt: now }]);
  return { c, deps, now, domain, boot, leaseSeed, leaseKemPub, pushes, mailbox };
}

function request(w: Awaited<ReturnType<typeof world>>, nonce = hex(randomBytes(32))) {
  const state: AuthState = { body: w.c.head.body, stateHash: stateHash(w.c.head.body), records: new Map() };
  void state;
  const proj = unlockProjection(
    { body: w.c.head.body, stateHash: stateHash(w.c.head.body), records: new Map([w.c.admin, w.c.member, w.c.softAdmin].map((x) => [x.recordHash, x.record])) },
    w.c.server.entry.serverId,
    { shareGen: 1, shareId: "0".repeat(16), issuedAt: w.now },
  );
  if ("ok" in proj) throw new Error("projection");
  const replyKemSeed = new Uint8Array(randomBytes(32));
  const wire = signSecretRequestV3(
    {
      serverDomain: w.domain,
      bootPubHex: hex(w.boot.publicKey.subarray(0, 32)),
      bootKeyId: sigKeyId(w.boot.publicKey),
      nonce,
      replyKemPub: hex(hybridSealKeygen(replyKemSeed).publicKey),
      issuedAt: w.now,
      expiresAt: w.now + 6 * 3_600_000,
      projVersion: proj.version,
      projHash: proj.stateHash,
      shareGen: 1,
    },
    w.boot.secretKey,
  );
  return { wire, proj };
}

const signAs = (c: Cred) => (purpose: string, payload: Uint8Array) => signCredential({ edSeed: c.secret.subarray(0, 32), mldsaSeed: c.secret.subarray(32) }, purpose, payload);

describe("boot unlock v3 mailbox", () => {
  it("parks a request, heartbeats without a second push, takes a reply from a credential with unlock and serves it", async () => {
    const w = await world();
    const { wire } = request(w);
    const first = await handlePostRequestV3(w.deps, { request: wire });
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ ok: true, nonce: wire.nonce });
    const again = await handlePostRequestV3(w.deps, { request: wire });
    expect(again.body).toMatchObject({ deduped: true });
    expect(w.pushes).toEqual([wire.nonce]);
    const pending = await handleListPendingV3(w.deps, w.c.accountId);
    expect((pending.body as { requests: unknown[] }).requests).toHaveLength(1);

    const serverId = w.c.server.entry.serverId;
    const reply = buildBootReplyV3({ kind: "unlock", accountId: w.c.accountId, serverId, request: wire, signer: w.c.admin.id, secret: randomBytes(64), issuedAt: w.now }, signAs(w.c.admin));
    expect((await handleGetReplyV3(w.deps, w.domain, wire.nonce)).status).toBe(404);
    const posted = await handlePostReplyV3(w.deps, { serverId, nonce: wire.nonce, reply });
    expect(posted.status).toBe(200);
    const got = await handleGetReplyV3(w.deps, w.domain, wire.nonce);
    expect(got.body).toEqual(reply);
    expect(((await handleListPendingV3(w.deps, w.c.accountId)).body as { requests: unknown[] }).requests).toHaveLength(0);
  });

  it("refuses a request not signed by the boot key, and a reply that is not the request's", async () => {
    const w = await world();
    const { wire } = request(w);
    expect((await handlePostRequestV3(w.deps, { request: { ...wire, nonce: hex(randomBytes(32)) } })).status).toBe(403);
    expect((await handlePostRequestV3(w.deps, { request: { ...wire, v: 2 } })).status).toBe(400);
    await handlePostRequestV3(w.deps, { request: wire });
    const serverId = w.c.server.entry.serverId;
    const reply = buildBootReplyV3({ kind: "unlock", accountId: w.c.accountId, serverId, request: wire, signer: w.c.admin.id, secret: randomBytes(64), issuedAt: w.now }, signAs(w.c.admin));
    const forged = { ...reply, sig: { ...reply.sig, ed: "00".repeat(64) } };
    expect((await handlePostReplyV3(w.deps, { serverId, nonce: wire.nonce, reply: forged })).status).toBe(403);
    expect((await handlePostReplyV3(w.deps, { serverId, nonce: hex(randomBytes(32)), reply })).status).toBe(404);
    const other = buildBootReplyV3({ kind: "unlock", accountId: w.c.accountId, serverId, request: wire, signer: w.c.admin.id, secret: randomBytes(64), issuedAt: w.now }, signAs(w.c.member));
    expect((await handlePostReplyV3(w.deps, { serverId, nonce: wire.nonce, reply: other })).status).toBe(403);
  });

  it("keeps leases only in lease mode from a lease credential, four at most, and gives none while suspended", async () => {
    const off = await world("approve");
    const mk = (w: Awaited<ReturnType<typeof world>>, id = hex(randomBytes(16)), signer: Cred = w.c.admin) =>
      sealLeaseV4(
        {
          accountId: w.c.accountId,
          serverId: w.c.server.entry.serverId,
          leaseKemPub: hex(w.leaseKemPub),
          leaseId: id,
          shareGen: 1,
          credId: signer.id,
          authVersion: w.c.head.body.version,
          projHash: stateHash(w.c.head.body),
          share: randomBytes(64),
          issuedAt: w.now,
          expiresAt: w.now + 3_600_000,
          maxUses: 4,
        },
        signAs(signer) as never,
      );
    expect((await handlePutLeaseV3(off.deps, off.domain, { lease: mk(off) })).status).toBe(403);

    const w = await world("lease");
    expect((await handlePutLeaseV3(w.deps, w.domain, { lease: mk(w, undefined, w.c.member) })).status).toBe(403);
    for (let i = 0; i < 4; i++) expect((await handlePutLeaseV3(w.deps, w.domain, { lease: mk(w) })).status).toBe(200);
    expect((await handlePutLeaseV3(w.deps, w.domain, { lease: mk(w) })).status).toBe(409);
    const list = await handleGetLeasesV3(w.deps, w.domain);
    expect(list.status).toBe(200);
    expect(await w.mailbox.leasesFor(w.c.server.entry.serverId, w.now)).toHaveLength(4);
    expect((await handleGetLeasesV3({ ...w.deps, isSuspended: async () => true }, w.domain)).status).toBe(423);
    const first = (list.body as { leaseId: string }).leaseId;
    expect((await handleDeleteLeasesV3(w.deps, w.domain, first)).body).toMatchObject({ removed: 1 });
    expect((await handleDeleteLeasesV3(w.deps, w.domain, null)).body).toMatchObject({ removed: 3 });
  });
});
