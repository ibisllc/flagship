// The direct name in a cluster (owner, 2026-12-04; docs/app-sync-and-failover.md §10, docs/direct-access-and-domains.md
// §9): the name follows the crowned server and only while it is direct-capable; the crown's failover prefers a
// direct-capable sibling; every direct-capable copy may hold the name's certificate ahead of the crown.
import { describe, expect, it } from "vitest";
import {
  ed,
  directAccessOrderSha256,
  signDirectAccessOrder,
  signDirectAddressUpdate,
  signDirectNameOrder,
  type DirectAccessOrder,
  type DirectAddressUpdate,
  type DirectNameOrder,
  type Keypair,
} from "@flagship/protocol";
import { InMemoryStorage, InMemorySyncCrownStorage } from "@flagship/storage";
import {
  DIRECT_PREFER_WINDOW_MS,
  DIRECT_SIBLING_ALIVE_MS,
  directCrownPreference,
  handlePostDirectAccessOrder,
  handlePostDirectAddress,
  handlePostDirectName,
  mayHoldClusterDirectName,
  runDirectNamesPublish,
  type DirectZoneDns,
  type DirectZoneRecord,
  type PublishDeps,
} from "../src/directAccess.js";

const U = "plucky-avocet";
const HOME = `home.${U}.flagship.services`;
const CABIN = `cabin.${U}.flagship.services`;
const BARN = `barn.${U}.flagship.services`;
const SID = `${U}--game`;
const LABEL = `game--${U}`;
const NAME = `${LABEL}.fshp.app`;
const NOW = 1_900_000_000_000;
const ACCOUNT_URI = "https://acme-v02.api.letsencrypt.org/acme/acct/42";

function key(seed: number): Keypair {
  const privateKey = Uint8Array.from({ length: 32 }, (_, i) => (seed + i) & 0xff);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
}
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

class FakeZone implements DirectZoneDns {
  records: DirectZoneRecord[] = [];
  next = 1;
  async list(name: string) {
    return this.records.filter((r) => r.name === name).map((r) => ({ ...r }));
  }
  async createRecord(r: { name: string; type: "A" | "AAAA" | "CAA"; content: string }) {
    const rec = { id: String(this.next++), type: r.type, name: r.name, content: r.content };
    this.records.push(rec);
    return { id: rec.id };
  }
  async deleteById(id: string) {
    this.records = this.records.filter((r) => r.id !== id);
  }
  addresses(name: string) {
    return this.records.filter((r) => r.name === name && r.type !== "CAA").map((r) => `${r.type} ${r.content}`).sort();
  }
}

async function cluster() {
  const storage = new InMemoryStorage();
  const admin = key(2);
  const stks: Record<string, Keypair> = { [HOME]: key(10), [CABIN]: key(11), [BARN]: key(12) };
  await storage.usernames.put({ username: U, irkPubHex: hex(key(1).publicKey), adminRootPubHex: hex(admin.publicKey), claimedAt: 1 });
  for (const [d, k] of Object.entries(stks)) await storage.servers.put({ serverDomain: d, username: U, identityPubKeyHex: hex(k.publicKey), registeredAt: 1 });
  let now = NOW;
  const zone = new FakeZone();
  const crowns = new InMemorySyncCrownStorage();
  const deps: PublishDeps = {
    usernames: storage.usernames,
    servers: storage.servers,
    directAccess: storage.directAccess,
    grants: storage.deviceCapabilityGrants,
    daemonStatus: storage.daemonStatus,
    crowns,
    now: () => now,
    dns: zone,
    caaAccountUri: ACCOUNT_URI,
  };
  /** Direct access on for a server, with its own public address. */
  const direct = async (server: string, address: string) => {
    const order: DirectAccessOrder = { serverDomain: server, enabled: true, addresses: [address], prefixes: [], port: 443, issuedAt: now };
    expect((await handlePostDirectAccessOrder(deps, U, { order, signatureHex: hex(signDirectAccessOrder(order, admin)) })).status).toBe(200);
    const u: DirectAddressUpdate = { serverDomain: server, orderSha256: directAccessOrderSha256(order), addresses: [address], port: 443, issuedAt: now };
    expect((await handlePostDirectAddress(deps, { update: u, signatureHex: hex(signDirectAddressUpdate(u, stks[server]!)) })).status).toBe(200);
  };
  const name = async (o: Partial<DirectNameOrder> = {}) => {
    const order: DirectNameOrder = { name: NAME, serverDomain: HOME, enabled: true, addresses: [], caa: "pin", issuedAt: now, ...o };
    expect((await handlePostDirectName(deps, U, { order, signatureHex: hex(signDirectNameOrder(order, admin)) })).status).toBe(200);
  };
  const crown = async (holder: string, term: number) => {
    const cur = await crowns.get(U, SID);
    const row = { username: U, serviceId: SID, term, holder, grantedAt: now, confirmedAt: now };
    expect(cur ? await crowns.replace(cur, row) : await crowns.insert(row)).toBe(true);
  };
  const beat = (server: string, runs: string[], at = now) =>
    storage.daemonStatus.put({ serverDomain: server, certSha256: null, certValidUntil: null, certIssuer: null, servicesServedJson: "[]", lastReported: at, reportJson: JSON.stringify({ runsServices: runs }) });
  const publish = () => runDirectNamesPublish(deps, 50);
  const reason = async () => (await storage.directAccess.getName(LABEL))?.publishReason ?? null;
  return { storage, deps, zone, crowns, direct, name, crown, beat, publish, reason, tick: (ms: number) => (now += ms), now: () => now };
}

describe("the direct name follows the crown", () => {
  it("points at the crowned server, has no record while the crown is on a server that isn't direct-capable, and comes back", async () => {
    const c = await cluster();
    await c.direct(HOME, "81.2.69.142");
    await c.direct(CABIN, "81.2.69.143");
    await c.name();
    await c.publish();
    // No sync: the owner's order's server.
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.142"]);

    c.tick(1000);
    await c.crown(CABIN, 1);
    await c.storage.directAccess.markPending([LABEL], c.now());
    await c.publish();
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.143"]);

    // The crown on a server without direct access: the name answers nothing, never the relay.
    c.tick(1000);
    await c.crown(BARN, 2);
    await c.storage.directAccess.markPending([LABEL], c.now());
    await c.publish();
    expect(c.zone.records.filter((r) => r.name === NAME)).toEqual([]);
    expect(await c.reason()).toBe("crown-not-direct");

    c.tick(1000);
    await c.crown(HOME, 3);
    await c.storage.directAccess.markPending([LABEL], c.now());
    await c.publish();
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.142"]);
    expect(await c.reason()).toBeNull();
  });

  it("the crowned server's new address marks the name, wherever its order points", async () => {
    const c = await cluster();
    await c.direct(HOME, "81.2.69.142");
    await c.direct(CABIN, "81.2.69.143");
    await c.name();
    await c.crown(CABIN, 1);
    await c.publish();
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.143"]);
    c.tick(1000);
    await c.direct(CABIN, "81.2.69.144");
    await c.publish();
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.144"]);
  });

  it("a crown not renewed for a day is no cluster: the name goes back to its order's server", async () => {
    const c = await cluster();
    await c.direct(HOME, "81.2.69.142");
    await c.direct(CABIN, "81.2.69.143");
    await c.name();
    await c.crown(CABIN, 1);
    c.tick(25 * 3_600_000);
    await c.storage.directAccess.markPending([LABEL], c.now());
    await c.publish();
    expect(c.zone.addresses(NAME)).toEqual(["A 81.2.69.142"]);
  });
});

describe("the crown's failover prefers a direct-capable sibling", () => {
  it("keeps a non-direct claimant out while a direct-capable sibling with the app is alive", async () => {
    const c = await cluster();
    await c.direct(CABIN, "81.2.69.143");
    await c.name();
    const pref = directCrownPreference(c.deps);
    await c.beat(CABIN, ["game"]);
    expect(await pref.preferredOver(U, SID, BARN, HOME, c.now())).toBe(CABIN);
    // The direct-capable claimant itself goes ahead.
    expect(await pref.preferredOver(U, SID, CABIN, HOME, c.now())).toBeNull();
    // A sibling that doesn't have the app, or hasn't reported for a while, isn't waited for.
    await c.beat(CABIN, ["other"]);
    expect(await pref.preferredOver(U, SID, BARN, HOME, c.now())).toBeNull();
    await c.beat(CABIN, ["game"], c.now() - DIRECT_SIBLING_ALIVE_MS - 1);
    expect(await pref.preferredOver(U, SID, BARN, HOME, c.now())).toBeNull();
    // The stale holder is never the sibling waited for.
    await c.beat(CABIN, ["game"]);
    expect(await pref.preferredOver(U, SID, BARN, CABIN, c.now())).toBeNull();
  });

  it("an app without a direct name has no preference", async () => {
    const c = await cluster();
    await c.direct(CABIN, "81.2.69.143");
    await c.beat(CABIN, ["game"]);
    expect(await directCrownPreference(c.deps).preferredOver(U, SID, BARN, HOME, c.now())).toBeNull();
  });

  it("the window is bounded", () => {
    expect(DIRECT_PREFER_WINDOW_MS).toBeLessThanOrEqual(3 * 60_000);
  });
});

describe("a direct-capable copy holds the certificate ahead of the crown", () => {
  it("only for a server with direct access on that has the app, while the app is in a cluster", async () => {
    const c = await cluster();
    await c.direct(HOME, "81.2.69.142");
    await c.direct(CABIN, "81.2.69.143");
    await c.name();
    await c.beat(CABIN, ["game"]);
    await c.beat(BARN, ["game"]);
    // No crown yet: the name's own server only (the registry's existing rule, not this one).
    expect(await mayHoldClusterDirectName(c.deps, LABEL, CABIN, c.now())).toBe(false);
    await c.crown(HOME, 1);
    expect(await mayHoldClusterDirectName(c.deps, LABEL, CABIN, c.now())).toBe(true);
    // No direct access: no certificate.
    expect(await mayHoldClusterDirectName(c.deps, LABEL, BARN, c.now())).toBe(false);
    // Doesn't have the app.
    await c.beat(CABIN, ["other"]);
    expect(await mayHoldClusterDirectName(c.deps, LABEL, CABIN, c.now())).toBe(false);
    // Another account's server, or the name off.
    await c.beat(CABIN, ["game"]);
    expect(await mayHoldClusterDirectName(c.deps, LABEL, "x.someone.flagship.services", c.now())).toBe(false);
    c.tick(1000);
    await c.name({ enabled: false, issuedAt: c.now() });
    expect(await mayHoldClusterDirectName(c.deps, LABEL, CABIN, c.now())).toBe(false);
  });
});
