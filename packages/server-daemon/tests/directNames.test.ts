/**
 * The box's half of direct names (docs/direct-access-and-domains.md §8): the address update sent to `.com`, the
 * names the box serves (only owner-signed ones it verifies itself), the TLS gate and app routing for them, and one
 * certificate per name through the real `.com` issuance route (sqlite D1, fake CA).
 */
import { X509Certificate } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import type os from "node:os";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { afterEach, describe, expect, it } from "vitest";
import { D1Storage, type D1Database } from "@flagship/storage";
import {
  checkDirectAddressUpdate,
  ed,
  signDirectAccessOrder,
  signDirectNameOrder,
  type DirectAccessOrder,
  type DirectAddressUpdate,
  type DirectNameOrder,
} from "@flagship/protocol";
import { createSqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { tryIssuanceRoute } from "../../../apps/com/src/certificateIssuance.js";
import { accountKeyPem, FakeAcme, FakeDns } from "../../../apps/com/test/support/fakeAcme.js";
import { DirectAccessController } from "../src/directAccess.js";
import { DirectNames, directNameService } from "../src/directNames.js";
import { lanSniAllowed, startLanListener, type LanListener } from "../src/lanDirect.js";
import { directApp } from "../src/runtime.js";
import { CertManager } from "../src/certManager.js";
import { PersistentAcmeStore } from "../src/acme/persistentStore.js";
import { DirectCertificates } from "../src/acme/directCertificates.js";
import { keydCsrSource, localCsrSource, ServiceIssuer } from "../src/acme/serviceIssuer.js";
import { keydTlsKeyd } from "../src/keydAsync.js";
import { KeydClient, TlsKeys, namesFor } from "@flagship/keyd";
import { startInProcess } from "../../keyd/tests/helpers.js";
import { selfSigned } from "./helpers/selfSignedTls.js";

const SERVER = "home.alice.flagship.services";
const NAME = "game--alice.fshp.app";
const kp = (fill: number) => {
  const privateKey = new Uint8Array(32).fill(fill);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const admin = kp(0x5a);
const irk = kp(0x2a);
const stk = kp(0x31);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const NOW = Date.now();

const iface = (address: string) => ({ address, internal: false, family: address.includes(":") ? "IPv6" : "IPv4" }) as os.NetworkInterfaceInfo;
let ifaces: NodeJS.Dict<os.NetworkInterfaceInfo[]> = { eth0: [iface("2a02:8010:6400:7::1")] };

const accessOrder = (): DirectAccessOrder => ({ serverDomain: SERVER, enabled: true, addresses: ["81.2.69.142"], prefixes: ["2a02:8010:6400::/48"], port: 443, issuedAt: NOW });
const nameOrder = (patch: Partial<DirectNameOrder> = {}): DirectNameOrder => ({ name: NAME, serverDomain: SERVER, enabled: true, addresses: [], caa: "pin", issuedAt: NOW, ...patch });
const nameEntry = (o: DirectNameOrder, key = admin, extra: Record<string, unknown> = {}) => ({ name: o.name, order: o, signatureHex: hex(signDirectNameOrder(o, key)), ...extra });

async function controller() {
  const dir = mkdtempSync(join(tmpdir(), "direct-names-"));
  const c = new DirectAccessController({
    serverDomain: SERVER,
    authority: () => ({ ownerIrkPub: irk.publicKey, adminRootPub: admin.publicKey, username: "alice", activeGrants: [] }),
    statePath: join(dir, "direct-access.json"),
    interfaces: () => ifaces,
    now: () => NOW + 1000,
  });
  const o = accessOrder();
  expect((await c.take({ order: o, signatureHex: hex(signDirectAccessOrder(o, admin)) })).ok).toBe(true);
  return c;
}

function harness(c: DirectAccessController, names: unknown[], opts: { pushStatus?: number; clusterApps?: () => ReadonlySet<string> } = {}) {
  const posted: Array<{ update: DirectAddressUpdate; signatureHex: string; directAccess: { order: DirectAccessOrder } }> = [];
  const reads: string[] = [];
  const d = new DirectNames({
    controller: c,
    comBaseUrl: "https://flagshipserver.com/",
    username: "alice",
    serverFqdn: SERVER,
    signAsBox: (m) => ed.sign(m, stk.privateKey),
    readFetch: async (url) => {
      reads.push(url);
      return new Response(JSON.stringify({ apex: "fshp.app", servers: [], names }), { status: 200 });
    },
    fetchImpl: (async (url: string, init: RequestInit) => {
      expect(url).toBe("https://flagshipserver.com/api/direct-access/address");
      posted.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify({ ok: true }), { status: opts.pushStatus ?? 200 });
    }) as typeof fetch,
    log: () => {},
    ...(opts.clusterApps ? { clusterApps: opts.clusterApps } : {}),
  });
  return { d, posted, reads };
}

describe("the box's address update to .com", () => {
  it("sends the signed update with its order once, and again only when the addresses change", async () => {
    ifaces = { eth0: [iface("2a02:8010:6400:7::1")] };
    const c = await controller();
    const h = harness(c, []);
    expect(await h.d.pushAddress()).toBe("sent");
    const sent = h.posted[0]!;
    expect(sent.update.addresses).toEqual(["2a02:8010:6400:7::1", "81.2.69.142"]);
    expect(checkDirectAddressUpdate(sent.update, Buffer.from(sent.signatureHex, "hex"), stk.publicKey, sent.directAccess.order, { serverDomain: SERVER, now: NOW + 2000 })).toEqual({ ok: true });
    expect(await h.d.pushAddress()).toBe("unchanged");
    ifaces = { eth0: [iface("2a02:8010:6400:8::1")] };
    expect(await h.d.pushAddress()).toBe("sent");
    expect(h.posted[1]!.update.addresses).toContain("2a02:8010:6400:8::1");
    expect(h.posted.length).toBe(2);
  });

  it("keeps trying while .com refuses", async () => {
    ifaces = { eth0: [iface("2a02:8010:6400:7::1")] };
    const h = harness(await controller(), [], { pushStatus: 503 });
    expect(await h.d.pushAddress()).toBe("failed");
    expect(await h.d.pushAddress()).toBe("failed");
    expect(h.posted.length).toBe(2);
  });
});

describe("turning direct access off reaches .com through the box too", () => {
  it("hands .com the owner's off order once (a replay counts as delivered), and again after a restart only as a replay", async () => {
    ifaces = { eth0: [iface("2a02:8010:6400:7::1")] };
    const dir = mkdtempSync(join(tmpdir(), "direct-off-"));
    const opts = {
      serverDomain: SERVER,
      authority: () => ({ ownerIrkPub: irk.publicKey, adminRootPub: admin.publicKey, username: "alice", activeGrants: [] }),
      statePath: join(dir, "direct-access.json"),
      interfaces: () => ifaces,
      now: () => NOW + 1000,
    };
    const c = new DirectAccessController(opts);
    const on = accessOrder();
    expect((await c.take({ order: on, signatureHex: hex(signDirectAccessOrder(on, admin)) })).ok).toBe(true);
    const off: DirectAccessOrder = { ...on, enabled: false, addresses: [], prefixes: [], issuedAt: NOW + 500 };
    const offSig = hex(signDirectAccessOrder(off, admin));
    expect((await c.take({ order: off, signatureHex: offSig })).ok).toBe(true);
    const posts: Array<{ url: string; body: { order: DirectAccessOrder; signatureHex: string } }> = [];
    let status = 503;
    const names = (ctl: DirectAccessController) =>
      new DirectNames({
        controller: ctl,
        comBaseUrl: "https://flagshipserver.com/",
        username: "alice",
        serverFqdn: SERVER,
        signAsBox: (m) => ed.sign(m, stk.privateKey),
        readFetch: async () => new Response(JSON.stringify({ apex: "fshp.app", servers: [], names: [] }), { status: 200 }),
        fetchImpl: (async (url: string, init: RequestInit) => {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          return new Response(JSON.stringify(status === 409 ? { code: "replayed" } : { ok: true }), { status });
        }) as typeof fetch,
        log: () => {},
      });
    const d = names(c);
    expect(await d.pushAddress()).toBe("failed");
    status = 200;
    expect(await d.pushAddress()).toBe("withdrawn");
    expect(await d.pushAddress()).toBe("off");
    expect(posts.length).toBe(2);
    expect(posts[1]!.url).toBe("https://flagshipserver.com/api/accounts/alice/direct-access");
    expect(posts[1]!.body).toEqual({ order: off, signatureHex: offSig });
    // After a restart the box still holds the off order; `.com` answers replayed, which counts as delivered.
    status = 409;
    const d2 = names(new DirectAccessController(opts));
    expect(await d2.pushAddress()).toBe("withdrawn");
    expect(await d2.pushAddress()).toBe("off");
    // A box whose direct access was never on sends nothing.
    const fresh = new DirectAccessController({ ...opts, statePath: join(dir, "never.json") });
    expect(await names(fresh).pushAddress()).toBe("off");
    expect(posts.length).toBe(3);
  });
});

describe("the names the box serves", () => {
  it("keeps only names whose owner-signed order names this box and verifies here", async () => {
    const c = await controller();
    const forged = nameEntry(nameOrder({ name: "forged--alice.fshp.app" }));
    forged.signatureHex = hex(signDirectNameOrder(nameOrder({ name: "other--alice.fshp.app" }), admin));
    const h = harness(c, [
      nameEntry(nameOrder()),
      nameEntry(nameOrder({ name: "irk--alice.fshp.app" }), irk),
      forged,
      nameEntry(nameOrder({ name: "elsewhere--alice.fshp.app", serverDomain: "home2.alice.flagship.services" })),
      nameEntry(nameOrder({ name: "off--alice.fshp.app", enabled: false })),
      nameEntry(nameOrder({ name: "held--alice.fshp.app" }), admin, { suspended: { at: 1, reason: "phishing" } }),
      { name: "junk", order: { name: 1 }, signatureHex: "00" },
    ]);
    const changes: string[][] = [];
    h.d.onChange((n) => changes.push([...n]));
    expect(await h.d.refreshNames()).toEqual([NAME]);
    expect(h.reads).toEqual(["https://flagshipserver.com/api/accounts/alice/direct-access"]);
    expect(h.d.has("GAME--alice.fshp.app")).toBe(true);
    expect(changes).toEqual([[NAME]]);
    await h.d.refreshNames();
    expect(changes.length).toBe(1);
  });

  it("holds the direct name of an app synced here wherever its order points, only while direct access is on (it follows the crown)", async () => {
    const c = await controller();
    const synced = new Set<string>();
    const elsewhere = nameEntry(nameOrder({ serverDomain: "cabin.alice.flagship.services" }));
    const h = harness(c, [elsewhere], { clusterApps: () => synced });
    expect(await h.d.refreshNames()).toEqual([]);
    synced.add("alice--game");
    expect(await h.d.refreshNames()).toEqual([NAME]);
    // Direct access off on this box: not direct-capable, so it doesn't hold the name of another server.
    const off = { ...accessOrder(), enabled: false, addresses: [], prefixes: [], issuedAt: NOW + 1 };
    expect((await c.take({ order: off, signatureHex: hex(signDirectAccessOrder(off, admin)) })).ok).toBe(true);
    expect(await h.d.refreshNames()).toEqual([]);
  });

  it("keeps what it had when .com can't be read", async () => {
    const c = await controller();
    let fail = false;
    const d = new DirectNames({
      controller: c,
      comBaseUrl: "https://flagshipserver.com",
      username: "alice",
      serverFqdn: SERVER,
      signAsBox: (m) => ed.sign(m, stk.privateKey),
      readFetch: async () => (fail ? new Response("", { status: 503 }) : new Response(JSON.stringify({ names: [nameEntry(nameOrder())] }))),
      log: () => {},
    });
    await d.refreshNames();
    fail = true;
    expect(await d.refreshNames()).toEqual([NAME]);
  });
});

describe("TLS gate and routing for direct names", () => {
  let listener: LanListener | null = null;
  let backend: net.Server | null = null;
  afterEach(async () => {
    await listener?.close();
    backend?.close();
    listener = null;
    backend = null;
  });

  it("the gate admits exactly the box's direct names besides its own zone", () => {
    expect(lanSniAllowed(NAME, SERVER, [NAME])).toBe(true);
    expect(lanSniAllowed("other--alice.fshp.app", SERVER, [NAME])).toBe(false);
    expect(lanSniAllowed(`x.${NAME}`, SERVER, [NAME])).toBe(false);
    expect(lanSniAllowed(`app.${SERVER}`, SERVER, [NAME])).toBe(true);
    expect(lanSniAllowed(NAME, SERVER)).toBe(false);
  });

  it("a public-listener connection for a direct name reaches the TLS server; any other name is cut", async () => {
    const cert = await selfSigned(NAME);
    const server = tls.createServer({ cert: cert.cert, key: cert.key }, (s) => s.end("hello"));
    backend = server;
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const backendPort = (server.address() as net.AddressInfo).port;
    let names: string[] = [];
    listener = await startLanListener({ port: 0, backendPort, zone: SERVER, listAddresses: () => ["127.0.0.1"], ingress: "public", extraNames: () => names, log: () => {} });
    const port = listener.endpoints()[0]!.port;
    const connect = (servername: string) =>
      new Promise<string>((resolve) => {
        const s = tls.connect({ host: "127.0.0.1", port, servername, ca: cert.cert, rejectUnauthorized: false });
        let got = "";
        s.on("data", (b) => (got += b.toString()));
        s.on("close", () => resolve(got));
        s.on("error", () => resolve(got));
      });
    expect(await connect(NAME)).toBe("");
    names = [NAME];
    expect(await connect(NAME)).toBe("hello");
    expect(await connect("other--alice.fshp.app")).toBe("");
  });

  it("routes a held direct name to its app, and nothing else", () => {
    expect(directNameService(NAME)).toEqual({ creator: "alice", slug: "game" });
    expect(directNameService("johngame.fshp.app")).toBeNull();
    const app = { serviceId: "alice--game" } as never;
    const platform = { byServiceId: (id: string) => (id === "alice--game" ? app : undefined) };
    const held = { has: (n: string) => n.toLowerCase() === NAME };
    const viaPlatform = (sni: string) => directApp(sni, held, platform as never);
    expect(viaPlatform("other--alice.fshp.app")).toBeUndefined();
    expect(directApp(NAME, null, platform as never)).toBeUndefined();
    expect(viaPlatform(NAME)).toBe(app);
  });
});

describe("one certificate per direct name through .com", () => {
  it("orders, installs, stores, reuses and does not renew early", async () => {
    const sqlite = createSqliteD1();
    const db = sqlite as unknown as D1Database;
    const storage = new D1Storage(db);
    const dir = await mkdtemp(join(tmpdir(), "direct-certs-"));
    try {
      await storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1, adminRootPubHex: hex(admin.publicKey) });
      await storage.servers.put({ serverDomain: SERVER, username: "alice", identityPubKeyHex: hex(stk.publicKey), registeredAt: 1 });
      const o = nameOrder();
      await storage.directAccess.putNameIfNewer({
        name: "game--alice",
        username: "alice",
        kind: "derived",
        serverDomain: SERVER,
        enabled: true,
        orderJson: JSON.stringify(o),
        signatureHex: hex(signDirectNameOrder(o, admin)),
        issuedAt: o.issuedAt,
        now: 1,
      });
      const dns = new FakeDns();
      const ca = new FakeAcme(dns);
      const clock = { t: Date.now() };
      const env = { DB: db, ISSUANCE_ACME_ACCOUNT_KEY: await accountKeyPem(), ISSUANCE_ACME_DIRECTORY: ca.directory, SERVICES_APEX: "flagship.services" };
      const deps = { usernames: storage.usernames, grants: storage.deviceCapabilityGrants, dns, directDns: dns, fetchImpl: ca.fetch as typeof fetch, now: () => clock.t, propagationMs: 0, challengeQuietMs: 0 };
      const bodies: Array<Record<string, unknown>> = [];
      let dropPolls = true;
      const comFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        if (dropPolls && init?.method !== "POST") throw new TypeError("network down");
        if (init?.method === "POST" && String(input).endsWith("/api/certificates/orders")) bodies.push(JSON.parse(String(init.body)));
        return (await tryIssuanceRoute(new Request(String(input), init), env, deps)) ?? new Response("{}", { status: 404 });
      }) as typeof fetch;
      const pendingPath = join(dir, "issuance-pending.json");
      const mkIssuer = (timeoutMs?: number) => new ServiceIssuer({
        controlPlaneBaseUrl: "https://flagshipserver.com",
        serverFqdn: SERVER,
        boxPubHex: hex(stk.publicKey),
        signAsBox: (m) => ed.sign(m, stk.privateKey),
        regGen: () => 1,
        wildcardGrant: () => undefined,
        csr: localCsrSource(),
        fetchImpl: comFetch,
        now: () => clock.t,
        sleep: async (ms) => {
          clock.t += ms;
        },
        pendingPath,
        ...(timeoutMs ? { timeoutMs } : {}),
      });
      // The order is placed, its answer is lost, and the daemon restarts: the next process follows the same order.
      const first = mkIssuer(60_000);
      await expect(first.issueDirect(NAME)).rejects.toThrow();
      expect(first.hasPendingDirect(NAME)).toBe(true);
      dropPolls = false;
      const issuer = mkIssuer();
      const certManager = new CertManager();
      const store = new PersistentAcmeStore(dir);
      const certs = new DirectCertificates({ issuer, certManager, store, names: () => [NAME], now: () => clock.t, log: () => {} });
      await certs.tick();
      expect(certs.has(NAME)).toBe(true);
      expect(certManager.contextFor(NAME)).not.toBeNull();
      expect(certManager.contextFor("other--alice.fshp.app")).toBeNull();
      expect(bodies[0]).toMatchObject({ directName: NAME, order: { class: "direct" } });
      expect(dns.written).toEqual([`_acme-challenge.${NAME}`]);

      await certs.tick();
      expect(bodies.length).toBe(1);

      const again = new CertManager();
      const restarted = new DirectCertificates({ issuer, certManager: again, store, names: () => [NAME], now: () => clock.t, log: () => {} });
      await restarted.tick();
      expect(again.contextFor(NAME)).not.toBeNull();
      expect(bodies.length).toBe(1);

      const refused = new DirectCertificates({ issuer, certManager: new CertManager(), names: () => ["nope--alice.fshp.app"], now: () => clock.t, log: () => {} });
      await refused.tick();
      expect(refused.has("nope--alice.fshp.app")).toBe(false);
      await refused.tick();
      expect(bodies.filter((b) => b.directName === "nope--alice.fshp.app").length).toBe(1);
    } finally {
      sqlite.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("one certificate per direct name with the TLS key in keyd", () => {
  it("keyd holds one key and one direct slot per verified name, the frontend's list names it, and a gone name's key goes", async () => {
    const sqlite = createSqliteD1();
    const db = sqlite as unknown as D1Database;
    const storage = new D1Storage(db);
    const k = await startInProcess({ tls: new TlsKeys(new Set(namesFor(SERVER))) }, { rateLimits: { "*": { perSecond: 1000, burst: 1000 } } });
    const client = new KeydClient({ socketPath: k.sock, component: "daemon-tls" });
    try {
      await client.connect();
      const keyd = keydTlsKeyd(client);
      await storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1, adminRootPubHex: hex(admin.publicKey) });
      await storage.servers.put({ serverDomain: SERVER, username: "alice", identityPubKeyHex: hex(stk.publicKey), registeredAt: 1 });
      const o = nameOrder();
      await storage.directAccess.putNameIfNewer({ name: "game--alice", username: "alice", kind: "derived", serverDomain: SERVER, enabled: true, orderJson: JSON.stringify(o), signatureHex: hex(signDirectNameOrder(o, admin)), issuedAt: o.issuedAt, now: 1 });
      const dns = new FakeDns();
      const ca = new FakeAcme(dns);
      const clock = { t: Date.now() };
      const env = { DB: db, ISSUANCE_ACME_ACCOUNT_KEY: await accountKeyPem(), ISSUANCE_ACME_DIRECTORY: ca.directory, SERVICES_APEX: "flagship.services" };
      const deps = { usernames: storage.usernames, grants: storage.deviceCapabilityGrants, dns, directDns: dns, fetchImpl: ca.fetch as typeof fetch, now: () => clock.t, propagationMs: 0, challengeQuietMs: 0 };
      const bodies: Array<Record<string, unknown>> = [];
      const comFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.method === "POST" && String(input).endsWith("/api/certificates/orders")) bodies.push(JSON.parse(String(init.body)));
        return (await tryIssuanceRoute(new Request(String(input), init), env, deps)) ?? new Response("{}", { status: 404 });
      }) as typeof fetch;
      const issuer = new ServiceIssuer({
        controlPlaneBaseUrl: "https://flagshipserver.com",
        serverFqdn: SERVER,
        boxPubHex: hex(stk.publicKey),
        signAsBox: (m) => ed.sign(m, stk.privateKey),
        regGen: () => 1,
        wildcardGrant: () => undefined,
        csr: keydCsrSource({ tlsCreateKey: (n) => keyd.acme.tlsCreateKey(n), tlsCsr: (h) => keyd.csr!(h) }),
        fetchImpl: comFetch,
        now: () => clock.t,
        sleep: async (ms) => {
          clock.t += ms;
        },
      });
      const directKeyd = {
        setNames: (n: string[]) => keyd.directNames!(n),
        install: (h: string, chain: string) => keyd.acme.tlsInstall(h, chain),
        activate: (h: string) => keyd.activate(h, "direct"),
        serving: () => keyd.directServing!(),
      };
      let names: string[] = [NAME];
      let ready = false;
      const certs = new DirectCertificates({ issuer, keyd: directKeyd, names: () => names, namesReady: () => ready, now: () => clock.t, log: () => {} });
      // Before the box has read its names, keyd is told nothing.
      await certs.tick();
      expect(bodies.length).toBe(0);
      expect((await client.call("tls.list")).directNames).toEqual([]);
      ready = true;
      await certs.tick();
      expect(certs.has(NAME)).toBe(true);
      expect(bodies[0]).toMatchObject({ directName: NAME, order: { class: "direct" } });
      const served = (await client.call("tls.active")).serving as Array<{ slot: string; names: string[]; chainPem: string }>;
      expect(served.map((x) => [x.slot, x.names])).toEqual([["direct", [NAME]]]);
      expect(new X509Certificate(served[0]!.chainPem).subjectAltName).toBe(`DNS:${NAME}`);
      const listed = (await client.call("tls.list")).keys as Array<{ names: string[]; active: boolean }>;
      expect(listed.filter((x) => x.names[0] === NAME && x.active)).toHaveLength(1);
      expect(JSON.stringify(listed)).not.toMatch(/priv/i);
      await certs.tick();
      expect(bodies.length).toBe(1);
      // A restarted daemon reads what keyd serves and does not order again.
      const restarted = new DirectCertificates({ issuer, keyd: directKeyd, names: () => names, now: () => clock.t, log: () => {} });
      await restarted.tick();
      expect(restarted.has(NAME)).toBe(true);
      expect(bodies.length).toBe(1);
      // The name goes: keyd drops its slot and its key.
      names = [];
      await restarted.tick();
      expect(restarted.has(NAME)).toBe(false);
      expect((await client.call("tls.active")).serving).toEqual([]);
      expect(((await client.call("tls.list")).keys as unknown[]).length).toBe(0);
    } finally {
      client.close();
      await k.stop();
      sqlite.close();
    }
  });
});

describe("a box picks up its direct-access order from .com", () => {
  async function empty() {
    const dir = mkdtempSync(join(tmpdir(), "direct-pickup-"));
    return new DirectAccessController({
      serverDomain: SERVER,
      authority: () => ({ ownerIrkPub: irk.publicKey, adminRootPub: admin.publicKey, username: "alice", activeGrants: [] }),
      statePath: join(dir, "direct-access.json"),
      interfaces: () => ifaces,
      now: () => NOW + 1000,
    });
  }
  const served = (servers: unknown[]) => (c: DirectAccessController) =>
    new DirectNames({
      controller: c,
      comBaseUrl: "https://flagshipserver.com/",
      username: "alice",
      serverFqdn: SERVER,
      signAsBox: (m) => ed.sign(m, stk.privateKey),
      readFetch: async () => new Response(JSON.stringify({ apex: "fshp.app", servers, names: [] }), { status: 200 }),
      fetchImpl: (async () => new Response("{}", { status: 200 })) as unknown as typeof fetch,
      log: () => {},
    });

  it("takes the owner's order signed days ago (a box that re-homed after a rename, or was off), once", async () => {
    const o = { ...accessOrder(), issuedAt: NOW - 3 * 86_400_000 };
    const c = await empty();
    const d = served([{ serverDomain: SERVER, signed: { order: o, signatureHex: hex(signDirectAccessOrder(o, admin)) } }])(c);
    expect(c.order()).toBeNull();
    await d.refreshNames();
    expect(c.order()).toMatchObject({ addresses: ["81.2.69.142"], issuedAt: o.issuedAt });
    expect(await c.takeFromCom({ order: o, signatureHex: hex(signDirectAccessOrder(o, admin)) })).toBeNull();
  });

  it("refuses one the owner didn't sign, one for another server, and one older than what it holds", async () => {
    const o = { ...accessOrder(), issuedAt: NOW - 60_000 };
    const forged = await empty();
    await served([{ serverDomain: SERVER, signed: { order: o, signatureHex: hex(signDirectAccessOrder(o, irk)) } }])(forged).refreshNames();
    expect(forged.order()).toBeNull();
    const other = await empty();
    const elsewhere = { ...o, serverDomain: "home.bob.flagship.services" };
    await served([{ serverDomain: "home.bob.flagship.services", signed: { order: elsewhere, signatureHex: hex(signDirectAccessOrder(elsewhere, admin)) } }])(other).refreshNames();
    expect(other.order()).toBeNull();
    const held = await controller();
    const older = { ...accessOrder(), addresses: ["81.2.69.143"], issuedAt: NOW - 60_000 };
    await served([{ serverDomain: SERVER, signed: { order: older, signatureHex: hex(signDirectAccessOrder(older, admin)) } }])(held).refreshNames();
    expect(held.order()?.addresses).toEqual(["81.2.69.142"]);
  });
});
