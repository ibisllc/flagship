/**
 * Rescue session (docs/data-sovereignty.md), end to end over real TLS with `.com` unreachable: the phone finds the
 * box, proves it from the key it derives itself, opens a session with a `server.rescue` command, makes a backup and
 * downloads it, and runs offline controls as `server.offline-control` commands. Every outbound `fetch` throws and the
 * test asserts none was attempted: nothing in this path may ask `.com`, `.services` or anyone else. The box checks every
 * command on its own last confirmed head and takes no fresh receipt (Q01 P29c, owner decision 2026-12-05).
 */
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  accountBackupRecipient,
  checkRescueHello,
  commandOpId,
  deriveIRK,
  deriveSTK,
  deriveSWK,
  hybridSigKeygen,
  hybridSign,
  messagePurpose,
  openBackupWithPasscodeV3,
  openBackupWithUmk,
  parseBackupBundleHeader,
  parseBackupFileV3,
  rescueHelloCanonicalBytes,
  rescueHelloDigest,
  rescueHelloFromBody,
  rescueHistoryBytes,
  TAG_RESCUE_HISTORY,
  signCommand,
  signInstallService,
  stateHash,
  verifyCredentialSignature,
  verifyCriticalSignature,
  verifyInstallService,
  type CommandUnsigned,
  type RescueExchange,
} from "@flagship/protocol";
import { BOX_SIGN_PURPOSES, checkSign } from "../../keyd/src/policy.js";
import { BoxAuthStateHolder } from "../src/authState/holder.js";
import { BoxCommandRouter, serverIdForDomain } from "../src/commandRoute.js";
import { exportNotice } from "../src/rescue/exportNotice.js";
import type { PhoneAlert } from "../src/phoneAlerts.js";
import { FilePairedSessionStore } from "../src/pairedSessionStore.js";
import { buildRescue, RESCUE_ADMIN_COOLING_MS, RESCUE_SESSION_TTL_MS } from "../src/rescue/rescue.js";
import { buildServerArchiveService } from "../src/serverArchive/service.js";
import { RestoreAuthorizations } from "../src/serverArchive/restoreAuth.js";
import { AppCopyOps } from "../src/appCopy/ops.js";
import { DataProvisioner, InMemoryFilesAdmin, InMemoryPostgresAdmin } from "../src/dataLayer/index.js";
import { ServicePlatform } from "../src/servicePlatform.js";
import { AppRunner, type CommandRunner } from "../src/serviceRunner.js";
import { InMemoryAppEnvStore } from "../src/serviceEnvStore.js";
import { buildScreensHttp } from "../src/screens/screensHttp.js";
import { _handleHttpConnectionForTest, type HttpRequest, type HttpResponse } from "../src/runtime.js";
import { leafCertSha256 } from "../src/lanDirect.js";
import { writeSourceTree } from "../src/llm/serviceSource.js";
import { swkOps, testCustodian } from "./helpers/keyCustody.js";
import { selfSigned } from "./helpers/selfSignedTls.js";
import { Chain, FakeSource, type Cred } from "./authState/fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const SERVICE = "alice--notes";
const UMK = { seed: new Uint8Array(32).fill(9) };
const irk = deriveIRK(UMK);
const PASSCODE = "k7qm-2xhd-9twp-4frn-6cyb";
const ARCHIVE_ID = "00112233445566778899aabbccddeeff";
const ACCOUNT_ID = "ab".repeat(16);
const SERVER_ID = "51".repeat(32);
const ACCOUNT_REC = accountBackupRecipient(UMK.seed);
const MANIFEST = {
  schema_version: 1,
  name: "notes",
  version: "0.1.0",
  runtime: { image: "flagship-vibe-alice--notes:1", port: 8080 },
  data: { stores: { postgres: true, files: true } },
  network: { subdomain: "notes" },
  access: { enabled: true, default_role: "viewer" },
  migration: { portable: true, verification: "standard" },
};

let clock = T0 + 24 * 3_600_000;
const fetchSpy = vi.fn(async () => {
  throw new Error("the network is unreachable (.com and .services are down)");
});
async function archiveService(dir: string, onExport?: (e: { stage: "downloaded" | "browser-approved" }) => void) {
  const provisioner = new DataProvisioner({ postgres: new InMemoryPostgresAdmin(), files: new InMemoryFilesAdmin(), nameKey: "s".repeat(40) });
  const cmd: CommandRunner = { run: async () => {}, capture: async () => ({ stdout: "", stderr: "" }) };
  const platform = new ServicePlatform({
    host: { username: "alice", irkPub: irk.publicKey },
    hostIdentityPub: box.boxPublicKey(),
    swk: swkOps(new Uint8Array(32).fill(1)),
    appRunner: new AppRunner(cmd),
    dataProvisioner: provisioner,
    startCheck: async () => ({ ok: true }),
  });
  const request = { serverId: FQDN, creator: "alice", slug: "notes", manifestJson: JSON.stringify(MANIFEST), addOwnerToMembership: true, issuedAt: Date.now() };
  const installed = await platform.install({ request, signature: signInstallService(request, irk), verify: verifyInstallService });
  if (!installed.ok) throw new Error(installed.reason);
  const ops: AppCopyOps = {
    saveImage: async () => {
      throw new Error("a backup must never carry an image");
    },
    loadImage: async () => {},
    imageExists: async () => true,
    removeImage: async () => {},
    dumpDatabase: async (s, out) => writeFile(out, `rows-of-${s.database}`),
    restoreDatabase: async () => {},
    archiveFiles: async (v, _c, out) => writeFile(out, `files-of-${v}`),
    restoreFiles: async () => {},
  };
  const clones = join(dir, "clones");
  await writeSourceTree(join(clones, SERVICE), { "flagship.app.json": JSON.stringify(MANIFEST), "server.js": "listen()" }, {});
  const events: Array<{ kind: string; ok: boolean }> = [];
  const svc = buildServerArchiveService({
    dir: join(dir, "archives"),
    wait: null,
    build: { serverFqdn: FQDN, apps: () => [platform.byServiceId(SERVICE)!], containerName: (id) => `flagship-${id}`, ops, envStore: new InMemoryAppEnvStore(), access: null, accessList: null, sourceDir: clones },
    restore: {
      serverFqdn: FQDN,
      platform,
      dataProvisioner: provisioner,
      ops,
      signInstall: (r) => box.signInstallService(r),
      envStore: null,
      access: null,
      egress: null,
      buildImage: async () => ({ ok: true as const }),
      pullImage: async () => {},
    },
    note: (kind, _d, ok = true) => void events.push({ kind, ok }),
    ...(onExport ? { onExport } : {}),
    wraps: async () => ({ accountId: ACCOUNT_ID, serverId: SERVER_ID, recipients: [{ role: "account" as const, recipientId: ACCOUNT_REC.keyId, pub: ACCOUNT_REC.xwingPub }] }),
    restoreIds: () => ({ serverId: SERVER_ID, accountId: ACCOUNT_ID }),
    restoreAuth: new RestoreAuthorizations(),
    boxKemSeed: () => new Uint8Array(32).fill(0x71),
    freeBytes: async () => 1e12,
  });
  return { svc, platform, events };
}

interface Rig {
  port: number;
  certSha: string;
  rescue: ReturnType<typeof buildRescue>;
  notes: Array<{ kind: string; ok: boolean }>;
  alerts: PhoneAlert[];
  /** Grants `.com` would list; push to it to "admit" a device. */
  listed: ListedGrant[];
  book: AccountDeviceBook;
  revocations: DeviceRevocations;
  pins: { current: AdminRootPin | null; restarts: number };
  refreshBook: () => Promise<void>;
  /** What the offline controls were asked to do, in order. */
  controls: string[];
  close: () => Promise<void>;
}


// The chain is made once per rig: the box's own key is the fixture server's, and the rescue hello is signed by it.
let FQDN = "";
let stk = deriveSTK(deriveSWK(UMK, "x"));
let box = testCustodian({ identityPriv: stk.privateKey, swk: new Uint8Array(32).fill(4), cgk: new Uint8Array(32).fill(5) });

interface Rig {
  port: number;
  chain: Chain;
  rescue: ReturnType<typeof buildRescue>;
  notes: Array<{ kind: string; ok: boolean }>;
  alerts: PhoneAlert[];
  /** What the offline controls were asked to do, in order. */
  controls: string[];
  close: () => Promise<void>;
}

function commandFor(c: Chain, by: Cred, op: string, payload: Record<string, unknown>, over: Partial<CommandUnsigned> = {}) {
  const unsigned: CommandUnsigned = {
    v: 1,
    op,
    accountId: c.accountId,
    serverId: c.server.entry.serverId,
    signer: by.id,
    authVersion: c.head.body.version,
    stateHash: stateHash(c.head.body),
    payload: { ...payload, opId: commandOpId(clock) },
    nonce: randomBytes(16).toString("hex"),
    issuedAt: clock,
    expiresAt: clock + 60_000,
    ...over,
  };
  return signCommand(unsigned, by.secret.subarray(0, 32), by.secret.subarray(32));
}

/** A box: real TLS in front of the daemon's own screens handler; the owner's admin phone and a member phone are in the chain. */
async function startBox(opts: { expiredCert?: boolean; hybridHello?: boolean; firstSeen?: (id: string) => number | null } = {}): Promise<Rig> {
  const dir = mkdtempSync(join(tmpdir(), "rescue-"));
  const chain = new Chain(T0);
  chain.change({ credentials: [chain.entry(chain.admin, ["admin", "order:lifecycle", "unlock:*"]), chain.entry(chain.member, ["order:apps", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
  FQDN = chain.server.entry.domain;
  stk = deriveSTK(deriveSWK(UMK, FQDN));
  box = testCustodian({ identityPriv: stk.privateKey, swk: new Uint8Array(32).fill(4), cgk: new Uint8Array(32).fill(5) });
  const alerts: PhoneAlert[] = [];
  const notify = exportNotice({ alert: (a) => alerts.push(a), now: () => clock });
  const { svc, platform } = await archiveService(dir, notify);
  const tlsMaterial = await selfSigned(FQDN, { expired: opts.expiredCert === true });
  const notes: Array<{ kind: string; ok: boolean }> = [];
  const src = new FakeSource(chain, () => clock);
  src.hopsServed = [...chain.entries];
  // No receipt is ever offered to the holder: rescue takes none.
  const holder = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: chain.accountId, genesisHash: chain.genesisHash }, source: src, now: () => clock, receiptKeys: () => chain.authority.keys(clock) });
  await holder.load();
  await holder.sync();
  const router = new BoxCommandRouter({ dataDir: dir, serverFqdn: FQDN, hooks: () => holder.commandGateHooks(), serverId: () => serverIdForDomain(holder.head(), FQDN, chain.server.entry), now: () => clock, log: () => {} });
  const controls: string[] = [];
  const stopped = new Set<string>();
  const rescue = buildRescue({
    serverFqdn: FQDN,
    signAsBox: (m) => box.signAsBox(m),
    certSha256: () => leafCertSha256(tlsMaterial.cert),
    submit: (command) => router.submit(command),
    firstSeenAt: opts.firstSeen ?? (() => clock - RESCUE_ADMIN_COOLING_MS - 1),
    history: (after, limit) => {
      const c = holder.chain();
      const h = holder.head();
      return c && h ? { headVersion: h.body.version, after, entries: c.slice(after, after + limit), more: c.length > after + limit } : null;
    },
    verifyRequester: (payload, sig) => {
      const st = holder.commandState();
      const entry = st?.head.body.credentials.find((c) => c.id === (sig as { cred?: string } | null)?.cred);
      const keys = entry ? st?.records[entry.recordHash] : undefined;
      return keys !== undefined && verifyCredentialSignature(keys, TAG_RESCUE_HISTORY, payload, sig) === "ok";
    },
    archive: svc,
    apps: () => platform.list().map((a) => ({ serviceId: a.serviceId, name: a.manifest.name })),
    appStates: async (ids) => new Map(ids.map((id) => [id, stopped.has(id) ? ("stopped" as const) : ("running" as const)])),
    status: async () => ({ version: "0.3.0", startedAt: 1, certValidUntil: null }),
    control: {
      app: async (action, id) => {
        controls.push(`${action} ${id}`);
        if (action === "app-stop") stopped.add(id);
        else stopped.delete(id);
        return { ok: true };
      },
      power: async (mode) => void controls.push(`power ${mode}`),
    },
    ...(opts.hybridHello ? { signHybridAsBox: (m: Uint8Array) => hybridSign(BOX_PQ_SECRET, messagePurposeOf(m), m) } : {}),
    note: (kind, _d, ok = true) => void notes.push({ kind, ok }),
    onExport: notify,
    now: () => clock,
  });
  router.register("server.rescue", (cmd) => rescue.executeRescue(cmd));
  router.register("server.offline-control", (cmd) => rescue.executeControl(cmd));
  const paired = new FilePairedSessionStore(join(dir, "paired-sessions.json"));
  const screens = buildScreensHttp({ serverFqdn: FQDN, username: "alice", daemonVersion: "t", startedAt: 1, gate: paired, rescue, serverArchive: svc });
  const handler = async (req: HttpRequest): Promise<HttpResponse> => (await screens(req)) ?? { status: 404, headers: {}, body: "not found" };
  const server = tls.createServer({ cert: tlsMaterial.cert, key: tlsMaterial.key }, (s) => _handleHttpConnectionForTest(s, handler));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return {
    port: (server.address() as AddressInfo).port,
    chain,
    rescue,
    notes,
    alerts,
    controls,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await rm(dir, { recursive: true, force: true });
    },
  };
}

interface Reply {
  status: number;
  json: any;
  body: Buffer;
  headers: Record<string, string | string[] | undefined>;
  /** The leaf certificate the connection actually presented. */
  seenCertSha: string;
}

/** What the phone's HTTP stack does: connect by address, the box's name as SNI, accept ANY certificate and report which one it saw. */
function request(port: number, method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown | Buffer } = {}): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const payload = opts.body === undefined ? undefined : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(JSON.stringify(opts.body));
    const req = https.request(
      { host: "127.0.0.1", port, method, path, servername: FQDN, rejectUnauthorized: false, agent: false, headers: { host: FQDN, ...(payload ? { "content-length": String(payload.length), "content-type": "application/json" } : {}), ...opts.headers } },
      (res) => {
        const seen = (res.socket as tls.TLSSocket).getPeerCertificate(true).raw;
        const parts: Buffer[] = [];
        res.on("data", (c: Buffer) => parts.push(c));
        res.on("end", () => {
          const body = Buffer.concat(parts);
          let json: unknown = null;
          try {
            json = JSON.parse(body.toString("utf8"));
          } catch {
            /* binary */
          }
          resolve({ status: res.statusCode ?? 0, json, body, headers: res.headers, seenCertSha: createHash("sha256").update(seen).digest("hex") });
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}


/** The box's ML-DSA half (keyd's `sign.hybrid`) for the hybrid hello. */
const BOX_PQ_SECRET = new Uint8Array([...new Uint8Array(32).fill(7), ...new Uint8Array(32).fill(0x61)]);
const messagePurposeOf = (m: Uint8Array) => messagePurpose(m);

const nonce = () => Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString("hex");

/** The phone's half: hello, check it against the key derived from the account, sign `server.rescue`, open the session. */
async function openSession(
  rig: Rig,
  by: Cred = rig.chain.admin,
  over: { mutate?: (h: RescueExchange) => RescueExchange; digestOf?: RescueExchange; command?: (c: ReturnType<typeof commandFor>) => unknown } = {},
): Promise<{ token: string; reply: Reply; hello: RescueExchange; command: unknown; exchange: unknown }> {
  const clientNonce = nonce();
  const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce } });
  expect(h.status).toBe(200);
  const hello = rescueHelloFromBody(h.json.hello, FQDN)!;
  const check = checkRescueHello(hello, Buffer.from(h.json.signatureHex, "hex"), stk.publicKey, { serverDomain: FQDN, clientNonce, seenCertSha256: h.seenCertSha, now: clock });
  expect(check).toEqual({ ok: true });
  const answered = over.mutate ? over.mutate({ ...hello, issuedAt: clock }) : { ...hello, issuedAt: clock };
  const cmd = commandFor(rig.chain, by, "server.rescue", { helloDigest: rescueHelloDigest(answered) });
  const exchange = { clientNonce: answered.clientNonce, boxNonce: answered.boxNonce, issuedAt: answered.issuedAt };
  const command = over.command ? over.command(cmd) : cmd;
  const reply = await request(rig.port, "POST", "/api/rescue/session", { body: { command, exchange } });
  return { token: reply.json?.token as string, reply, hello: answered, command, exchange };
}

const auth = (token: string) => ({ "x-flagship-rescue": token });

async function backUpAndDownload(port: number, token: string): Promise<Buffer> {
  const start = await request(port, "POST", "/api/rescue/archive/start", { headers: auth(token), body: { archiveId: ARCHIVE_ID, passcode: PASSCODE } });
  expect(start.status).toBe(202);
  let state = "building";
  for (let i = 0; i < 200 && state === "building"; i++) {
    state = (await request(port, "GET", "/api/rescue/archive", { headers: auth(token) })).json.archive.state;
    if (state === "building") await new Promise((r) => setTimeout(r, 10));
  }
  expect(state).toBe("ready");
  const parts: Buffer[] = [];
  let total = Infinity;
  for (let offset = 0; offset < total; ) {
    const c = await request(port, "GET", `/api/rescue/archive/bundle?offset=${offset}`, { headers: auth(token) });
    expect(c.status).toBe(200);
    total = Number(c.headers["x-flagship-bundle-bytes"]);
    parts.push(c.body);
    offset += c.body.length;
  }
  return Buffer.concat(parts);
}

beforeAll(() => {
  vi.stubGlobal("fetch", fetchSpy);
});
afterAll(() => {
  vi.unstubAllGlobals();
});
beforeEach(() => {
  clock = Date.now();
  fetchSpy.mockClear();
});

beforeAll(() => {
  vi.stubGlobal("fetch", fetchSpy);
});
afterAll(() => {
  vi.unstubAllGlobals();
});
beforeEach(() => {
  clock = T0 + 24 * 3_600_000;
  fetchSpy.mockClear();
});

describe("rescue session with .com unreachable", () => {
  let rig: Rig | null = null;
  afterEach(async () => {
    await rig?.close();
    rig = null;
  });

  it("opens with an admin device's command and no receipt, makes a backup and downloads it, asking nobody", async () => {
    rig = await startBox();
    const { token, reply } = await openSession(rig);
    expect(reply.status).toBe(200);
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    expect(reply.json.expiresAt).toBe(clock + RESCUE_SESSION_TTL_MS);

    const server = await request(rig.port, "GET", "/api/rescue/server", { headers: auth(token) });
    expect(server.json).toMatchObject({ serverDomain: FQDN, apps: [{ serviceId: SERVICE, name: "notes" }] });

    const file = await backUpAndDownload(rig.port, token);
    const head = parseBackupBundleHeader(file.subarray(0, 16), file.length);
    const backup = parseBackupFileV3(file.subarray(head.metaOffset, head.dataOffset).toString("utf8"));
    // A stranger's account opens it with the passcode alone.
    const viaPass = openBackupWithPasscodeV3(backup, PASSCODE);
    expect(viaPass.body).toMatchObject({ server: { domain: FQDN }, apps: [{ serviceId: SERVICE, name: "notes" }] });
    expect(viaPass.body.data.bytes).toBe(head.dataLength);
    expect(openBackupWithUmk(backup, UMK.seed, { accountId: ACCOUNT_ID, serverId: SERVER_ID }).body).toEqual(viaPass.body);

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(rig.notes.map((n) => n.kind)).toEqual(["server.rescue.opened"]);
  });

  it("works with an expired certificate: the phone trusts the key, not the calendar", async () => {
    rig = await startBox({ expiredCert: true });
    const { token, reply } = await openSession(rig);
    expect(reply.status).toBe(200);
    const file = await backUpAndDownload(rig.port, token);
    expect(parseBackupBundleHeader(file.subarray(0, 16), file.length).dataLength).toBeGreaterThan(0);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refuses a member phone, a credential the account does not list, and a command that is not server.rescue", async () => {
    rig = await startBox();
    const member = await openSession(rig, rig.chain.member);
    expect(member.reply.status).toBe(403);
    expect(member.reply.json.reason).toBe("permission-denied");
    const stranger = await openSession(rig, rig.chain.recovered);
    expect(stranger.reply.status).toBe(403);
    expect(stranger.reply.json.reason).toBe("signer-unknown");
    const wrongOp = await openSession(rig, rig.chain.admin, { command: () => commandFor(rig!.chain, rig!.chain.admin, "server.power", { action: "restart" }) });
    expect(wrongOp.reply.status).toBe(400);
    expect(rig.rescue.openSessions()).toBe(0);
  });

  it("a command is good for one session: the same signed command again is refused", async () => {
    rig = await startBox();
    const first = await openSession(rig);
    expect(first.reply.status).toBe(200);
    const again = await request(rig.port, "POST", "/api/rescue/session", { body: { command: first.command, exchange: first.exchange } });
    expect(again.status).toBe(403);
    // A fresh signature for the same hello (a retry with a new nonce, the same opId) does not open a second one either.
    const retry = { ...(first.command as object) };
    const second = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(first.hello) });
    const r = await request(rig.port, "POST", "/api/rescue/session", { body: { command: second, exchange: first.exchange } });
    expect(r.status).toBe(403);
    expect(retry).toBeTruthy();
    expect(rig.rescue.openSessions()).toBe(1);
  });

  it("a command for another connection's certificate, another nonce, another server or an old hello is refused", async () => {
    rig = await startBox();
    const cases: Array<(o: RescueExchange) => RescueExchange> = [
      (o) => ({ ...o, certSha256: "ee".repeat(32) }),
      (o) => ({ ...o, clientNonce: nonce() }),
      (o) => ({ ...o, boxNonce: nonce() }),
      (o) => ({ ...o, serverDomain: "other.alice.flagship.services" }),
    ];
    for (const mutate of cases) expect((await openSession(rig, rig.chain.admin, { mutate })).reply.status).toBe(403);
    // A command signed too long after its hello.
    const clientNonce = nonce();
    const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce } });
    const hello = rescueHelloFromBody(h.json.hello, FQDN)!;
    clock += 3 * 60_000;
    const cmd = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest({ ...hello, issuedAt: clock }) });
    const late = await request(rig.port, "POST", "/api/rescue/session", { body: { command: cmd, exchange: { clientNonce, boxNonce: hello.boxNonce, issuedAt: clock } } });
    expect(late.status).toBe(403);
  });

  it("a command signed against an older state than the box's last confirmed head is refused, never judged on the phone's word", async () => {
    rig = await startBox();
    const stale = await openSession(rig, rig.chain.admin, { command: (c) => ({ ...c, authVersion: 1 }) });
    expect(stale.reply.status).toBeGreaterThanOrEqual(400);
    expect(stale.reply.json.reason ?? stale.reply.json.code).toBeTruthy();
    expect(rig.rescue.openSessions()).toBe(0);
  });

  it("an admin added less than 24 hours ago, or one the box has never seen, cannot open a session; the same one can after the cooling", async () => {
    let seen: number | null = clock - RESCUE_ADMIN_COOLING_MS + 1000;
    rig = await startBox({ firstSeen: () => seen });
    const cooling = await openSession(rig);
    expect(cooling.reply.status).toBe(403);
    expect(cooling.reply.json.reason ?? cooling.reply.json.code).toBe("admin-cooling");
    expect(rig.rescue.openSessions()).toBe(0);
    seen = null;
    expect((await openSession(rig)).reply.status).toBe(403);
    seen = clock - RESCUE_ADMIN_COOLING_MS;
    const ok = await openSession(rig);
    expect(ok.reply.status).toBe(200);
    expect(rig.rescue.openSessions()).toBe(1);
  });

  it("serves the accepted history to a device of the account before any session, and to nobody else", async () => {
    rig = await startBox();
    const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } });
    const hello = rescueHelloFromBody(h.json.hello, FQDN)!;
    const exchange = { clientNonce: hello.clientNonce, boxNonce: hello.boxNonce, issuedAt: hello.issuedAt };
    const sign = (by: Cred, after: number) => {
      const sk = new Uint8Array(64);
      sk.set(by.secret.subarray(0, 32), 0);
      sk.set(by.secret.subarray(32), 32);
      const sg = hybridSign(sk, TAG_RESCUE_HISTORY, rescueHistoryBytes(rescueHelloDigest(hello), after));
      return { cred: by.id, ed: Buffer.from(sg.subarray(0, 64)).toString("hex"), mldsa: Buffer.from(sg.subarray(64)).toString("hex") };
    };
    const member = await request(rig.port, "POST", "/api/rescue/history", { body: { exchange, after: 0, sig: sign(rig.chain.member, 0) } });
    expect(member.status).toBe(200);
    expect(member.json.headVersion).toBe(rig.chain.head.body.version);
    expect(member.json.entries.length).toBe(rig.chain.head.body.version);
    const above = await request(rig.port, "POST", "/api/rescue/history", { body: { exchange, after: 1, sig: sign(rig.chain.member, 1) } });
    expect(above.json.entries.length).toBe(rig.chain.head.body.version - 1);
    // A signature for another `after`, a stranger's key and no signature are refused.
    expect((await request(rig.port, "POST", "/api/rescue/history", { body: { exchange, after: 1, sig: sign(rig.chain.member, 0) } })).status).toBe(403);
    expect((await request(rig.port, "POST", "/api/rescue/history", { body: { exchange, after: 0, sig: { ...sign(rig.chain.member, 0), cred: "ab".repeat(32) } } })).status).toBe(403);
    expect((await request(rig.port, "POST", "/api/rescue/history", { body: { exchange, after: 0 } })).status).toBe(403);
    // The same hello still opens the session afterwards (a history request spends nothing).
    const cmd = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(hello) });
    expect((await request(rig.port, "POST", "/api/rescue/session", { body: { command: cmd, exchange } })).status).toBe(200);
  });

  it("a machine in the middle is caught by the phone before it signs anything", async () => {
    rig = await startBox();
    const real = rig;
    // Another box-shaped server with ITS OWN certificate that forwards everything to the real one.
    const rogueTls = await selfSigned(FQDN);
    const rogue = tls.createServer({ cert: rogueTls.cert, key: rogueTls.key }, (s) => {
      const up = tls.connect({ host: "127.0.0.1", port: real.port, servername: FQDN, rejectUnauthorized: false });
      s.pipe(up).pipe(s);
      s.on("error", () => up.destroy());
      up.on("error", () => s.destroy());
    });
    await new Promise<void>((r) => rogue.listen(0, "127.0.0.1", () => r()));
    try {
      const rogueCertSha = leafCertSha256(rogueTls.cert)!;
      const clientNonce = nonce();
      const h = await request((rogue.address() as AddressInfo).port, "POST", "/api/rescue/hello", { body: { clientNonce } });
      expect(h.status).toBe(200);
      expect(h.seenCertSha).toBe(rogueCertSha);
      // The hello is genuine (the box signed it) but names the box's certificate, not the one on this connection.
      expect(checkRescueHello(rescueHelloFromBody(h.json.hello, FQDN)!, Buffer.from(h.json.signatureHex, "hex"), stk.publicKey, { serverDomain: FQDN, clientNonce, seenCertSha256: h.seenCertSha, now: clock })).toEqual({ ok: false, reason: "cert-mismatch" });
      // Had the phone signed anyway, the command would carry the rogue's hash and the box would refuse it.
      const hello = { ...rescueHelloFromBody(h.json.hello, FQDN)!, certSha256: rogueCertSha, issuedAt: clock };
      const cmd = commandFor(real.chain, real.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(hello) });
      const r = await request((rogue.address() as AddressInfo).port, "POST", "/api/rescue/session", { body: { command: cmd, exchange: { clientNonce, boxNonce: hello.boxNonce, issuedAt: clock } } });
      expect(r.status).toBe(403);
    } finally {
      await new Promise<void>((r) => rogue.close(() => r()));
    }
  });

  it("the token opens the backup routes and nothing else", async () => {
    rig = await startBox();
    const { token } = await openSession(rig);
    const h = auth(token);
    // Not the paired-session screens: the gate does not know this token.
    expect((await request(rig.port, "GET", "/api/screens/server-archive", { headers: h })).status).toBe(401);
    expect((await request(rig.port, "GET", "/api/screens/services", { headers: h })).status).toBe(401);
    // Not the rest of the archive surface, and no revocation or rotation delivery (those are the account history's now).
    for (const [m, p] of [
      ["POST", "/api/rescue/archive/link"],
      ["POST", "/api/rescue/archive/approve"],
      ["POST", "/api/rescue/archive/probe-link"],
      ["POST", "/api/rescue/archive/restore"],
      ["GET", "/api/rescue/archive/backups"],
      ["POST", "/api/rescue/archive/backups/run"],
      ["GET", "/api/rescue/archive/../../screens/services"],
      ["POST", "/api/rescue/revoke"],
      ["POST", "/api/rescue/admin-root-rotation"],
      ["GET", "/api/rescue/other"],
    ] as const) {
      const r = await request(rig.port, m, p, { headers: h, body: m === "POST" ? {} : undefined });
      expect([404, 401]).toContain(r.status);
    }
    // No token, a malformed one and a made-up one.
    expect((await request(rig.port, "GET", "/api/rescue/server")).status).toBe(401);
    expect((await request(rig.port, "GET", "/api/rescue/server", { headers: auth("zz") })).status).toBe(401);
    expect((await request(rig.port, "GET", "/api/rescue/server", { headers: auth("ab".repeat(32)) })).status).toBe(401);
  });

  it("a backup through the rescue route still needs a passcode", async () => {
    rig = await startBox();
    const { token } = await openSession(rig);
    const r = await request(rig.port, "POST", "/api/rescue/archive/start", { headers: auth(token), body: { archiveId: ARCHIVE_ID } });
    expect(r.status).toBe(400);
    expect(r.json.code).toBe("passcode-required");
  });

  it("a session ends after an hour, and a fifth evicts the oldest", async () => {
    rig = await startBox();
    const first = await openSession(rig);
    clock += RESCUE_SESSION_TTL_MS + 1;
    expect((await request(rig.port, "GET", "/api/rescue/server", { headers: auth(first.token) })).status).toBe(401);
    const tokens: string[] = [];
    for (let i = 0; i < 5; i++) {
      clock += 1000;
      tokens.push((await openSession(rig)).token);
    }
    expect((await request(rig.port, "GET", "/api/rescue/server", { headers: auth(tokens[0]!) })).status).toBe(401);
    expect((await request(rig.port, "GET", "/api/rescue/server", { headers: auth(tokens[4]!) })).status).toBe(200);
    expect(rig.rescue.openSessions()).toBe(4);
  });

  it("refusals never lock the owner out, and the activity log hears of them at most every ten seconds", async () => {
    rig = await startBox();
    for (let i = 0; i < 25; i++) expect((await openSession(rig, rig.chain.member)).reply.status).toBe(403);
    expect(rig.notes.filter((n) => n.kind === "server.rescue.refused")).toHaveLength(1);
    for (let i = 0; i < 25; i++) await request(rig.port, "POST", "/api/rescue/session", { body: { command: {}, exchange: {} } });
    expect(rig.notes.filter((n) => n.kind === "server.rescue.refused")).toHaveLength(1);
    expect((await openSession(rig)).reply.status).toBe(200);
    clock += 11_000;
    await request(rig.port, "POST", "/api/rescue/session", { body: { command: {}, exchange: {} } });
    expect(rig.notes.filter((n) => n.kind === "server.rescue.refused")).toHaveLength(2);
  });

  it("hello needs a well-formed nonce, never names the server, and has no cap a stranger could use", async () => {
    rig = await startBox();
    expect((await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: "short" } })).status).toBe(400);
    expect((await request(rig.port, "POST", "/api/rescue/hello", { body: Buffer.from("not json") })).status).toBe(400);
    const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } });
    expect(h.status).toBe(200);
    expect(h.json.hello.serverDomain).toBeUndefined();
    expect(h.body.toString("utf8")).not.toContain(FQDN);
    for (let i = 0; i < 400; i++) expect((await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } })).status).toBe(200);
  });

  it("a flood of hellos while the owner signs neither refuses nor drops the owner's hello", async () => {
    rig = await startBox();
    const clientNonce = nonce();
    const first = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce } });
    for (let i = 0; i < 600; i++) await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } });
    const hello = { ...rescueHelloFromBody(first.json.hello, FQDN)!, issuedAt: clock };
    const cmd = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(hello) });
    const opened = await request(rig.port, "POST", "/api/rescue/session", { body: { command: cmd, exchange: { clientNonce, boxNonce: hello.boxNonce, issuedAt: clock } } });
    expect(opened.status).toBe(200);
  });

  it("a box nonce is checked by the box's own key: a made-up one, or one for another phone nonce, is refused", async () => {
    rig = await startBox();
    const clientNonce = nonce();
    const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce } });
    const hello = rescueHelloFromBody(h.json.hello, FQDN)!;
    const forged = { ...hello, boxNonce: `${hello.boxNonce.slice(0, 12)}${"0".repeat(20)}`, issuedAt: clock };
    const later = { ...hello, boxNonce: `${(clock + 1).toString(16).padStart(12, "0")}${hello.boxNonce.slice(12)}`, issuedAt: clock };
    for (const x of [forged, later, { ...hello, clientNonce: nonce(), issuedAt: clock }]) {
      const cmd = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(x) });
      const r = await request(rig.port, "POST", "/api/rescue/session", { body: { command: cmd, exchange: { clientNonce: x.clientNonce, boxNonce: x.boxNonce, issuedAt: x.issuedAt } } });
      expect(r.status).toBe(403);
    }
    // A refused command spends nothing: the real one still opens the session.
    const real = { ...hello, issuedAt: clock };
    const cmd = commandFor(rig.chain, rig.chain.admin, "server.rescue", { helloDigest: rescueHelloDigest(real) });
    expect((await request(rig.port, "POST", "/api/rescue/session", { body: { command: cmd, exchange: { clientNonce, boxNonce: hello.boxNonce, issuedAt: clock } } })).status).toBe(200);
  });
});

describe("every copy that leaves the server is told to the admin devices", () => {
  let rig: Rig | null = null;
  afterEach(async () => {
    await rig?.close();
    rig = null;
  });

  it("a rescue session raises an alert naming the admin device and the acting phone's own nonce, and the activity log has its line", async () => {
    rig = await startBox();
    const { hello } = await openSession(rig);
    expect(rig.alerts).toEqual([{ kind: "backup-exported", serviceId: "", stage: "rescue-opened", by: `admin device ${rig.chain.admin.id.slice(0, 8)}`, ref: hello.clientNonce, at: clock }]);
    expect(rig.notes.map((n) => n.kind)).toEqual(["server.rescue.opened"]);
  });

  it("finishing the download raises a second alert, through the same route a normal backup uses", async () => {
    rig = await startBox();
    const { token } = await openSession(rig);
    await backUpAndDownload(rig.port, token);
    expect(rig.alerts.map((a) => (a as { stage: string }).stage)).toEqual(["rescue-opened", "downloaded"]);
  });
});

describe("exportNotice", () => {
  it("emits an alert each time and wakes the phones at most once a minute, with nothing in the wake", async () => {
    let t = 1_000_000;
    const alerts: unknown[] = [];
    let wakes = 0;
    const notify = exportNotice({ alert: (a) => alerts.push(a), wake: async () => void wakes++, now: () => t });
    notify({ stage: "downloaded" });
    notify({ stage: "browser-approved" });
    t += 61_000;
    notify({ stage: "downloaded" });
    expect(alerts).toHaveLength(3);
    expect(wakes).toBe(2);
    expect(JSON.stringify(alerts[0])).not.toMatch(/archive|app|notes|alice/i);
  });
  it("a failing push never loses the alert or throws", async () => {
    const alerts: unknown[] = [];
    const notify = exportNotice({ alert: (a) => alerts.push(a), wake: async () => { throw new Error("com is down"); } });
    expect(() => notify({ stage: "downloaded" })).not.toThrow();
    expect(alerts).toHaveLength(1);
  });
});

/** One `server.offline-control` command on an open session. */
async function sendControl(rig: Rig, token: string, session: { hello: RescueExchange }, action: string, target: string, by: Cred = rig.chain.admin, over: { digest?: string; command?: unknown } = {}): Promise<Reply> {
  const command = over.command ?? commandFor(rig.chain, by, "server.offline-control", { helloDigest: over.digest ?? rescueHelloDigest(session.hello), action, target });
  return request(rig.port, "POST", "/api/rescue/control", { headers: auth(token), body: { command } });
}

describe("basic offline control with .com unreachable", () => {
  let rig: Rig;
  beforeEach(async () => {
    rig = await startBox();
  });
  afterEach(async () => {
    await rig.close();
  });

  it("shows the server's status and its apps with their state", async () => {
    const { token } = await openSession(rig);
    const r = await request(rig.port, "GET", "/api/rescue/server", { headers: auth(token) });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ serverDomain: FQDN, apps: [{ serviceId: SERVICE, name: "notes", state: "running" }], status: { version: "0.3.0" } });
    expect(r.json.controls).toEqual(["app-start", "app-stop", "app-restart", "server-restart", "server-shutdown"]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("stops, starts and restarts an app, each an admin's command the box checks itself, with no receipt", async () => {
    const s = await openSession(rig);
    for (const action of ["app-stop", "app-start", "app-restart"] as const) {
      const r = await sendControl(rig, s.token, s, action, SERVICE);
      expect(r.status, action).toBe(200);
      expect(r.json).toEqual({ ok: true, action });
    }
    expect(rig.controls).toEqual([`app-stop ${SERVICE}`, `app-start ${SERVICE}`, `app-restart ${SERVICE}`]);
    expect(rig.notes.map((n) => n.kind)).toEqual(expect.arrayContaining(["server.offline.app-stopped", "server.offline.app-started", "server.offline.app-restarted"]));
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("restarts and shuts down the server after the reply has gone out", async () => {
    const s = await openSession(rig);
    const r = await sendControl(rig, s.token, s, "server-restart", FQDN);
    expect(r.status).toBe(202);
    expect(rig.controls).toEqual([]);
    await new Promise((res) => setTimeout(res, 650));
    expect(rig.controls).toEqual(["power restart"]);
    const off = await sendControl(rig, s.token, s, "server-shutdown", FQDN);
    expect(off.status).toBe(202);
    await new Promise((res) => setTimeout(res, 650));
    expect(rig.controls).toEqual(["power restart", "power off"]);
    expect(rig.notes.map((n) => n.kind)).toEqual(expect.arrayContaining(["server.offline.restart", "server.offline.shutdown"]));
  });

  it("the session token alone does nothing: a command from a credential that is not an admin is refused", async () => {
    const s = await openSession(rig);
    const r = await sendControl(rig, s.token, s, "app-stop", SERVICE, rig.chain.member);
    expect(r.status).toBe(403);
    expect(r.json.code).toBe("offline-order-refused");
    expect(rig.controls).toEqual([]);
  });

  it("refuses a replay, another server, another session and a malformed command", async () => {
    const a = await openSession(rig);
    const cmd = commandFor(rig.chain, rig.chain.admin, "server.offline-control", { helloDigest: rescueHelloDigest(a.hello), action: "app-stop", target: SERVICE });
    expect((await sendControl(rig, a.token, a, "", "", rig.chain.admin, { command: cmd })).status).toBe(200);
    expect((await sendControl(rig, a.token, a, "", "", rig.chain.admin, { command: cmd })).status).toBe(403);
    expect((await sendControl(rig, a.token, a, "server-restart", "home2.alice.flagship.services")).status).toBe(409);
    const b = await openSession(rig);
    // A command bound to session a's hello is refused on session b's token.
    const elsewhere = await sendControl(rig, b.token, a, "app-stop", SERVICE);
    expect(elsewhere.status).toBe(403);
    expect(elsewhere.json.error).toContain("another session");
    const bad = await request(rig.port, "POST", "/api/rescue/control", { headers: auth(a.token), body: { command: { ...cmd, op: "server.power" } } });
    expect(bad.status).toBe(400);
    const unknown = await sendControl(rig, a.token, a, "app-delete", SERVICE);
    expect(unknown.status).toBe(400);
    await new Promise((res) => setTimeout(res, 650));
    expect(rig.controls).toEqual([`app-stop ${SERVICE}`]);
  });

  it("needs an open session: no token, a made-up token and an expired session get nothing", async () => {
    const s = await openSession(rig);
    const command = commandFor(rig.chain, rig.chain.admin, "server.offline-control", { helloDigest: rescueHelloDigest(s.hello), action: "app-stop", target: SERVICE });
    expect((await request(rig.port, "POST", "/api/rescue/control", { body: { command } })).status).toBe(401);
    expect((await request(rig.port, "POST", "/api/rescue/control", { headers: auth("ab".repeat(32)), body: { command } })).status).toBe(401);
    expect((await request(rig.port, "GET", "/api/rescue/server", {})).status).toBe(401);
    clock += RESCUE_SESSION_TTL_MS + 1;
    const late = commandFor(rig.chain, rig.chain.admin, "server.offline-control", { helloDigest: rescueHelloDigest(s.hello), action: "app-stop", target: SERVICE });
    expect((await request(rig.port, "POST", "/api/rescue/control", { headers: auth(s.token), body: { command: late } })).status).toBe(401);
    expect(rig.controls).toEqual([]);
  });

  it("an app that isn't on this server is not found, and nothing runs", async () => {
    const s = await openSession(rig);
    const r = await sendControl(rig, s.token, s, "app-stop", "alice--ghost");
    expect(r.status).toBe(404);
    expect(r.json.code).toBe("no-such-app");
    expect(rig.controls).toEqual([]);
  });
});

describe("the box's hello under keyd and post-quantum", () => {
  it("keyd's box policy signs the rescue hello (a keyd box could not answer before)", () => {
    expect(BOX_SIGN_PURPOSES.has("flagship/rescue-hello/v1")).toBe(true);
    const h: RescueExchange = { serverDomain: "home.alice.flagship.services", clientNonce: "11".repeat(16), boxNonce: "22".repeat(16), certSha256: "ab".repeat(32), issuedAt: 1 };
    const pub = Buffer.from(deriveSTK(deriveSWK(UMK, h.serverDomain)).publicKey).toString("hex");
    expect(checkSign(rescueHelloCanonicalBytes(h), pub)).toBe("flagship/rescue-hello/v1");
  });

  it("carries the STK's hybrid signature when the box holds an ML-DSA key, and none otherwise", async () => {
    const rig = await startBox({ hybridHello: true });
    try {
      const h = await request(rig.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } });
      expect(h.status).toBe(200);
      expect(h.json.pqSignature.suite).toBe("hybrid-ed25519-mldsa65/v1");
    } finally {
      await rig.close();
    }
    const plain = await startBox();
    try {
      const h = await request(plain.port, "POST", "/api/rescue/hello", { body: { clientNonce: nonce() } });
      expect(h.json.pqSignature).toBeUndefined();
    } finally {
      await plain.close();
    }
  });
});
