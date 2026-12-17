/**
 * The helpdesk Worker in memory, against `.com`'s real handlers on a SQLite D1: an org made from the org-authority
 * vectors, its page published with its admin's signatures, two enrolled desk phones. Used by the tests and by
 * dev/local.ts.
 */
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { handleOrgAuthorityAppend, handleOrgCreate, handleOrgPageContentPut, handleOrgPagePut, type OrgDeps } from "@flagship/control-plane";
import { orgTextsKey } from "@flagship/control-plane";
import {
  canonicalDeskQueueAction,
  canonicalDeskShift,
  canonicalOrgPage,
  canonicalOrgPageContent,
  hybridSealKeygen,
  orgPageBodyBytes,
  orgPageContentSha256,
  signOrgApproval,
  type DeskQueueActionName,
  type OrgPageBody,
  type OrgPageSettings,
} from "@flagship/protocol";
import { D1Storage, D1MeterStorage } from "@flagship/storage";
import { deskAuthority } from "../../com/src/deskAuthority.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import type { Env, Namespace } from "../src/env.js";
import worker, { DeskLimit, DeskQueue } from "../src/index.js";

export const V = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/org-authority/vectors.json", import.meta.url), "utf8"));
const resolveRefs = (v: unknown): any => {
  if (Array.isArray(v)) return v.map(resolveRefs);
  if (!v || typeof v !== "object") return v;
  const o = v as Record<string, unknown>;
  if (typeof o.$key === "string") return V.keys[o.$key].binding;
  if (typeof o.$approval === "number") return V.approvals[o.$approval];
  return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, resolveRefs(x)]));
};
const chain = resolveRefs(V.chains[0]);
export const ORG = V.orgId as string;
export const COMPANY = "acme";
export const INBOX = hybridSealKeygen(new Uint8Array(32).fill(9));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export const SETTINGS: OrgPageSettings = {
  displayName: "Acme Assurance",
  inboxPubHex: hex(INBOX.publicKey),
  hours: null,
  maxQueue: 50,
  maxWaitMin: 60,
  smsDailyMax: 200,
  powBits: 12,
};

export const BODY: OrgPageBody = {
  v: 1,
  bio: "Motor and home insurance in Douala.",
  theme: "classic",
  layout: "slideshow",
  deck: [{ id: "cover", layout: "cover", title: "Insurance that answers", body: "Talk to a person in Douala." }],
};

export class MapStorage {
  data = new Map<string, unknown>();
  alarmAt: number | null = null;
  async list<T>() {
    return new Map([...this.data].map(([k, v]) => [k, structuredClone(v) as T]));
  }
  async get<T>(k: string) {
    return structuredClone(this.data.get(k)) as T | undefined;
  }
  async put<T>(k: string, v: T) {
    this.data.set(k, structuredClone(v));
  }
  async delete(k: string) {
    return this.data.delete(k);
  }
  async setAlarm(at: number) {
    this.alarmAt = at;
  }
  async deleteAll() {
    this.data.clear();
  }
}

function namespace<T extends { fetch(r: Request): Promise<Response> }>(make: (s: MapStorage) => T) {
  const objects = new Map<string, { object: T; storage: MapStorage }>();
  const at = (name: string) => {
    let o = objects.get(name);
    if (!o) {
      const storage = new MapStorage();
      objects.set(name, (o = { storage, object: make(storage) }));
    }
    return o;
  };
  const ns: Namespace = { idFromName: (n) => n, get: (id: never) => at(id as string).object };
  return { ns, objects, at };
}

export function adminKey(name: string) {
  const k = V.keys[name];
  return { seatId: k.seatId as string, keyId: k.keyId as string, secret: Uint8Array.from(Buffer.from(k.edSeedHex + k.mldsaSeedHex, "hex")) };
}

export interface WorldOptions {
  clock: () => number;
  settings?: Partial<OrgPageSettings>;
  /** null: publish the index only. */
  body?: OrgPageBody | null;
  noProvider?: boolean;
  /** Publish nothing: a company with no page yet. */
  unpublished?: boolean;
  /** Texts the company has paid for (100 unless a test says otherwise). */
  texts?: number;
}

export async function makeWorld(opts: WorldOptions) {
  const clock = opts.clock;
  const comDb = createSqliteD1();
  const storage = new D1Storage(comDb);
  const k = orgTextsKey(ORG);
  await new D1MeterStorage(comDb).add(k.account, k.bought, k.period, opts.texts ?? 100, 0);
  const orgs = storage.orgs;
  const orgDeps: OrgDeps = { orgs, usernames: storage.usernames, now: clock };
  const must = async (r: Promise<{ status: number; body: unknown }>) => {
    const x = await r;
    if (x.status !== 200) throw new Error(`${x.status} ${JSON.stringify(x.body)}`);
  };
  // Creating an org takes a fresh record, and the vectors' are dated: these two calls run at their time.
  const then = { ...orgDeps, now: () => chain.entries[1].record.issuedAt + 3_600_000 };
  await must(handleOrgCreate(then, { name: COMPANY, entry: chain.entries[0] }));
  await must(handleOrgAuthorityAppend(then, ORG, { entry: chain.entries[1] }));

  const admin = adminKey("A founder");
  const approve = (order: Uint8Array, by = admin) =>
    signOrgApproval({ orgId: ORG, oarVersion: 1, order, seatId: by.seatId, adminKeyId: by.keyId, issuedAt: clock(), notAfter: clock() + 86_400_000 }, by.secret);
  const publish = (version = 1, settings: Partial<OrgPageSettings> = {}, by = admin) => {
    const page = { orgId: ORG, account: COMPANY, version, settings: { ...SETTINGS, ...settings }, oarVersion: 1, issuedAt: clock() };
    return handleOrgPagePut(orgDeps, ORG, { page, approvals: [approve(canonicalOrgPage(page), by)] });
  };
  const publishContent = (body: OrgPageBody, version = 1, by = admin) => {
    const record = { orgId: ORG, version, contentSha256: orgPageContentSha256(orgPageBodyBytes(body)), oarVersion: 1, issuedAt: clock() };
    return handleOrgPageContentPut(orgDeps, ORG, { record, body, approvals: [approve(canonicalOrgPageContent(record), by)] });
  };
  if (!opts.unpublished) {
    await must(publish(1, opts.settings));
    if (opts.body !== null) await must(publishContent(opts.body ?? BODY));
  }

  const phones = [1, 2].map((n) => ({ desk: String(n).repeat(16), repId: String(n).repeat(32), seed: new Uint8Array(32).fill(n), counter: 0 }));
  for (const p of phones) {
    const record = { orgId: ORG, account: COMPANY, desk: p.desk, repId: p.repId, deskPub: hex(ed25519.getPublicKey(p.seed)), name: `Rep ${p.desk[0]}`, expiresAt: clock() + 1e10 };
    await orgs.putObject(ORG, { kind: "desk", key: p.desk, bodyJson: JSON.stringify({ record, approvals: [] }), issuedAt: clock(), storedAt: clock() });
  }

  const db = createSqliteD1(undefined, () => false);
  db.raw.exec(readFileSync(new URL("../migrations/0001_desk.sql", import.meta.url), "utf8"));

  const sent: { to: string; text: string }[] = [];
  const sms = { accept: true, throws: false };
  const env = {
    DB: db,
    COM: { fetch: (r: Request) => deskAuthority.fetch(r, { DB: comDb }) },
    SERVICES_APEX: "flagship.services",
    SMS_HASH_KEY: "hash-key",
    SMS_NUMBER_KEY: "number-key",
    ...(opts.noProvider ? {} : {
      SMS: {
        send: async (m: { to: string; text: string }) => {
          if (sms.throws) throw new Error(`cannot reach ${m.to}`);
          if (sms.accept) sent.push(m);
          return { accepted: sms.accept };
        },
      },
    }),
  } as unknown as Env;
  const queues = namespace((s) => new DeskQueue({ storage: s }, env, clock));
  const limits = namespace((s) => new DeskLimit({ storage: s }, undefined, clock));
  env.QUEUE = queues.ns;
  env.LIMITS = limits.ns;

  const post = async (op: string, body: unknown = {}, ip = "10.0.0.1", company = COMPANY) => {
    const r = await worker.fetch(new Request(`https://voi.ci/api/desk/${company}/${op}`, { method: "POST", body: JSON.stringify(body), headers: { "cf-connecting-ip": ip } }), env);
    return { status: r.status, body: (await r.json()) as Record<string, any> };
  };
  type Phone = (typeof phones)[number];
  const sign = (seed: Uint8Array, m: Uint8Array) => hex(ed25519.sign(m, seed));
  const shift = (p: Phone, dir: "in" | "out", counter = ++p.counter) => {
    const s = { orgId: ORG, repId: p.repId, desk: p.desk, dir, counter, at: clock() };
    return post("shift", { ...s, signature: sign(p.seed, canonicalDeskShift(s)) });
  };
  const act = (p: Phone, action: DeskQueueActionName = "poll", callId = "", extra: Record<string, unknown> = {}) => {
    const a = { account: COMPANY, desk: p.desk, action, callId, issuedAt: clock() };
    return post("desk", { ...a, ...extra, signature: sign(p.seed, canonicalDeskQueueAction(a)) });
  };
  return { env, comDb, db, orgs, orgDeps, publish, publishContent, approve, sign, post, phones, shift, act, sent, sms, queues, limits };
}
