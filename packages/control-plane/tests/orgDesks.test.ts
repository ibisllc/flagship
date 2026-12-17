import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  canonicalDeskDevice,
  canonicalDeskDeviceRevocation,
  signOrgApproval,
  type DeskDeviceRecord,
  type DeskDeviceRevocation,
} from "@flagship/protocol";
import { InMemoryOrgStorage, InMemoryStorage } from "@flagship/storage";
import { handleOrgAuthorityAppend, handleOrgCreate, type OrgDeps } from "../src/orgs.js";
import { handleOrgDeskList, handleOrgDeskPut, handleOrgDeskRevoke, liveDeskDevice } from "../src/orgDesks.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/org-authority/vectors.json"), "utf8"));
const resolveRefs = (v: unknown): any => {
  if (Array.isArray(v)) return v.map(resolveRefs);
  if (!v || typeof v !== "object") return v;
  const o = v as Record<string, unknown>;
  if (typeof o.$key === "string") return V.keys[o.$key].binding;
  if (typeof o.$approval === "number") return V.approvals[o.$approval];
  return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, resolveRefs(x)]));
};
const chain = resolveRefs(V.chains[0]);
const ORG = V.orgId as string;
const DAY = 86_400_000;
const NOW = chain.entries[1].record.issuedAt + 3_600_000;
const key = (name: string) => {
  const k = V.keys[name];
  return { seatId: k.seatId as string, keyId: k.keyId as string, secret: Uint8Array.from(Buffer.from(k.edSeedHex + k.mldsaSeedHex, "hex")) };
};
const A = key("A founder");
const OUTSIDER = key("X outsider");

const approve = (k: typeof A, order: Uint8Array, at = NOW) =>
  signOrgApproval({ orgId: ORG, oarVersion: 1, order, seatId: k.seatId, adminKeyId: k.keyId, issuedAt: at, notAfter: at + DAY }, k.secret);

const record = (over: Partial<DeskDeviceRecord> = {}): DeskDeviceRecord => ({
  orgId: ORG,
  account: "acme",
  desk: "00112233445566ff",
  repId: "1b".repeat(16),
  deskPub: "2c".repeat(32),
  kemPub: "3d".repeat(1216),
  name: "Ada",
  queues: ["general"],
  oarVersion: 1,
  issuedAt: NOW,
  expiresAt: NOW + 30 * DAY,
  ...over,
});
const put = (d: OrgDeps, r: DeskDeviceRecord, by = A) => handleOrgDeskPut(d, ORG, { record: r, approvals: [approve(by, canonicalDeskDevice(r))] });
const revocation: DeskDeviceRevocation = { orgId: ORG, desk: "00112233445566ff", oarVersion: 1, issuedAt: NOW + 1 };
const revoke = (d: OrgDeps, by = A, desk = revocation.desk) =>
  handleOrgDeskRevoke(d, ORG, desk, { revocation, approvals: [approve(by, canonicalDeskDeviceRevocation(revocation), NOW + 1)] });
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

async function org() {
  const orgs = new InMemoryOrgStorage();
  const d: OrgDeps = { orgs, usernames: new InMemoryStorage().usernames, now: () => NOW + 2 };
  expect((await handleOrgCreate(d, { name: "acme", entry: chain.entries[0] })).status).toBe(200);
  await d.orgs.setEnterpriseUntil(chain.entries[0].record.orgId, Number.MAX_SAFE_INTEGER, 0);
  expect((await handleOrgAuthorityAppend(d, ORG, { entry: chain.entries[1] })).status).toBe(200);
  return d;
}

describe("desk devices on .com", () => {
  it("one org admin enrolls a phone; it is live by its label and by its key", async () => {
    const d = await org();
    expect((await put(d, record())).status).toBe(200);
    expect((await liveDeskDevice(d.orgs, "acme", { desk: record().desk }, NOW))?.deskPub).toBe(record().deskPub);
    expect((await liveDeskDevice(d.orgs, "acme", { deskPub: record().deskPub }, NOW))?.desk).toBe(record().desk);
    expect(await liveDeskDevice(d.orgs, "acme", { desk: record().desk }, record().expiresAt)).toBeNull();
    expect(await liveDeskDevice(d.orgs, "other", { desk: record().desk }, NOW)).toBeNull();
    expect(((await handleOrgDeskList(d, ORG)).body as { desks: unknown[] }).desks).toHaveLength(1);
  });

  it("refuses a non-admin, an altered record and another org's name", async () => {
    const d = await org();
    expect((await put(d, record(), OUTSIDER)).status).toBe(403);
    const signed = approve(A, canonicalDeskDevice(record()));
    expect((await handleOrgDeskPut(d, ORG, { record: record({ name: "Eve" }), approvals: [signed] })).status).toBe(403);
    expect((await put(d, record({ account: "other" }))).status).toBe(400);
    expect((await put(d, record({ issuedAt: NOW - 1, expiresAt: NOW + 1 }))).status).toBe(400);
  });

  it("an update keeps the phone's key; another phone cannot take the label or a second record", async () => {
    const d = await org();
    await put(d, record());
    expect((await put(d, record({ queues: ["billing", "general"], issuedAt: NOW + 1 }))).status).toBe(200);
    expect((await put(d, record())).status).toBe(409);
    expect((await put(d, record({ deskPub: "aa".repeat(32), issuedAt: NOW + 2 }))).status).toBe(409);
    expect((await put(d, record({ desk: "ff".repeat(8) }))).status).toBe(409);
  });

  it("removal ends it for good", async () => {
    const d = await org();
    await put(d, record());
    expect(code(await revoke(d, OUTSIDER))).toMatch(/^org-/);
    expect((await revoke(d, A, "ff".repeat(8))).status).toBe(400);
    expect((await revoke(d)).status).toBe(200);
    expect((await revoke(d)).status).toBe(200);
    expect(await liveDeskDevice(d.orgs, "acme", { deskPub: record().deskPub }, NOW)).toBeNull();
    expect((await put(d, record({ issuedAt: NOW + 2 }))).status).toBe(409);
  });
});
