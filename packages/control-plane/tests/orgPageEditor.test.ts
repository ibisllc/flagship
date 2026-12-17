import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ORG_PAGE_REF,
  OrgAuthorityError,
  authorizeOrgOrder,
  canonicalOrgPageContent,
  canonicalOrgSeatGrant,
  canonicalOrgSeatRevoke,
  canonicalPqKeyBinding,
  hybridSigKeygen,
  hybridSign,
  orgSeatRolesHash,
  orgSeatSubject,
  signOrgApproval,
  verifyOrgPageContent,
  type OrgPageContent,
  type OrgSeatGrantBundle,
  type OrgSeatRevokeBundle,
  type OrgSeatRole,
  type PqKeyBindingStatement,
  type PqKeyBindingWire,
} from "@flagship/protocol";
import { InMemoryOrgStorage, InMemoryStorage } from "@flagship/storage";
import { handleOrgAuthorityAppend, handleOrgCreate, loadOrg, type OrgDeps } from "../src/orgs.js";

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
const HOUR = 3_600_000;
const NOW = chain.entries[1].record.issuedAt + HOUR;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const admin = (name: string) => {
  const k = V.keys[name];
  return { seatId: k.seatId as string, keyId: k.keyId as string, secret: Uint8Array.from(Buffer.from(k.edSeedHex + k.mldsaSeedHex, "hex")) };
};
const A = admin("A founder");
const B = admin("B admin");

const approve = (k: { seatId: string; keyId: string; secret: Uint8Array }, order: Uint8Array, at = NOW) =>
  signOrgApproval({ orgId: ORG, oarVersion: 1, order, seatId: k.seatId, adminKeyId: k.keyId, issuedAt: at, notAfter: at + DAY }, k.secret);

/** A seat's admin or member key with its binding, deterministic from one byte. */
function seatKey(seatId: string, seed: number, role: "org-seat-admin" | "org-seat-member") {
  const { publicKey, secretKey } = hybridSigKeygen(new Uint8Array(32).fill(seed), new Uint8Array(32).fill(seed + 1));
  const probe = V.keys["B admin"].binding as PqKeyBindingWire;
  const st: PqKeyBindingStatement = {
    role,
    subjectId: orgSeatSubject(ORG, seatId),
    ed25519PubHex: hex(publicKey.slice(0, 32)),
    mldsaPubHex: hex(publicKey.slice(32)),
    issuedAt: probe.issuedAt,
  } as PqKeyBindingStatement;
  const binding = { v: 1, ...st, signature: hex(hybridSign(secretKey, "flagship/pq-key-binding/v1", canonicalPqKeyBinding(st), { deterministic: true })) } as PqKeyBindingWire;
  return { seatId, secret: secretKey, binding };
}

const EDITOR_SEAT = "7a".repeat(16);
const member = seatKey(EDITOR_SEAT, 0x41, "org-seat-member");
const editor = seatKey(EDITOR_SEAT, 0x43, "org-seat-admin");

async function org(roles: OrgSeatRole[], expiresAt: number) {
  const store = new InMemoryOrgStorage();
  const d: OrgDeps = { orgs: store, usernames: new InMemoryStorage().usernames, now: () => NOW };
  expect((await handleOrgCreate(d, { name: "acme", entry: chain.entries[0] })).status).toBe(200);
  expect((await handleOrgAuthorityAppend(d, ORG, { entry: chain.entries[1] })).status).toBe(200);
  const view = (await loadOrg(d, ORG, NOW))!;
  const { verifyPqKeyBinding, pqKeyBindingFromWire } = await import("@flagship/protocol");
  const idOf = (w: PqKeyBindingWire, role: "org-seat-admin" | "org-seat-member") => {
    const wire = pqKeyBindingFromWire(w);
    return verifyPqKeyBinding(wire, { role, subjectId: orgSeatSubject(ORG, EDITOR_SEAT), ed25519PubHex: wire.ed25519PubHex, now: NOW }).keyIdHex;
  };
  const grant = {
    orgId: ORG, seatId: EDITOR_SEAT, labelSha256: "11".repeat(32), memberKeyId: idOf(member.binding, "org-seat-member"),
    adminKeyId: idOf(editor.binding, "org-seat-admin"), rolesHash: orgSeatRolesHash(roles), oarVersion: 1, issuedAt: NOW, expiresAt,
  };
  const order = canonicalOrgSeatGrant(grant);
  const bundle: OrgSeatGrantBundle = { grant, roles, memberBinding: member.binding, adminBinding: editor.binding, approvals: [approve(A, order), approve(B, order)] };
  await store.putObject(ORG, { kind: "grant", key: EDITOR_SEAT, bodyJson: JSON.stringify(bundle), issuedAt: NOW, storedAt: NOW });
  const fresh = (await loadOrg({ ...d }, ORG, NOW))!;
  expect(view.org.name).toBe("acme");
  return { d, store, view: fresh, editorKey: { seatId: EDITOR_SEAT, keyId: grant.adminKeyId, secret: editor.secret } };
}

const content = (version: number): OrgPageContent => ({ orgId: ORG, version, contentSha256: "cd".repeat(32), oarVersion: 1, issuedAt: NOW });
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    return e instanceof OrgAuthorityError ? e.code : `other: ${String(e)}`;
  }
};

describe("the page editor seat", () => {
  const roles: OrgSeatRole[] = [{ role: "service-admin", apps: [ORG_PAGE_REF] }];

  it("signs page content alone, and authorizes nothing else", async () => {
    const o = await org(roles, NOW + 8 * HOUR);
    const c = content(1);
    const signed = [approve(o.editorKey, canonicalOrgPageContent(c))];
    expect(verifyOrgPageContent(o.view.state, o.view.book, c, signed, NOW).editorSeat).toBe(EDITOR_SEAT);
    const order = canonicalOrgPageContent(c);
    for (const action of [
      { kind: "operate" as const, server: "home" },
      { kind: "app-admin" as const, server: "home", serviceRef: "acme--wiki" },
      { kind: "add-server" as const },
      { kind: "seat-revoke" as const },
    ]) {
      expect(code(() => authorizeOrgOrder({ state: o.view.state, book: o.view.book, action, order, approvals: signed, now: NOW }))).not.toBe("ok");
    }
  });

  it("is refused for a seat that admins another app", async () => {
    const o = await org([{ role: "service-admin", apps: ["acme--wiki"] }], NOW + 8 * HOUR);
    const c = content(1);
    expect(code(() => verifyOrgPageContent(o.view.state, o.view.book, c, [approve(o.editorKey, canonicalOrgPageContent(c))], NOW))).toBe("scope");
  });

  it("stops at the grant's end, the same day it was made", async () => {
    const o = await org(roles, NOW + 8 * HOUR);
    const c = content(1);
    const signed = [approve(o.editorKey, canonicalOrgPageContent(c))];
    expect(code(() => verifyOrgPageContent(o.view.state, o.view.book, c, signed, NOW + 8 * HOUR))).toBe("scope");
  });

  it("stops counting on removal, and an admin adopts the content under the next version", async () => {
    const o = await org(roles, NOW + 8 * HOUR);
    const c = content(1);
    const signed = [approve(o.editorKey, canonicalOrgPageContent(c))];
    const revoke = { orgId: ORG, seatId: EDITOR_SEAT, reason: "removed" as const, oarVersion: 1, issuedAt: NOW + 1 };
    const bundle: OrgSeatRevokeBundle = { revoke, approvals: [approve(A, canonicalOrgSeatRevoke(revoke), NOW + 1)] };
    await o.store.putObject(ORG, { kind: "revoke", key: EDITOR_SEAT, bodyJson: JSON.stringify(bundle), issuedAt: NOW + 1, storedAt: NOW + 1 });
    const after = (await loadOrg({ ...o.d }, ORG, NOW + 2))!;
    expect(after.book.revoked.has(EDITOR_SEAT)).toBe(true);
    expect(code(() => verifyOrgPageContent(after.state, after.book, c, signed, NOW + 2))).toBe("unknown-signer");
    const adopted = content(2);
    expect(verifyOrgPageContent(after.state, after.book, adopted, [approve(A, canonicalOrgPageContent(adopted), NOW + 2)], NOW + 2).editorSeat).toBeNull();
  });
});
