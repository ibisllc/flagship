// Enrolment v3 R2 flow rules beyond the shared vectors (pq-suites.md §34.4-§34.5): the approver's order (a result only
// after a good proof, once, with a fresh receipt), and a chain longer than an enrol-result carries (the new device
// fetches the prefix and verifies to the same head).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { signAuthStateBody, sortHopSigs, stateHash, type AuthHop } from "../src/authState.js";
import {
  ENROL_MAX_HOPS,
  EnrolError,
  acceptEnrolResult,
  enrolChallenge,
  enrolProve,
  enrolResult,
  enrolResultMissingPrefix,
  verifyEnrolProof,
} from "../src/enrolmentV3.js";
import { hexToBytes } from "../src/webEnvelope.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/enrolment-v3/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const NOW = V.now as number;
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof EnrolError) return e.code;
    throw e;
  }
};
function cred(name: string) {
  const f = CV.fixtures.credentials[name];
  return {
    record: f.record, credId: f.credId as string, recordHash: f.recordHash as string,
    secrets: {
      edSeed: hexToBytes(f.edSeed), mldsaSeed: hexToBytes(f.mldsaXi), kemUnlockSeed: hexToBytes(f.kemUnlockSeed),
      ...(f.record.kemBackupPub ? { kemBackupSeed: hexToBytes(f.kemBackupSeed) } : {}),
    },
  };
}
const admin = cred("admin-phone");
const member = cred("member-phone");
const g1 = V.fixtures.hops.g1 as AuthHop;
const receiptFor = (hop: AuthHop) => ({ v: 1, accountId: V.fixtures.accountId, version: hop.body.version, stateHash: stateHash(hop.body), pending: "none", issuedAt: NOW - 1000, sig: { role: "head-receipt", key: V.fixtures.receiptKeyId, ed: "00", mldsa: "00" } });
const verifyReceipt = (r: any) => ({ accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending, issuedAt: r.issuedAt, firstVerifiedAt: NOW, elapsedSinceVerifyMs: 0, verifiedThisBoot: true });
const T = V.fixtures.transcript as string;

function hop(prev: AuthHop, credentials: AuthHop["body"]["credentials"], records: AuthHop["records"], issuedAt: number): AuthHop {
  const body = { ...structuredClone(prev.body), version: prev.body.version + 1, prevHash: stateHash(prev.body), transition: "change" as const, issuedAt, credentials };
  const seeds = new Uint8Array([...admin.secrets.edSeed, ...admin.secrets.mldsaSeed]);
  return { body, sigs: sortHopSigs([signAuthStateBody(body, "credential", seeds, { cred: admin.credId, deterministic: true })]), records };
}
function addMember(prev: AuthHop, issuedAt: number): AuthHop {
  const person = g1.body.people.find((p) => p.level === "member")!.id;
  const entry = { id: member.credId, kind: "phone" as const, recordHash: member.recordHash, custody: member.record.custody, permissions: ["use:apps"], person };
  return hop(prev, [...prev.body.credentials, entry].sort((a, b) => (a.id < b.id ? -1 : 1)), [member.record], issuedAt);
}
function proven() {
  const ch = enrolChallenge(V.fixtures.accountId, member.record);
  const p = enrolProve(member.secrets, member, ch.message, T);
  return { ch, p };
}
const SECRETS = { "visitor-root": new Uint8Array(32).fill(7) };

describe("enrolment v3 flow (R2)", () => {
  it("sends a result only after a good proof, once, and only with a fresh receipt", () => {
    const h2 = addMember(g1, NOW - 60_000);
    const base = { hops: [g1, h2], approver: { credId: admin.credId, secrets: admin.secrets }, credId: member.credId, record: member.record, secrets: SECRETS, receipt: receiptFor(h2), channel: T };
    const { ch, p } = proven();
    expect(code(() => enrolResult({ ...base, challenge: ch.secret, freshness: "fresh" }))).toBe("enrol-mismatch");
    expect(verifyEnrolProof(member.record, ch.secret, T, p)).toBe("ok");
    expect(code(() => enrolResult({ ...base, challenge: ch.secret, freshness: "auth-state-stale" }))).toBe("auth-state-stale");
    const r = enrolResult({ ...base, challenge: ch.secret, freshness: "fresh" });
    expect(code(() => enrolResult({ ...base, challenge: ch.secret, freshness: "fresh" }))).toBe("replayed");
    const a = acceptEnrolResult({ message: r, credId: member.credId, recordHash: member.recordHash, requested: ["use:apps"], channel: T, kemBackupSeed: member.secrets.kemBackupSeed, now: NOW, verifyReceipt });
    expect(Buffer.from(a.secrets["visitor-root"]!).toString("hex")).toBe("07".repeat(32));
  });

  it("a failed proof spends the challenge: no result, and a second proof is replayed", () => {
    const { ch, p } = proven();
    expect(verifyEnrolProof(member.record, ch.secret, "00".repeat(32), p)).toBe("pop-bad-signature");
    expect(verifyEnrolProof(member.record, ch.secret, T, p)).toBe("replayed");
    expect(ch.secret.ssU.every((b) => b === 0)).toBe(true);
  });

  it(`a chain longer than ${ENROL_MAX_HOPS} entries: the new device fetches the prefix and verifies to the same head`, () => {
    const chain: AuthHop[] = [g1];
    // Toggling the admin's label-free entry back and forth: each change hop re-states the same credentials.
    for (let i = 0; i < ENROL_MAX_HOPS; i++) chain.push(hop(chain[chain.length - 1]!, chain[chain.length - 1]!.body.credentials, [], NOW - 3_600_000 + i));
    const last = addMember(chain[chain.length - 1]!, NOW - 60_000);
    chain.push(last);
    const { ch, p } = proven();
    expect(verifyEnrolProof(member.record, ch.secret, T, p)).toBe("ok");
    const r = enrolResult({ hops: chain, challenge: ch.secret, approver: { credId: admin.credId, secrets: admin.secrets }, credId: member.credId, record: member.record, secrets: SECRETS, receipt: receiptFor(last), freshness: "fresh", channel: T });
    expect(r.hops.length).toBe(ENROL_MAX_HOPS);
    const missing = enrolResultMissingPrefix(r)!;
    expect(missing).toEqual({ fromVersion: 1, toVersion: chain.length - ENROL_MAX_HOPS });
    const args = { message: r, credId: member.credId, recordHash: member.recordHash, requested: ["use:apps"], channel: T, kemBackupSeed: member.secrets.kemBackupSeed, now: NOW, verifyReceipt };
    expect(code(() => acceptEnrolResult(args))).toBe("auth-state-unknown");
    const prefix = chain.slice(0, missing.toVersion);
    expect(acceptEnrolResult({ ...args, prefix }).state.body.version).toBe(chain.length);
    expect(code(() => acceptEnrolResult({ ...args, prefix: prefix.slice(1) }))).not.toBe("ok");
  }, 120_000);
});
