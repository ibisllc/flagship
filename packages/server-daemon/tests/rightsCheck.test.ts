// The box's signed feature rights (rightsCheck.ts, 0.5 runbook §11 B4): only its own document, never rolled back,
// unknown after expiry (no downgrade on an outage), a policy change seen at the next refresh.
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { SEED_RIGHTS_POLICY, rightsPolicyDigest, signFeatureRights, type FeatureRightsBody } from "@flagship/protocol";
import { RightsCheck, limitLeavesRoom } from "../src/rightsCheck.js";

const K = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const ca = { edSeed: Uint8Array.from(Buffer.from(K.caEd25519SeedHex, "hex")), mldsaSeed: Uint8Array.from(Buffer.from(K.caMldsaSeedHex, "hex")), caPq: K.caPq };
const T0 = 1_800_000_000_000;
const HOUR = 3_600_000;
const BOX = "s:home.alice.flagship.services";

const body = (o: Partial<FeatureRightsBody> = {}): FeatureRightsBody => ({
  subjectKind: "account",
  subjectId: "alice",
  incarnation: 7,
  keyEpoch: 1,
  audience: BOX,
  plan: "free",
  policyRevision: 1,
  policyDigest: rightsPolicyDigest(SEED_RIGHTS_POLICY),
  paidThrough: 0,
  graceUntil: 0,
  issuedAt: T0,
  expiresAt: T0 + 26 * HOUR,
  rights: { ...(SEED_RIGHTS_POLICY.plans.free as Record<string, number | string | boolean>) },
  ...o,
});

function box(now: { t: number }, served: { doc: unknown }) {
  const dir = mkdtempSync(join(tmpdir(), "rights-"));
  const make = () =>
    new RightsCheck({
      path: join(dir, "feature-rights.json"),
      subjectKind: "account",
      subjectId: "alice",
      audience: BOX,
      chain: () => ({ authorizedCaKeys: () => [K.caEd25519PubHex] }),
      holderBindings: () => [K.holderBinding],
      fetchRights: async () => served.doc,
      pinnedMandateHash: "cd".repeat(32),
      caLeasePqPin: K.pin,
      now: () => now.t,
      log: () => {},
    });
  return { make };
}

describe("RightsCheck", () => {
  it("holds its own signed rights; another box's copy or a changed one grants nothing", async () => {
    const now = { t: T0 + HOUR };
    const served = { doc: signFeatureRights(body({ audience: "s:cabin.alice.flagship.services" }), ca) as unknown };
    const b = box(now, served).make();
    expect(await b.refresh()).toBe("unknown");
    expect(b.limit("sync.apps")).toBeNull();
    served.doc = signFeatureRights(body(), ca);
    expect(await b.refresh()).toBe("known");
    expect(b.limit("sync.apps")).toBe(0);
    expect(b.flag("outbound-proxy")).toBe(false);
  });

  it("a policy change (Free gets one synced app) reaches the box at its next refresh; it survives a restart", async () => {
    const now = { t: T0 + HOUR };
    const served = { doc: signFeatureRights(body(), ca) as unknown };
    const w = box(now, served);
    const b = w.make();
    await b.refresh();
    expect(limitLeavesRoom(b.limit("sync.apps"), 0)).toBe(false);
    now.t += HOUR;
    served.doc = signFeatureRights(body({ policyRevision: 2, issuedAt: now.t, expiresAt: now.t + 26 * HOUR, rights: { ...body().rights, "sync.apps": 1 } }), ca);
    const changed = vi.fn();
    b.onChange(changed);
    await b.refreshSoon(0);
    expect(changed).toHaveBeenCalledOnce();
    expect(limitLeavesRoom(b.limit("sync.apps"), 0)).toBe(true);
    const again = w.make();
    await again.load();
    expect(again.summary()).toMatchObject({ policyRevision: 2 });
  });

  it("refuses a rollback to an older revision, key epoch or document, even after a restart", async () => {
    const now = { t: T0 + HOUR };
    const served = { doc: signFeatureRights(body({ policyRevision: 3, keyEpoch: 2, issuedAt: T0 + 10 }), ca) as unknown };
    const w = box(now, served);
    const b = w.make();
    await b.refresh();
    const restarted = w.make();
    await restarted.load();
    for (const old of [body({ policyRevision: 2, keyEpoch: 2, issuedAt: T0 + 20 }), body({ policyRevision: 3, keyEpoch: 1, issuedAt: T0 + 20 }), body({ policyRevision: 3, keyEpoch: 2, issuedAt: T0 }), body({ incarnation: 8, policyRevision: 3, keyEpoch: 2, issuedAt: T0 + 20 })]) {
      served.doc = signFeatureRights(old, ca);
      await restarted.refresh();
      expect(restarted.summary()).toMatchObject({ policyRevision: 3 });
    }
  });

  it("offline: the held document counts until its signed expiry, then rights are unknown, never Free", async () => {
    const now = { t: T0 + HOUR };
    const served = { doc: signFeatureRights(body({ plan: "pro", paidThrough: T0 + 5 * HOUR, graceUntil: T0 + 8 * HOUR, expiresAt: T0 + 8 * HOUR, rights: { ...(SEED_RIGHTS_POLICY.plans.pro as Record<string, number | string | boolean>) } }), ca) as unknown };
    const b = box(now, served).make();
    await b.refresh();
    expect(b.limit("sync.apps")).toBe(1);
    served.doc = null;
    now.t = T0 + 7 * HOUR;
    await b.refresh();
    expect(b.limit("sync.apps")).toBe(1);
    now.t = T0 + 8 * HOUR;
    await b.refresh();
    expect(b.state()).toBe("unknown");
    expect(b.limit("sync.apps")).toBeNull();
  });

  it("concurrent refreshes share one fetch", async () => {
    const now = { t: T0 + HOUR };
    let calls = 0;
    const doc = signFeatureRights(body(), ca);
    const b = new RightsCheck({
      path: join(mkdtempSync(join(tmpdir(), "rights-")), "r.json"),
      subjectKind: "account",
      subjectId: "alice",
      audience: BOX,
      chain: () => ({ authorizedCaKeys: () => [K.caEd25519PubHex] }),
      holderBindings: () => [K.holderBinding],
      fetchRights: async () => {
        calls++;
        await new Promise((r) => setTimeout(r, 5));
        return doc;
      },
      pinnedMandateHash: "cd".repeat(32),
      caLeasePqPin: K.pin,
      now: () => now.t,
    });
    await Promise.all([b.refresh(), b.refresh(), b.refresh()]);
    expect(calls).toBe(1);
  });
});
