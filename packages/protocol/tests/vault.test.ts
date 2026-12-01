import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ed } from "../src/edSync.js";
import { hex } from "../src/canonicalBase.js";
import {
  deriveVaultId,
  deriveVaultOwnerKey,
  deriveVaultSlot,
  parseVaultRequest,
  signVaultOpen,
  signVaultRequest,
  signVaultWriter,
  vaultOpenCanonicalBytes,
  vaultPaddedBytes,
  vaultPartsDigest,
  vaultRequestCanonicalBytes,
  vaultWriterCanonicalBytes,
  verifyVaultOpen,
  verifyVaultRequest,
  verifyVaultWriter,
  type VaultRequest,
} from "../src/vault.js";
import { clusterFrameCanonicalBytes, clusterHolders, clusterMembers, clusterPlacementScore, parseClusterOffer, type ClusterFrame } from "../src/clusterBackup.js";
import { DEFAULT_PAYMENTS_CONFIG, mergePaymentsConfig, vaultUnitMs, vaultUnitsPerMonth } from "../src/paymentsConfig.js";

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, "../test-vectors/vault/vectors.json"), "utf8"));
const C = JSON.parse(readFileSync(join(here, "../test-vectors/cluster-backup/vectors.json"), "utf8"));
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const td = new TextDecoder();
const umk = { seed: fromHex(V.umkSeedHex) };

describe("vault vectors", () => {
  it("derives the vault id, owner key and slots from the UMK", () => {
    expect(deriveVaultId(umk)).toBe(V.vaultId);
    expect(hex(deriveVaultOwnerKey(umk).publicKey)).toBe(V.ownerPub);
    for (const s of V.slots) expect(deriveVaultSlot(umk, s.serverDomain)).toBe(s.slot);
    expect(deriveVaultSlot(umk, "HOME.harry.flagship.services")).toBe(V.slots[0].slot);
  });
  it("signs and verifies the open and writer records", () => {
    const owner = deriveVaultOwnerKey(umk);
    const o = { vaultId: V.open.vaultId, ownerPub: V.open.ownerPub, issuedAt: V.open.issuedAt };
    expect(td.decode(vaultOpenCanonicalBytes(o))).toBe(V.open.canonical);
    expect(signVaultOpen(o, owner)).toBe(V.open.signature);
    expect(verifyVaultOpen(o, V.open.signature)).toBe(true);
    expect(verifyVaultOpen({ ...o, issuedAt: 1 }, V.open.signature)).toBe(false);
    const w = { vaultId: V.writer.vaultId, slot: V.writer.slot, writerPub: V.writer.writerPub, issuedAt: V.writer.issuedAt };
    expect(td.decode(vaultWriterCanonicalBytes(w))).toBe(V.writer.canonical);
    expect(signVaultWriter(w, owner)).toBe(V.writer.signature);
    expect(verifyVaultWriter(w, V.writer.signature, V.ownerPub)).toBe(true);
    expect(verifyVaultWriter(w, V.writer.signature, V.writerPub)).toBe(false);
  });
  it.each(V.requests.map((c: VaultRequest & { by: string; canonical: string; signature: string }, i: number) => [i, c]))("request #%i", (_i, c) => {
    const { by, canonical, signature, ...r } = c as VaultRequest & { by: string; canonical: string; signature: string };
    expect(td.decode(vaultRequestCanonicalBytes(r))).toBe(canonical);
    const signer = by === "owner" ? deriveVaultOwnerKey(umk) : { privateKey: fromHex(V.writerSeedHex), publicKey: fromHex(V.writerPub) };
    expect(signVaultRequest(r, signer)).toBe(signature);
    expect(verifyVaultRequest(r, signature)).toBe(true);
    expect(verifyVaultRequest({ ...r, issuedAt: r.issuedAt + 1 }, signature)).toBe(false);
    expect(parseVaultRequest(r)).toEqual(r);
  });
  it.each(V.invalidRequests.map((c: unknown, i: number) => [i, c]))("refuses request #%i", (_i, c) => {
    expect(parseVaultRequest(c)).toBeNull();
  });
  it("pads, digests and prices", () => {
    for (const p of V.padded) expect(vaultPaddedBytes(p.bytes)).toBe(p.padded);
    expect(vaultPartsDigest(V.partsDigest.etags)).toBe(V.partsDigest.digest);
    for (const p of V.pricing) {
      expect(vaultUnitsPerMonth(DEFAULT_PAYMENTS_CONFIG, p.blocks)).toBe(p.unitsPerMonth);
      expect(vaultUnitMs(DEFAULT_PAYMENTS_CONFIG, p.blocks)).toBe(p.unitMs);
    }
    expect(vaultUnitsPerMonth(DEFAULT_PAYMENTS_CONFIG, 0)).toBe(0);
    expect(mergePaymentsConfig({ vault: { includedBlocks: { pro: 0 } } }).vault.includedBlocks).toEqual({ pro: 0, "pro-max": 4 });
    expect(mergePaymentsConfig({ vault: { readOnlyDays: 90, deleteAfterDays: 60 } }).vault).toEqual(DEFAULT_PAYMENTS_CONFIG.vault);
  });
});

describe("cluster backup vectors", () => {
  it("frames", () => {
    for (const f of C.frames as Array<ClusterFrame & { canonical: string; signature: string }>) {
      const { canonical, signature, ...frame } = f;
      expect(td.decode(clusterFrameCanonicalBytes(frame))).toBe(canonical);
      expect(hex(ed.sign(clusterFrameCanonicalBytes(frame), fromHex(C.boxSeedHex)))).toBe(signature);
    }
    const base = C.frames[0] as ClusterFrame;
    expect(() => clusterFrameCanonicalBytes({ ...base, to: base.from })).toThrow();
    expect(() => clusterFrameCanonicalBytes({ ...base, op: "release" })).toThrow();
    expect(() => clusterFrameCanonicalBytes({ ...base, offset: 5 })).toThrow();
  });
  it("places copies on another server, never the source", () => {
    for (const p of C.placement) {
      for (const s of p.scores) expect(clusterPlacementScore(p.source, s.holder)).toBe(s.score);
      expect(clusterHolders(p.source, [...C.placement.map((x: { source: string }) => x.source)])).toEqual(p.holders);
      expect(p.holders).not.toContain(p.source);
    }
    for (const m of C.members) expect(clusterMembers(C.placement.map((x: { source: string }) => x.source), m.tier)).toEqual(m.members);
  });
  it("parses an offer", () => {
    expect(parseClusterOffer({ archiveId: "0".repeat(32), createdAt: 1, bytes: 5, sha256: "a".repeat(64) })).not.toBeNull();
    expect(parseClusterOffer({ archiveId: "0".repeat(32), createdAt: 1, bytes: 0, sha256: "a".repeat(64) })).toBeNull();
  });
});
