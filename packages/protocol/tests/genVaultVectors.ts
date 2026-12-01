// Regenerates test-vectors/vault/vectors.json and test-vectors/cluster-backup/vectors.json:
//   npx tsx packages/protocol/tests/genVaultVectors.ts
// Every input is fixed, so the output is byte-stable.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ed } from "../src/edSync.js";
import { hex } from "../src/canonicalBase.js";
import {
  deriveVaultId,
  deriveVaultOwnerKey,
  deriveVaultSlot,
  signVaultOpen,
  signVaultRequest,
  signVaultWriter,
  vaultOpenCanonicalBytes,
  vaultPaddedBytes,
  vaultPartsDigest,
  vaultRequestCanonicalBytes,
  vaultWriterCanonicalBytes,
  type VaultRequest,
} from "../src/vault.js";
import { clusterBodySha256, clusterFrameCanonicalBytes, clusterHolders, clusterMembers, clusterPlacementScore, type ClusterFrame } from "../src/clusterBackup.js";
import { DEFAULT_PAYMENTS_CONFIG, vaultUnitMs, vaultUnitsPerMonth } from "../src/paymentsConfig.js";

const here = dirname(fileURLToPath(import.meta.url));
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const td = new TextDecoder();
const umkSeedHex = "2a".repeat(32);
const umk = { seed: fromHex(umkSeedHex) };
const owner = deriveVaultOwnerKey(umk);
const vaultId = deriveVaultId(umk);
const servers = ["home.harry.flagship.services", "Home2.Harry.flagship.services"];
const slots = servers.map((s) => ({ serverDomain: s, slot: deriveVaultSlot(umk, s) }));
const writerSeedHex = "07".repeat(32);
const writer = { privateKey: fromHex(writerSeedHex), publicKey: ed.getPublicKey(fromHex(writerSeedHex)) };
const open = { vaultId, ownerPub: hex(owner.publicKey), issuedAt: 1800000000000 };
const wr = { vaultId, slot: slots[0]!.slot, writerPub: hex(writer.publicKey), issuedAt: 1800000000001 };
const archiveId = "0123456789abcdef0123456789abcdef";
const etags = ['"a1"', '"b2"'];
const reqs: Array<{ by: "writer" | "owner"; r: VaultRequest }> = [
  { by: "writer", r: { vaultId, signerPub: wr.writerPub, op: "status", slot: "", object: "", arg: "", issuedAt: 1800000000002 } },
  { by: "writer", r: { vaultId, signerPub: wr.writerPub, op: "upload-start", slot: wr.slot, object: archiveId, arg: String(vaultPaddedBytes(70_000_000)), issuedAt: 1800000000003 } },
  { by: "writer", r: { vaultId, signerPub: wr.writerPub, op: "upload-part", slot: wr.slot, object: archiveId, arg: "2", issuedAt: 1800000000004 } },
  { by: "writer", r: { vaultId, signerPub: wr.writerPub, op: "upload-complete", slot: wr.slot, object: archiveId, arg: vaultPartsDigest(etags), issuedAt: 1800000000005 } },
  { by: "owner", r: { vaultId, signerPub: hex(owner.publicKey), op: "list", slot: "", object: "", arg: "", issuedAt: 1800000000006 } },
  { by: "owner", r: { vaultId, signerPub: hex(owner.publicKey), op: "download", slot: slots[1]!.slot, object: archiveId, arg: "", issuedAt: 1800000000007 } },
  { by: "owner", r: { vaultId, signerPub: hex(owner.publicKey), op: "writer-revoke", slot: wr.slot, object: "", arg: wr.writerPub, issuedAt: 1800000000008 } },
];
const vault = {
  about:
    "Flagship Vault (docs/plans-and-backup-offer.md §10.4; protocol vault.ts). vaultId = first 16 bytes of HKDF-SHA256(UMK seed, salt empty, info flagship/vault-id/v1); owner key = Ed25519 seed HKDF(UMK, flagship/vault-owner-key/v1); slot = first 16 bytes of HKDF(UMK, flagship/vault-slot/v1|<lowercased serverDomain>). Regenerate: npx tsx packages/protocol/tests/genVaultVectors.ts",
  umkSeedHex,
  vaultId,
  ownerPub: hex(owner.publicKey),
  slots,
  writerSeedHex,
  writerPub: wr.writerPub,
  open: { ...open, canonical: td.decode(vaultOpenCanonicalBytes(open)), signature: signVaultOpen(open, owner) },
  writer: { ...wr, canonical: td.decode(vaultWriterCanonicalBytes(wr)), signature: signVaultWriter(wr, owner) },
  requests: reqs.map(({ by, r }) => ({ by, ...r, canonical: td.decode(vaultRequestCanonicalBytes(r)), signature: signVaultRequest(r, by === "owner" ? owner : writer) })),
  invalidRequests: [
    { vaultId, signerPub: wr.writerPub, op: "upload-start", slot: wr.slot, object: "", arg: "1", issuedAt: 1 },
    { vaultId, signerPub: wr.writerPub, op: "status", slot: "", object: archiveId, arg: "", issuedAt: 1 },
    { vaultId, signerPub: wr.writerPub, op: "delete", slot: "", object: archiveId, arg: "", issuedAt: 1 },
    { vaultId, signerPub: wr.writerPub, op: "erase", slot: wr.slot, object: "", arg: "", issuedAt: 1 },
    { vaultId, signerPub: wr.writerPub, op: "list", slot: "", object: "", arg: "a|b", issuedAt: 1 },
  ],
  padded: [0, 1, 64 * 1024 * 1024, 64 * 1024 * 1024 + 1].map((bytes) => ({ bytes, padded: vaultPaddedBytes(bytes) })),
  partsDigest: { etags, digest: vaultPartsDigest(etags) },
  pricing: [1, 4, 19, 20, 21, 32, 40].map((blocks) => ({ blocks, unitsPerMonth: vaultUnitsPerMonth(DEFAULT_PAYMENTS_CONFIG, blocks), unitMs: vaultUnitMs(DEFAULT_PAYMENTS_CONFIG, blocks) })),
};

const frames: ClusterFrame[] = [
  { op: "offer", from: "home.harry.flagship.services", to: "home2.harry.flagship.services", archiveId, offset: 0, bodySha256: clusterBodySha256(new TextEncoder().encode('{"archiveId":"' + archiveId + '"}')), issuedAt: 1800000000000 },
  { op: "put", from: "home.harry.flagship.services", to: "home2.harry.flagship.services", archiveId, offset: 8388608, bodySha256: clusterBodySha256(new Uint8Array([1, 2, 3])), issuedAt: 1800000000001 },
  { op: "release", from: "home.harry.flagship.services", to: "home2.harry.flagship.services", archiveId: "", offset: 0, bodySha256: clusterBodySha256(new Uint8Array(0)), issuedAt: 1800000000002 },
];
const boxSeedHex = "09".repeat(32);
const box = fromHex(boxSeedHex);
const placementServers = ["home.harry.flagship.services", "home2.harry.flagship.services", "lab.harry.flagship.services", "cabin.harry.flagship.services"];
const cluster = {
  about:
    "Cluster backup (docs/plans-and-backup-offer.md §10.3; protocol clusterBackup.ts). Placement score = SHA-256 hex of flagship/cluster-placement/v1|<source>|<holder> (both lowercased), highest first, the source never a holder. Frames are signed by the source's box key.",
  boxSeedHex,
  boxPub: hex(ed.getPublicKey(box)),
  frames: frames.map((f) => ({ ...f, canonical: td.decode(clusterFrameCanonicalBytes(f)), signature: hex(ed.sign(clusterFrameCanonicalBytes(f), box)) })),
  placement: placementServers.map((source) => ({
    source,
    scores: placementServers.filter((h) => h !== source).map((h) => ({ holder: h, score: clusterPlacementScore(source, h) })),
    holders: clusterHolders(source, placementServers),
  })),
  members: ["free", "hobby", "maker"].map((tier) => ({ tier, members: clusterMembers(placementServers, tier) })),
};

for (const [name, body] of [["vault", vault], ["cluster-backup", cluster]] as const) {
  const p = join(here, `../test-vectors/${name}/vectors.json`);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(body, null, 2) + "\n");
}
