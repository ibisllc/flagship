import { readFile } from "node:fs/promises";
import type { Bytes } from "@flagship/protocol";

export interface ServerConfig {
  serverId: string;
  userId: string;
  bakPublicKey: Bytes;
  irkPublicKey: Bytes;
  /**
   * Service-access gating v2 — the owner's STABLE AID pubkey (`ownerAidPubHex`).
   * Pinned at provision so the box verifies AID-signed service-invite create/
   * revoke + the box-as-authority redeem against it. OPTIONAL: absent ⇒ the box
   * falls back to owner-IRK verification (a malformed value is ignored, never
   * blocking config load).
   */
  ownerAidPub?: Bytes;
  /**
   * Slice D (docs/device-admin-tier-spec.md §1.3) — the account's pinned ADMIN
   * MASTER ROOT pubkey (`adminRootPub`). Delivered inside the signed AuthCode
   * (decision D-1) and pinned here at first boot, mirroring `ownerAidPub`. It
   * is the AUTHORITY anchor every sensitive/destructive op verifies against
   * (via `requireMasterAdmin`), distinct from `irkPublicKey` (the UMK-derived
   * MEMBERSHIP root). OPTIONAL: absent ⇒ the box has no admin anchor yet (a
   * malformed value is ignored, never blocking config load).
   */
  adminRootPub?: Bytes;
  /**
   * Enterprise orgs (docs/enterprise-accounts.md §6): an org server pins its org's id and the
   * genesis hash of the org authority record in place of an admin root, and replays the chain
   * from `.com` itself (orgAuthorityPin.ts). Both or neither; a malformed pair is dropped.
   */
  orgId?: string;
  orgGenesisHash?: string;
  /**
   * Q01 (pq-suites §28.5): the account's auth-state pin from the recipe: `accountId`, `authGenesisHash`, and the
   * head the creating device saw (`authHeadVersion` + `authHeadHash`, both or neither). The box verifies every hop
   * from this genesis (authState/holder.ts). Absent or malformed: no holder runs.
   */
  authState?: { accountId: string; genesisHash: string; headVersion?: number; headHash?: string };
}

export async function loadConfig(path: string): Promise<ServerConfig> {
  const raw = await readFile(path, "utf8");
  return parseConfig(JSON.parse(raw));
}

export function parseConfig(data: unknown): ServerConfig {
  if (typeof data !== "object" || data === null) throw new Error("config must be an object");
  const d = { ...(data as Record<string, unknown>) };
  if (typeof d.serverId !== "string") throw new Error("config.serverId must be a string");
  if (typeof d.userId !== "string") throw new Error("config.userId must be a string");
  if (typeof d.bakPublicKey !== "string" || !/^[0-9a-f]{64}$/.test(d.bakPublicKey)) {
    throw new Error("config.bakPublicKey must be 32-byte hex");
  }
  const orgBox = typeof d.orgId === "string" && /^[0-9a-f]{32}$/.test(d.orgId) && typeof d.orgGenesisHash === "string" && /^[0-9a-f]{64}$/.test(d.orgGenesisHash);
  // An org server has no owner IRK (docs/enterprise-accounts.md "Org servers"): its authority is
  // the org chain it pins. Its IRK slot holds 32 zero bytes, a key nobody holds and a strict
  // verifier refuses, so every owner-IRK path fails closed on an org box.
  if (orgBox && d.irkPublicKey === undefined) d.irkPublicKey = "0".repeat(64);
  if (typeof d.irkPublicKey !== "string" || !/^[0-9a-f]{64}$/.test(d.irkPublicKey)) {
    throw new Error("config.irkPublicKey must be 32-byte hex");
  }
  // gating v2 — ownerAidPub is OPTIONAL + non-blocking: a malformed value is
  // simply dropped (the box falls back to owner-IRK verification) rather than
  // failing the whole config load + bricking the owner API.
  const ownerAidPub =
    typeof d.ownerAidPubHex === "string" && /^[0-9a-f]{64}$/.test(d.ownerAidPubHex)
      ? hexToBytes(d.ownerAidPubHex)
      : undefined;
  // Slice D — adminRootPub is OPTIONAL + non-blocking, mirroring ownerAidPub:
  // a malformed value is dropped (no admin anchor) rather than failing the
  // whole config load.
  const adminRootPub =
    typeof d.adminRootPubHex === "string" && /^[0-9a-f]{64}$/.test(d.adminRootPubHex)
      ? hexToBytes(d.adminRootPubHex)
      : undefined;
  const org =
    typeof d.orgId === "string" && /^[0-9a-f]{32}$/.test(d.orgId) && typeof d.orgGenesisHash === "string" && /^[0-9a-f]{64}$/.test(d.orgGenesisHash)
      ? { orgId: d.orgId, orgGenesisHash: d.orgGenesisHash }
      : {};
  const okHead =
    typeof d.authHeadVersion === "number" && Number.isSafeInteger(d.authHeadVersion) && d.authHeadVersion >= 1 &&
    typeof d.authHeadHash === "string" && /^[0-9a-f]{64}$/.test(d.authHeadHash);
  const authState =
    typeof d.accountId === "string" && /^[0-9a-f]{32}$/.test(d.accountId) && typeof d.authGenesisHash === "string" && /^[0-9a-f]{64}$/.test(d.authGenesisHash) &&
    (okHead || (d.authHeadVersion === undefined && d.authHeadHash === undefined))
      ? {
          authState: {
            accountId: d.accountId,
            genesisHash: d.authGenesisHash,
            ...(okHead ? { headVersion: d.authHeadVersion as number, headHash: d.authHeadHash as string } : {}),
          },
        }
      : {};
  return {
    serverId: d.serverId,
    userId: d.userId,
    bakPublicKey: hexToBytes(d.bakPublicKey),
    irkPublicKey: hexToBytes(d.irkPublicKey),
    ...(ownerAidPub ? { ownerAidPub } : {}),
    ...(adminRootPub ? { adminRootPub } : {}),
    ...org,
    ...authState,
  };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
