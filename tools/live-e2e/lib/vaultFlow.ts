// Flagship Vault against a `.com` and its bucket (docs/plans-and-backup-offer.md §10.4): an admin device opens the
// account's vault with the owner key the UMK derives (`.com` sees random ids only), lets one writer key write one slot,
// and the writer uploads through presigned URLs straight to the bucket; the owner lists and downloads; a writer stays in
// its slot; the space counts and is given back on delete. Used by the vault-cluster group (live: the gym's bucket; the
// box's own upload goes through the same routes) and tests/vaultCluster.test.ts (offline: the Worker with a stub bucket).
import { createHash, randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  VAULT_PAD_BYTES,
  deriveVaultId,
  deriveVaultOwnerKey,
  deriveVaultSlot,
  signVaultOpen,
  signVaultRequest,
  signVaultWriter,
  vaultPartsDigest,
  type VaultOp,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export interface VaultFlowOptions {
  /** `https://<control apex>` */
  control: string;
  umk: Uint8Array;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

type Json = { status: number; body: any };
export interface Signer {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export function newWriterKey(): Signer {
  const privateKey = new Uint8Array(randomBytes(32));
  return { privateKey, publicKey: ed25519.getPublicKey(privateKey) };
}

export function vaultFlow(o: VaultFlowOptions) {
  const f = o.fetchImpl ?? ((...a) => fetch(...a));
  const now = o.now ?? Date.now;
  const base = o.control.replace(/\/+$/, "");
  const umk = { seed: o.umk };
  const vaultId = deriveVaultId(umk);
  const owner = deriveVaultOwnerKey(umk);
  const call = async (path: string, body: unknown): Promise<Json> => {
    const r = await f(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(60_000) });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: r.status, body: parsed };
  };
  const req = (op: VaultOp, by: Signer, slot = "", object = "", arg = "", extra: Record<string, unknown> = {}) => {
    const request = { vaultId, signerPub: hex(by.publicKey), op, slot, object, arg, issuedAt: now() };
    return call("/api/vault/request", { request, signature: signVaultRequest(request, by), ...extra });
  };
  const want = (r: Json, status: number, what: string) => {
    if (r.status !== status) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
    return r;
  };
  const slotFor = (serverDomain: string) => deriveVaultSlot(umk, serverDomain);

  return {
    vaultId,
    slotFor,

    /** The owner key opens the vault (first key wins); a `vault-off` answer is the gym without a bucket. */
    async open(): Promise<string> {
      const body = { vaultId, ownerPub: hex(owner.publicKey), issuedAt: now() };
      const r = await call("/api/vault/open", { ...body, signature: signVaultOpen(body, owner) });
      if (r.status === 404 && r.body?.code === "vault-off") throw Object.assign(new Error("the vault is off on this .com (VAULT and the VAULT_S3_* bucket settings)"), { off: true });
      want(r, 200, "open the vault");
      const other = deriveVaultOwnerKey({ seed: new Uint8Array(randomBytes(32)) });
      const taken = { vaultId, ownerPub: hex(other.publicKey), issuedAt: now() };
      const t = await call("/api/vault/open", { ...taken, signature: signVaultOpen(taken, other) });
      if (t.body?.code !== "vault-taken") throw new Error(`another owner key opening the same vault: HTTP ${t.status} ${JSON.stringify(t.body).slice(0, 120)}`);
      return `vault ${vaultId.slice(0, 8)}… open; another owner key is refused (vault-taken)`;
    },

    /** The owner lets `writer` write `slot`. */
    async addWriter(writerPubHex: string, slot: string): Promise<void> {
      const body = { vaultId, slot, writerPub: writerPubHex, issuedAt: now() };
      want(await call("/api/vault/writers", { ...body, signature: signVaultWriter(body, owner) }), 200, "add the writer");
    },

    /** Before any space is paid for, an upload is refused (`vault-full`). */
    async fullBeforeSpace(writer: Signer, slot: string): Promise<string> {
      const r = await req("upload-start", writer, slot, hex(randomBytes(16)), String(VAULT_PAD_BYTES));
      if (r.body?.code !== "vault-full") throw new Error(`an upload with no space: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`);
      const s = want(await req("status", owner), 200, "status");
      return `upload-start refused vault-full; capacity ${s.body?.capacityBytes ?? 0} B`;
    },

    /**
     * The writer uploads one generation (one 64 MiB part, a pattern whose SHA-256 is checked on the way back), the space
     * counts, another slot is refused, the owner lists and downloads it, and the writer deletes it (space given back).
     */
    async roundTrip(writer: Signer, slot: string, otherSlot: string): Promise<string> {
      const object = hex(randomBytes(16));
      const body = Buffer.alloc(VAULT_PAD_BYTES);
      randomBytes(4096).copy(body);
      const sha = createHash("sha256").update(body).digest("hex");
      const start = want(await req("upload-start", writer, slot, object, String(VAULT_PAD_BYTES)), 200, "upload-start");
      if (start.body?.parts !== 1) throw new Error(`upload-start: ${JSON.stringify(start.body).slice(0, 160)}`);
      const away = await req("upload-start", writer, otherSlot, object, String(VAULT_PAD_BYTES));
      if (away.body?.code !== "not-your-slot") throw new Error(`a writer in another slot: HTTP ${away.status} ${JSON.stringify(away.body).slice(0, 120)}`);
      const part = want(await req("upload-part", writer, slot, object, "1"), 200, "upload-part");
      const put = await f(part.body.url, { method: "PUT", body, signal: AbortSignal.timeout(300_000) });
      if (!put.ok) throw new Error(`PUT to the bucket: HTTP ${put.status} ${(await put.text()).slice(0, 160)}`);
      const etag = put.headers.get("etag");
      if (!etag) throw new Error("the bucket answered the part with no ETag (its CORS/expose settings?)");
      want(await req("upload-complete", writer, slot, object, vaultPartsDigest([etag]), { etags: [etag] }), 200, "upload-complete");
      const used = want(await req("status", owner), 200, "status");
      if (Number(used.body?.usedBytes) < VAULT_PAD_BYTES) throw new Error(`usedBytes ${used.body?.usedBytes} after the upload`);
      const list = want(await req("list", owner), 200, "the owner's list");
      if (!(list.body?.objects ?? []).some((x: { slot?: string; object?: string }) => x.slot === slot && x.object === object)) throw new Error("the owner's list does not show the copy");
      const dl = want(await req("download", owner, slot, object, ""), 200, "download");
      const got = await f(dl.body.url, { signal: AbortSignal.timeout(300_000) });
      if (!got.ok) throw new Error(`GET from the bucket: HTTP ${got.status}`);
      const back = createHash("sha256").update(Buffer.from(await got.arrayBuffer())).digest("hex");
      if (back !== sha) throw new Error("the downloaded copy differs from what was uploaded");
      want(await req("delete", writer, slot, object, ""), 200, "delete");
      const after = want(await req("status", owner), 200, "status");
      return `64 MiB up and down through presigned URLs (SHA-256 matches); used ${used.body.usedBytes} B, then ${after.body?.usedBytes} B after delete; another slot not-your-slot`;
    },

    /** The owner's list of every copy (for the box's own upload). */
    async objects(): Promise<Array<{ slot: string; object: string; bytes: number }>> {
      return (want(await req("list", owner), 200, "the owner's list").body?.objects ?? []) as Array<{ slot: string; object: string; bytes: number }>;
    },

    /** Downloads `slot/object` and returns the SHA-256 of its first `bytes` bytes (the padding dropped). */
    async downloadSha(slot: string, object: string, bytes: number): Promise<string> {
      const dl = want(await req("download", owner, slot, object, ""), 200, "download");
      const got = await f(dl.body.url, { signal: AbortSignal.timeout(300_000) });
      if (!got.ok) throw new Error(`GET from the bucket: HTTP ${got.status}`);
      return createHash("sha256").update(Buffer.from(await got.arrayBuffer()).subarray(0, bytes)).digest("hex");
    },

    /** The clean-up: the owner deletes every copy in the slots given. */
    async deleteAll(slots: readonly string[]): Promise<number> {
      let n = 0;
      for (const x of (want(await req("list", owner), 200, "the owner's list").body?.objects ?? []) as Array<{ slot: string; object: string }>) {
        if (!slots.includes(x.slot)) continue;
        if ((await req("delete", owner, x.slot, x.object, "")).status === 200) n++;
      }
      return n;
    },
  };
}
