// Flagship Vault from the webapp (docs/plans-and-backup-offer.md §10.4): the ids and keys from the Vault root, the
// signed calls to `.com`, setting a server up to write its slot, the included space and the restore download.
//
//   vaultId   = first 16 bytes of HKDF(V, "flagship/vault-id/v1")
//   owner key = Ed25519 from HKDF(V, "flagship/vault-owner-key/v1")
//   slot      = first 16 bytes of HKDF(V, "flagship/vault-slot/v1|<serverDomain>")
// V is the Vault root a credential holding `use:vault` was delivered (pq-suites.md §26.3.1, P15; a demo profile's UMK).
// The `umk` parameters below name that seed.
//
// Must pass packages/protocol/test-vectors/vault/vectors.json.
import { ed25519, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { hkdf32 } from "../keystore.js";
import { controlApex } from "./apex.js";
import { accountReadFetch } from "./accountRead.js";
import { finalizeVoucher, newVoucherRequest, rsaFromVoucherKey } from "./vouchers.js";
import { tr } from "./i18n.js";

export const VAULT_PAD_BYTES = 64 * 1024 * 1024;
export const VAULT_BOX_PATH = "/api/screens/vault";
const te = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export async function vaultKeys(umkSeed, serverDomain = null) {
  const vaultId = hex((await hkdf32(umkSeed, "flagship/vault-id/v1")).slice(0, 16));
  const seed = await hkdf32(umkSeed, "flagship/vault-owner-key/v1");
  const ownerPub = hex(ed25519.getPublicKey(seed));
  const slot = serverDomain ? await vaultSlot(umkSeed, serverDomain) : null;
  return { vaultId, seed, ownerPub, slot };
}

export async function vaultSlot(umkSeed, serverDomain) {
  return hex((await hkdf32(umkSeed, `flagship/vault-slot/v1|${String(serverDomain).toLowerCase()}`)).slice(0, 16));
}

export const vaultOpenCanonical = ({ vaultId, ownerPub, issuedAt }) => te.encode(["flagship/vault-open/v1", vaultId, ownerPub, String(issuedAt)].join("|"));
export const vaultWriterCanonical = ({ vaultId, slot, writerPub, issuedAt }) =>
  te.encode(["flagship/vault-writer/v1", vaultId, slot, writerPub, String(issuedAt)].join("|"));
export const vaultRequestCanonical = (r) =>
  te.encode(["flagship/vault-request/v1", r.vaultId, r.signerPub, r.op, r.slot, r.object, r.arg, String(r.issuedAt)].join("|"));
export const vaultPartsDigest = (etags) => hex(sha256(te.encode(etags.join("\n"))));

export class VaultError extends Error {
  constructor(code, status = 0, body = null) {
    super(code);
    this.code = code;
    this.status = status;
    this.body = body;
  }
}

/** A sentence for a vault refusal. */
export function vaultErrorText(e) {
  const code = e?.code;
  if (code === "vault-off") return tr("Flagship Vault isn't open yet.");
  if (code === "vault-full") return tr("Your vault is full. Add space or remove old copies.");
  if (code === "vault-read-only") return tr("Your vault is not paid, so nothing new goes there.");
  if (code === "vault-held") return tr("Your vault is not paid. Pay for it to restore from it again.");
  if (code === "vault-taken") return tr("This vault is already open under another key.");
  if (code === "no-included-space") return tr("Your plan has no vault space included.");
  if (code === "already-issued") return tr("This month's included vault space was already taken.");
  return tr("The vault couldn't do that ({0}).", String(code ?? "failed"));
}

async function post(path, body, deps = {}) {
  const f = deps.fetch ?? ((...a) => globalThis.fetch(...a));
  const r = await f(`${deps.apex ?? controlApex()}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  let out = null;
  try {
    out = await r.json();
  } catch {
    /* none */
  }
  if (!r.ok) throw new VaultError(typeof out?.code === "string" ? out.code : `http-${r.status}`, r.status, out);
  return out;
}

/** One owner-signed call (`op` on `slot`/`object`). */
export async function ownerRequest(keys, op, { slot = "", object = "", arg = "", extra = {} } = {}, deps = {}) {
  const request = { vaultId: keys.vaultId, signerPub: keys.ownerPub, op, slot, object, arg, issuedAt: (deps.now ?? Date.now)() };
  const signature = hex(ed25519.sign(vaultRequestCanonical(request), keys.seed));
  return post("/api/vault/request", { request, signature, ...extra }, deps);
}

/** Open the vault (idempotent for the same owner key) and let `writerPub` write `slot`. */
export async function openVaultFor(keys, { slot, writerPub }, deps = {}) {
  const now = (deps.now ?? Date.now)();
  const o = { vaultId: keys.vaultId, ownerPub: keys.ownerPub, issuedAt: now };
  await post("/api/vault/open", { ...o, signature: hex(ed25519.sign(vaultOpenCanonical(o), keys.seed)) }, deps);
  const w = { vaultId: keys.vaultId, slot, writerPub: String(writerPub).toLowerCase(), issuedAt: now };
  await post("/api/vault/writers", { ...w, signature: hex(ed25519.sign(vaultWriterCanonical(w), keys.seed)) }, deps);
}

/**
 * Set a server up to write its slot: open the vault at `.com`, register the box's own writer key, and hand the box the
 * vault id and slot. `client` is the server's box client. Returns the box's vault view.
 */
export async function setUpServerVault({ client, serverDomain, umk }, deps = {}) {
  const view = await client.fetch(VAULT_BOX_PATH);
  const keys = await vaultKeys(umk, serverDomain);
  if (view?.vaultId === keys.vaultId && view?.slot === keys.slot && view?.state !== "not-set-up") return view;
  await openVaultFor(keys, { slot: keys.slot, writerPub: view.writerPub }, deps);
  return client.fetch(`${VAULT_BOX_PATH}/config`, { method: "POST", body: JSON.stringify({ vaultId: keys.vaultId, slot: keys.slot }) });
}

/** Every copy in the vault, with the server each slot belongs to when it is one of `servers`. */
export async function listVault({ umk, servers = [] }, deps = {}) {
  const keys = await vaultKeys(umk);
  const slots = new Map();
  for (const s of servers) slots.set(await vaultSlot(umk, s), s);
  const r = await ownerRequest(keys, "list", {}, deps);
  return (r?.objects ?? [])
    .map((o) => ({ ...o, server: slots.get(o.slot) ?? null }))
    .sort((a, b) => b.createdAt - a.createdAt);
}

export async function vaultStatus({ umk }, deps = {}) {
  return ownerRequest(await vaultKeys(umk), "status", {}, deps);
}

/**
 * This month's included space: blind tokens from `.com` under the account's read token, then redeemed against the vault
 * with no credential (through the private relay where the caller passes `redeem`). `keys` is the payments config's
 * `vault.includedKeys`.
 */
export async function claimIncludedSpace({ umk, username, blocks, includedKeys, redeem }, deps = {}) {
  const key = (includedKeys ?? []).find((k) => rsaFromVoucherKey(k) !== null);
  if (!key || !(blocks > 0)) throw new VaultError("no-included-space");
  const reqs = Array.from({ length: blocks }, () => newVoucherRequest(key));
  const apex = deps.apex ?? controlApex();
  const readFetch = deps.readFetch ?? accountReadFetch;
  const u = String(username).toLowerCase();
  const r = await readFetch(
    `${apex}/api/accounts/${encodeURIComponent(u)}/vault-included`,
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ k: key.keyId, blinded: reqs.map((x) => x.blinded) }) },
    { username: u },
  );
  const body = await r.json().catch(() => null);
  if (!r.ok) throw new VaultError(body?.code ?? `http-${r.status}`, r.status, body);
  const tokens = reqs.map((x, i) => finalizeVoucher(key, x.pending, body.sigs[i]));
  const keys = await vaultKeys(umk);
  return redeem({ v: 1, vault: keys.vaultId, for: "vault-included", vouchers: tokens });
}

/**
 * A vault copy as a File the ordinary import reads, padding and all (the import trims to the sizes the backup's
 * metadata names). The webapp's page policy keeps it to `.com`, so the bytes come through `.com`'s pass-through of the
 * presigned download, in ranges.
 */
export async function downloadVaultCopy({ umk, slot, object, name }, { onProgress, ...deps } = {}) {
  const keys = await vaultKeys(umk);
  const parts = [];
  let total = null;
  for (let offset = 0; total === null || offset < total; ) {
    const r = await ownerRequest(keys, "download", { slot, object, extra: { range: { offset, length: 8 * 1024 * 1024 } } }, deps);
    if (!r || typeof r.chunkB64 !== "string") throw new VaultError("download-failed");
    total = Number(r.bytes);
    const bin = Uint8Array.from(atob(r.chunkB64), (c) => c.charCodeAt(0));
    if (bin.length === 0) break;
    parts.push(bin);
    offset += bin.length;
    onProgress?.(offset, total);
  }
  return new File(parts, name ?? `${object}.flagship`, { type: "application/octet-stream" });
}
