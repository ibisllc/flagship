/**
 * Strict from genesis at install time (0.5 PQ gate B-1, docs/architecture-v2/pq-suites.md §21.4).
 *
 * A box's first unlock happens before its daemon ever runs, so everything a phone needs to answer it with a v2
 * (hybrid) reply must exist before the installer reboots: `.com` must hold the STK's hybrid binding and the boot key's
 * v2 material, and /boot must hold the boot key's ML-DSA half, the lease key, the owner's hybrid key and `strict`.
 * `scripts/install-helper.ts provision-pq` runs this right after the boot key's binding is uploaded.
 *
 *   1. The STK's ML-DSA-65 seed: keyd's own if keyd already made one (`<keydState>/identity-mldsa.key`), else a fresh
 *      one written beside the STK (`<identityDir>/identity-mldsa.priv.hex`, 0600), which `flagship-keyd migrate` moves
 *      in with the STK, so the key `.com` holds is the one keyd signs with afterwards.
 *   2. `flagship/pq-key-binding/v1` role box-stk on `.com` (pqKeyBinding.ts, the daemon's own sender).
 *   3. The boot key's v2 material (bootPq.ts `ensureBootPqMaterial`): ML-DSA seed and lease key on /boot, the lease
 *      key escrowed in the encrypted root, the v3 binding on `.com`. Software custody at install: the installer's
 *      boot chain is not the installed one, so a TPM seal made now would never open; the daemon reseals to the TPM
 *      after the first approved boot.
 *   4. The owner's hybrid key: the account key's `account-irk` binding from `.com`, verified under the account key the
 *      recipe names, written to /boot. Waits up to 2 minutes for it (the creating phone binds it in the background at
 *      create).
 *   5. `strict` on /boot, written only beside the owner's key (bootPq.ts `syncBootUnlockFiles`).
 *
 * When the account key has no hybrid binding by the deadline (an account created on the webapp, which holds no
 * account-key ML-DSA half yet) the box is installed without the owner's key: its first unlock stays the classical one
 * the webapp sends, and the daemon writes the key once the binding appears. Every other failure throws: the
 * installer keeps the install-time key (recoverable) and aborts.
 */
import { randomBytes } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { hybridSign, hybridSigKeygen, messagePurpose, signBoxReadTokenRequest, verifyPqKeyBinding, type Bytes, type HybridMsgSigner } from "@flagship/protocol";
import { ensureBootPqMaterial, syncBootUnlockFiles, type BootPqPaths } from "./bootPq.js";
import type { TpmRunner } from "./bootPqTpm.js";
import { writeFileDurable } from "./durableFile.js";
import { ensureStkPqBinding } from "./pqKeyBinding.js";

/** No TPM at install time (see 3. above). */
export const NO_TPM: TpmRunner = { run: async () => ({ code: 1, stdout: Buffer.alloc(0), stderr: "install time: software custody" }) };

const HEX32 = /^[0-9a-f]{64}$/;

async function readHexSeed(path: string): Promise<string | null> {
  const t = (await readFile(path, "utf8").catch(() => "")).trim();
  return HEX32.test(t) ? t : null;
}

/** The STK's ML-DSA seed: keyd's when it has one, else the installer's file, made now if absent. */
export async function stkMldsaSeed(p: { identityDir: string; keydStateDir: string }): Promise<{ seedHex: string; source: "keyd" | "installer" | "new" }> {
  const keyd = await readHexSeed(join(p.keydStateDir, "identity-mldsa.key"));
  if (keyd) return { seedHex: keyd, source: "keyd" };
  const file = join(p.identityDir, "identity-mldsa.priv.hex");
  const held = await readHexSeed(file);
  if (held) return { seedHex: held, source: "installer" };
  const fresh = randomBytes(32).toString("hex");
  await mkdir(dirname(file), { recursive: true });
  await writeFileDurable(file, `${fresh}\n`, 0o600);
  return { seedHex: fresh, source: "new" };
}

/** A hybrid signer over a raw STK seed and its ML-DSA seed (the purpose is the message's own tag, as keyd signs). */
export function rawStkHybridSigner(stkSeed: Bytes, mldsaSeedHex: string): { signer: HybridMsgSigner; mldsaPubHex: string } {
  const k = hybridSigKeygen(stkSeed, Buffer.from(mldsaSeedHex, "hex"));
  const sk = k.secretKey;
  return {
    signer: (m) => hybridSign(sk, messagePurpose(m), m),
    mldsaPubHex: Buffer.from(k.publicKey.subarray(32)).toString("hex"),
  };
}

export interface InstallPqArgs {
  serverDomain: string;
  username: string;
  /** The account key (IRK) the recipe names, hex: the only key the owner's binding is accepted under. */
  irkPubHex: string;
  stkPubHex: string;
  /** Classical STK signer (boot-key binding v1, read token). */
  stk: (msg: Bytes) => Bytes;
  stkHybrid: HybridMsgSigner;
  mldsaPubHex: string;
  controlPlaneBaseUrl: string;
  paths: BootPqPaths;
  /**
   * How long to wait for the account key's hybrid binding (default 2 min): the creating phone binds it in the
   * background at create, long before a box installs; an account made on the webapp never has one yet, and its
   * owner should not wait 20 minutes for nothing.
   */
  ownerWaitMs?: number;
  pollMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  log?: (m: string) => void;
}

export interface InstallPqResult {
  stkBinding: "ok" | "bound";
  bootPq: "ok" | "sent" | "no-boot-key";
  ownerPq: "written" | "absent";
  policy: "strict" | "compat";
}

/** The account key's verified hybrid key from `.com` (read with a token the STK mints), or null when it has none. */
export async function fetchOwnerHybridKey(a: Pick<InstallPqArgs, "serverDomain" | "username" | "irkPubHex" | "stkPubHex" | "stk" | "controlPlaneBaseUrl" | "fetch" | "now">): Promise<Uint8Array | null> {
  const f = a.fetch ?? fetch;
  const now = (a.now ?? Date.now)();
  const base = a.controlPlaneBaseUrl.replace(/\/+$/, "");
  const user = a.username.toLowerCase();
  const box = { username: user, serverDomain: a.serverDomain.toLowerCase(), stkPubHex: a.stkPubHex.toLowerCase(), issuedAt: now, nonceHex: randomBytes(16).toString("hex") };
  const minted = await f(`${base}/api/accounts/${encodeURIComponent(user)}/read-token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ box, signature: signBoxReadTokenRequest(box, a.stk) }),
  });
  if (!minted.ok) throw new Error(`read token refused: HTTP ${minted.status}`);
  const token = String(((await minted.json()) as { token?: unknown }).token ?? "");
  const r = await f(`${base}/api/accounts/${encodeURIComponent(user)}/pq-key-bindings`, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } });
  if (!r.ok) throw new Error(`the account's bindings: HTTP ${r.status}`);
  const wire = ((await r.json()) as { accountIrk?: unknown }).accountIrk;
  if (!wire) return null;
  // A binding under another key, a forged one or a stale one throws: the installer never writes a key it cannot check.
  return verifyPqKeyBinding(wire, { role: "account-irk", subjectId: user, ed25519PubHex: a.irkPubHex.toLowerCase(), now }).hybridPublicKey;
}

export async function provisionInstallPq(a: InstallPqArgs): Promise<InstallPqResult> {
  const log = a.log ?? (() => undefined);
  const sleep = a.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = a.now ?? Date.now;
  const stkBinding = await ensureStkPqBinding({
    serverDomain: a.serverDomain,
    stkPubHex: a.stkPubHex,
    mldsaPubHex: a.mldsaPubHex,
    stkHybrid: a.stkHybrid,
    controlPlaneBaseUrl: a.controlPlaneBaseUrl,
    now,
    ...(a.fetch ? { fetch: a.fetch } : {}),
  });
  log(`[install-pq] the STK's hybrid binding: ${stkBinding.status}`);
  const bootPq = await ensureBootPqMaterial({
    serverDomain: a.serverDomain,
    stkPub: Buffer.from(a.stkPubHex, "hex"),
    stk: a.stk,
    stkHybrid: a.stkHybrid,
    controlPlaneBaseUrl: a.controlPlaneBaseUrl,
    paths: a.paths,
    tpm: NO_TPM,
    now,
    log,
    ...(a.fetch ? { fetch: a.fetch } : {}),
  });
  log(`[install-pq] boot v2 material: ${bootPq}`);
  const deadline = now() + (a.ownerWaitMs ?? 2 * 60_000);
  let owner: Uint8Array | null = null;
  for (;;) {
    owner = await fetchOwnerHybridKey(a);
    if (owner || now() >= deadline) break;
    log("[install-pq] waiting for the account key's hybrid binding");
    await sleep(a.pollMs ?? 15_000);
  }
  if (!owner) log("[install-pq] the account key has no hybrid binding: this box's first unlock stays classical until it has one");
  await syncBootUnlockFiles(a.paths, { ownerHybridPub: owner, strict: true });
  const policy = (await readFile(a.paths.policy, "utf8").catch(() => "")).trim() === "strict" ? "strict" : "compat";
  return { stkBinding: stkBinding.status, bootPq, ownerPq: owner ? "written" : "absent", policy };
}

