// What the servers hold from the old account key, replaced after a change (docs/account-key-rotation.md
// "Servers"). Mirrors Android ServerRekeys.kt and iOS ServerRekeys.swift.
//
//   * The gossip key (CGK) and each server's workload key (SWK) come from the account key. The admin
//     browser that changed it sends each server both, derived from the new account key, sealed to the
//     server and signed by the admin root (`flagship/cgk-rekey/v1`, `flagship/swk-rekey/v1`), through
//     `.com`'s re-key lane, which keeps them for a server that is off. They wait in an outbox here until
//     `.com` took them.
//   * The disk key's copy on `.com` was sealed to the old account key: it is opened with that key and
//     sealed again to the new one, under `flagship/luks-rekey-confirm/v1` signed by the new key.
//   * The disk's keyslot: a removed device may have kept the disk passphrase, so each server with a copy on
//     `.com` is sent the passphrase it opens with now (`flagship/disk-rekey/v1`, sealed to it, signed by the
//     admin root and confirmed by the new account key); the server adds a fresh one and kills the old.
//   * The change ends every session a server held, so every kept device pairs itself again with an
//     order signed by the new account key, under the session token it already has.
//   * A re-key lost on the way (this browser closed after `.com` took the change, before the outbox held
//     them) is rebuilt from what each server still reports due (`resendDueRekeys`).

import { buildCgkRekey, buildDiskRekey, buildSwkRekey, canonicalLuksRekeyConfirm, deriveIrkSeedInScheme, IRK_SCHEMES, openSealedToEd25519, signRekey } from "./accountKeyRotation.js";
import { ed25519, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { bytesToHex, deriveCgkFromSeed, deriveSwkFromSeed, hexToBytes } from "../keystore.js";
import { sealingStk } from "./serverPins.js";
import { accountReadFetch } from "./accountRead.js";
import { controlApex } from "./apex.js";
import { fetchVerifiedBoxKem } from "./boxKem.js";
import { accountKemPublicKey, ensureAccountKem, isHybridDeposit, openDiskDeposit, sealDiskDeposit } from "./diskDeposit.js";

const OUTBOX = "flagship.rekeyOutbox.";
const lower = (s) => String(s ?? "").toLowerCase();

function readOutbox(username) {
  try {
    const v = JSON.parse(globalThis.localStorage?.getItem(OUTBOX + lower(username)) ?? "null");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

function writeOutbox(username, items) {
  try {
    if (items.length) globalThis.localStorage?.setItem(OUTBOX + lower(username), JSON.stringify(items));
    else globalThis.localStorage?.removeItem(OUTBOX + lower(username));
  } catch { /* best-effort: the server keeps asking until the keys arrive */ }
}

export function pendingRekeys(username) {
  return readOutbox(username);
}

/** The servers that hold keys from the account key: live, with a key this browser pinned. */
function rekeyTargets(pods) {
  const out = [];
  for (const p of pods ?? []) {
    const serverDomain = lower(p.serverDomain);
    if (!serverDomain || p.revokedAt) continue;
    const boxHex = sealingStk(serverDomain, lower(p.identityPubKey ?? ""));
    if (!boxHex) continue;
    out.push({ serverDomain, stkPubHex: boxHex });
  }
  return out;
}

/**
 * The re-keys of `families` for one server, hybrid-sealed to its receive key (lib/boxKem.js, verified under the
 * STK this browser pinned). Null for a family it cannot build (the disk without a copy on `.com`).
 */
async function rekeysFor(t, families, { toEpoch, oldUmk, newUmk, adminRootSeed, newIrkSeed, diskKey, now }, deps = {}) {
  const boxKemPub = deps.boxKemFor
    ? await deps.boxKemFor(t)
    : await fetchVerifiedBoxKem({ comBase: deps.comBase ?? controlApex(), serverDomain: t.serverDomain, stkPubHex: t.stkPubHex, fetch: deps.fetch ?? fetch });
  const common = { serverDomain: t.serverDomain, toEpoch, boxKemPub, issuedAt: now, adminRootSeed };
  const out = [];
  if (families.includes("cgk")) out.push({ serverDomain: t.serverDomain, carrier: buildCgkRekey({ ...common, cgk: hexToBytes(await deriveCgkFromSeed(newUmk)) }) });
  if (families.includes("swk") && oldUmk) {
    const oldSwk = hexToBytes(await deriveSwkFromSeed(oldUmk, t.serverDomain));
    const newSwk = hexToBytes(await deriveSwkFromSeed(newUmk, t.serverDomain));
    out.push({ serverDomain: t.serverDomain, carrier: buildSwkRekey({ ...common, oldSwk, newSwk }) });
  }
  if (families.includes("disk") && diskKey && newIrkSeed) out.push({ serverDomain: t.serverDomain, carrier: buildDiskRekey({ ...common, diskKey, newIrkSeed }) });
  return out;
}

/**
 * The disk passphrase `.com` keeps for a server: the hybrid copy opened with the account receive key of the first of
 * `umks` that opens it, a pre-0.5 copy with the first of `irkSeeds`; null when there is no copy (an unencrypted
 * server) or none of them does.
 */
export async function diskKeyOnFile({ username, serverDomain, irkSeeds, umks = [] }, deps = {}) {
  const f = deps.fetch ?? fetch;
  const comBase = deps.comBase ?? controlApex();
  const readFetch = deps.accountReadFetch ?? ((url, init) => accountReadFetch(url, init, { fetch: f, baseUrl: comBase, username }));
  const r = await readFetch(`${comBase}/api/server/${encodeURIComponent(serverDomain)}/sealed-luks-key`, { cache: "no-store" });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const sealed = hexToBytes((await r.json()).sealedKey);
  if (isHybridDeposit(sealed)) {
    for (const umk of umks) {
      if (!umk) continue;
      try {
        return await openDiskDeposit({ umkSeed: umk, serverDomain, sealed });
      } catch { /* the next account root */ }
    }
    return null;
  }
  for (const seed of irkSeeds) {
    if (!seed) continue;
    try {
      return openSealedToEd25519(sealed, seed);
    } catch { /* the next key */ }
  }
  return null;
}

/**
 * Every re-key for every server, for the hop to `toEpoch`. `adminRootSeed` is the root the servers pin after it;
 * with `oldIrkPubHex`/`newIrkPubHex` and `username` the disk re-key is built too, from `.com`'s copy.
 */
export async function buildServerRekeys({ pods, toEpoch, oldUmk, newUmk, adminRootSeed, username, oldIrkPubHex, newIrkPubHex, now = Date.now() }, deps = {}) {
  const items = [];
  const oldIrkSeed = oldIrkPubHex ? irkSeedFor(oldUmk, oldIrkPubHex) : null;
  const newIrkSeed = newIrkPubHex ? irkSeedFor(newUmk, newIrkPubHex) : null;
  for (const t of rekeyTargets(pods)) {
    let diskKey = null;
    if (username && oldIrkSeed && newIrkSeed) diskKey = await diskKeyOnFile({ username, serverDomain: t.serverDomain, irkSeeds: [oldIrkSeed, newIrkSeed], umks: [oldUmk, newUmk] }, deps).catch(() => null);
    try {
      items.push(...(await rekeysFor(t, ["cgk", "swk", "disk"], { toEpoch, oldUmk, newUmk, adminRootSeed, newIrkSeed, diskKey, now }, deps)));
    } catch {
      // No verified receive key for this server yet: it keeps reporting the re-keys due, and resendDueRekeys sends them.
    } finally {
      diskKey?.fill(0);
    }
  }
  return items;
}

/**
 * Rebuilds the re-keys each server still reports due (`GET /api/screens/account-key/status`: it verified the
 * change to `keyEpoch` and `rekeyDue` is not empty) and nothing for it waits in the outbox. Only an admin
 * device: each re-key needs the bare admin root. The SWK one names the key the server holds, derived from the
 * account key this change retired (`retiredUmks`, newest first). Resolves the servers it queued for.
 */
export async function resendDueRekeys({ username, statuses, pods, keyEpoch, umk, retiredUmks, adminRootSeed, irkPubHex, now = Date.now() }, deps = {}) {
  const waiting = new Set(readOutbox(username).map((i) => lower(i.serverDomain)));
  const targets = new Map(rekeyTargets(pods).map((t) => [t.serverDomain, t]));
  const newIrkSeed = irkSeedFor(umk, irkPubHex);
  // The copy is sealed to the new account key once a device sealed it again, else still to the retired one.
  const irkSeeds = [newIrkSeed, ...(retiredUmks ?? []).flatMap(allIrkSeeds)];
  const queued = [];
  for (const s of statuses ?? []) {
    const domain = lower(s.domain);
    const due = Array.isArray(s.status?.rekeyDue) ? s.status.rekeyDue : [];
    const t = targets.get(domain);
    if (!t || waiting.has(domain) || s.status?.trustedEpoch !== keyEpoch || due.length === 0) continue;
    let diskKey = null;
    if (due.includes("disk")) diskKey = await diskKeyOnFile({ username, serverDomain: domain, irkSeeds, umks: [umk, ...(retiredUmks ?? [])] }, deps).catch(() => null);
    const items = await rekeysFor(t, due, { toEpoch: keyEpoch, oldUmk: retiredUmks?.[0] ?? null, newUmk: umk, adminRootSeed, newIrkSeed, diskKey, now }, deps).catch(() => []);
    diskKey?.fill(0);
    if (!items.length) continue;
    queueServerRekeys(username, items);
    queued.push(domain);
  }
  if (queued.length) await flushServerRekeys(username, deps).catch(() => null);
  return queued;
}

/** Every account-key seed this UMK makes, in each scheme a device uses (a retired key's public half is not kept here). */
function allIrkSeeds(umk) {
  if (!(umk instanceof Uint8Array)) return [];
  return IRK_SCHEMES.flatMap((scheme) => [1, 2, 3, 4, 5, 6, 7, 8].map((v) => deriveIrkSeedInScheme(umk, scheme, v)));
}

export function queueServerRekeys(username, items) {
  writeOutbox(username, [...readOutbox(username), ...items]);
}

export function clearServerRekeys(username) {
  writeOutbox(username, []);
}

/** Posts what waits. `.com` keeping it, or refusing it as stale, empties its slot; a network failure keeps it. */
export async function flushServerRekeys(username, { fetch: f = fetch, comBase = controlApex() } = {}) {
  const left = [];
  let sent = 0;
  for (const item of readOutbox(username)) {
    let r = null;
    try {
      r = await f(`${comBase}/api/server/${encodeURIComponent(item.serverDomain)}/rekey-deposit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deposit: item.carrier }),
      });
    } catch {
      r = null;
    }
    if (r && (r.ok || r.status === 409 || r.status === 403 || r.status === 400)) {
      if (r.ok) sent++;
    } else {
      left.push(item);
    }
  }
  writeOutbox(username, left);
  return { sent, left: left.length };
}

/** The seed of the account key `irkPubHex` names, derived from `umk` in any scheme a device uses, or null. */
export function irkSeedFor(umk, irkPubHex) {
  const want = lower(irkPubHex);
  for (const scheme of IRK_SCHEMES) {
    for (let v = 1; v <= 8; v++) {
      const seed = deriveIrkSeedInScheme(umk, scheme, v);
      if (bytesToHex(ed25519.getPublicKey(seed)) === want) return seed;
    }
  }
  return null;
}

/**
 * Opens the disk key `.com` holds for each server with the old account key and seals it again to the new account
 * receive key (pq-suites.md §24), after publishing that key under the new account key. Resolves the servers that
 * still need it (no copy yet is not a failure).
 */
export async function resealDiskKeys({ username, pods, oldUmk, oldIrkPubHex, newUmk, newIrkPubHex, newIrkScheme, toEpoch, now = Date.now() }, deps = {}) {
  const f = deps.fetch ?? fetch;
  const comBase = deps.comBase ?? controlApex();
  const readFetch = deps.accountReadFetch ?? ((url, init) => accountReadFetch(url, init, { fetch: f, baseUrl: comBase, username }));
  const oldSeed = irkSeedFor(oldUmk, oldIrkPubHex);
  const newSeed = deriveIrkSeedInScheme(newUmk, newIrkScheme, 1);
  if (!oldSeed || bytesToHex(ed25519.getPublicKey(newSeed)) !== lower(newIrkPubHex)) throw new Error("the account keys do not match this change");
  await ensureAccountKem({ username, umkSeed: newUmk, irkPubHex: newIrkPubHex, irkSign: async (m) => ed25519.sign(m, newSeed), comBase, fetch: f });
  const newKem = await accountKemPublicKey(newUmk);
  const failed = [];
  for (const p of pods ?? []) {
    const serverDomain = lower(p.serverDomain);
    if (!serverDomain || p.revokedAt) continue;
    try {
      const r = await readFetch(`${comBase}/api/server/${encodeURIComponent(serverDomain)}/sealed-luks-key`, { cache: "no-store" });
      if (r.status === 404) continue;
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const sealed = hexToBytes((await r.json()).sealedKey);
      let diskKey;
      try {
        if (isHybridDeposit(sealed)) {
          // Already under the new account root (a retry): nothing to do.
          if (await openDiskDeposit({ umkSeed: newUmk, serverDomain, sealed }).then(() => true, () => false)) continue;
          diskKey = await openDiskDeposit({ umkSeed: oldUmk, serverDomain, sealed });
        } else {
          diskKey = openSealedToEd25519(sealed, oldSeed);
        }
      } catch {
        // Not this account's: nothing to do.
        continue;
      }
      const again = sealDiskDeposit({ accountKemPub: newKem, serverDomain, diskKey, issuedAt: now });
      diskKey.fill(0);
      const confirm = { serverDomain, toEpoch, sealedKeyDigestHex: bytesToHex(sha256(again)), issuedAt: now };
      const res = await f(`${comBase}/api/server/${encodeURIComponent(serverDomain)}/sealed-luks-key/rekey`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        // The copy it opened: a server that replaced it since (a new keyslot) keeps its own.
        body: JSON.stringify({ confirm, sealedKey: bytesToHex(again), signatureHex: signRekey(canonicalLuksRekeyConfirm(confirm), newSeed), replacesDigestHex: bytesToHex(sha256(sealed)) }),
      });
      if (!res.ok && res.status !== 409) throw new Error(`HTTP ${res.status}`);
    } catch {
      failed.push(serverDomain);
    }
  }
  return failed;
}

/**
 * Pairs this device again with every server it had a session on, under the same token: the change ended
 * every session. `buildPairingOrder` / `depositPairingOrder` sign with the account key this device now holds.
 */
export async function repairSessionsAfterKeyChange({ pods }, deps) {
  const failed = [];
  for (const p of pods ?? []) {
    const serverDomain = lower(p.serverDomain);
    if (!serverDomain || p.revokedAt) continue;
    const token = deps.sessionTokenFor(serverDomain);
    const identityPubKeyHex = sealingStk(serverDomain, lower(p.identityPubKey ?? ""));
    if (!token || !identityPubKeyHex) continue;
    try {
      const { pairingOrderJson } = await deps.buildPairingOrder({ serverDomain }, { token });
      await deps.depositPairingOrder({ serverDomain, identityPubKeyHex, pairingOrderJson });
    } catch {
      failed.push(serverDomain);
    }
  }
  return failed;
}
