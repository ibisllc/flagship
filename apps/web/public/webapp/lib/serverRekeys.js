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
//   * The change ends every session a server held, so every kept device pairs itself again with an
//     order signed by the new account key, under the session token it already has.

import { buildCgkRekey, buildSwkRekey, canonicalLuksRekeyConfirm, deriveIrkSeedInScheme, IRK_SCHEMES, openSealedToEd25519, sealToBox, signRekey } from "./accountKeyRotation.js";
import { ed25519, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { bytesToHex, deriveCgkFromSeed, deriveSwkFromSeed, hexToBytes } from "../keystore.js";
import { sealingStk } from "./serverPins.js";
import { accountReadFetch } from "./accountRead.js";
import { controlApex } from "./apex.js";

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
    out.push({ serverDomain, boxPub: hexToBytes(boxHex) });
  }
  return out;
}

/** Both re-keys for every server, for the hop to `toEpoch`. `adminRootSeed` is the root the servers pin after it. */
export async function buildServerRekeys({ pods, toEpoch, oldUmk, newUmk, adminRootSeed, now = Date.now() }) {
  const cgk = hexToBytes(await deriveCgkFromSeed(newUmk));
  const items = [];
  for (const t of rekeyTargets(pods)) {
    const common = { serverDomain: t.serverDomain, toEpoch, boxIdentityPub: t.boxPub, issuedAt: now, adminRootSeed };
    items.push({ serverDomain: t.serverDomain, carrier: buildCgkRekey({ ...common, cgk }) });
    const oldSwk = hexToBytes(await deriveSwkFromSeed(oldUmk, t.serverDomain));
    const newSwk = hexToBytes(await deriveSwkFromSeed(newUmk, t.serverDomain));
    items.push({ serverDomain: t.serverDomain, carrier: buildSwkRekey({ ...common, oldSwk, newSwk }) });
  }
  return items;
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
 * Opens the disk key `.com` holds for each server with the old account key and seals it again to the new
 * one. Resolves the servers that still need it (no copy yet is not a failure).
 */
export async function resealDiskKeys({ username, pods, oldUmk, oldIrkPubHex, newUmk, newIrkPubHex, newIrkScheme, toEpoch, now = Date.now() }, deps = {}) {
  const f = deps.fetch ?? fetch;
  const comBase = deps.comBase ?? controlApex();
  const readFetch = deps.accountReadFetch ?? ((url, init) => accountReadFetch(url, init, { fetch: f, baseUrl: comBase, username }));
  const oldSeed = irkSeedFor(oldUmk, oldIrkPubHex);
  const newSeed = deriveIrkSeedInScheme(newUmk, newIrkScheme, 1);
  if (!oldSeed || bytesToHex(ed25519.getPublicKey(newSeed)) !== lower(newIrkPubHex)) throw new Error("the account keys do not match this change");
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
        diskKey = openSealedToEd25519(sealed, oldSeed);
      } catch {
        // Already sealed to the new key (a retry), or not this account's: nothing to do.
        continue;
      }
      const again = sealToBox(diskKey, hexToBytes(newIrkPubHex));
      diskKey.fill(0);
      const confirm = { serverDomain, toEpoch, sealedKeyDigestHex: bytesToHex(sha256(again)), issuedAt: now };
      const res = await f(`${comBase}/api/server/${encodeURIComponent(serverDomain)}/sealed-luks-key/rekey`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ confirm, sealedKey: bytesToHex(again), signatureHex: signRekey(canonicalLuksRekeyConfirm(confirm), newSeed) }),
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
