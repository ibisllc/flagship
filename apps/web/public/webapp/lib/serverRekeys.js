// What the servers hold from the old account key, replaced after a change (docs/account-key-rotation.md
// "Servers"). Mirrors Android ServerRekeys.kt and iOS ServerRekeys.swift.
//
//   * The gossip key (CGK) and each server's workload key (SWK) come from the account key. The admin
//     browser that changed it sends each server both, derived from the new account key, sealed to the
//     server and signed by the admin root (`flagship/cgk-rekey/v1`, `flagship/swk-rekey/v1`), through
//     `.com`'s re-key lane, which keeps them for a server that is off. They wait in an outbox here until
//     `.com` took them.
//   * The disk key's backup copy and its keyslot are the server's own work at the change (keyd); no browser reads
//     `.com`'s copy (pq-suites.md §31.2).
//   * The change ends every session a server held, so every kept device pairs itself again with an
//     order signed by the new account key, under the session token it already has.
//   * A re-key lost on the way (this browser closed after `.com` took the change, before the outbox held
//     them) is rebuilt from what each server still reports due (`resendDueRekeys`).

import { buildCgkRekey, buildSwkRekey } from "./accountKeyRotation.js";
import { deriveCgkFromSeed, deriveSwkFromSeed, hexToBytes } from "../keystore.js";
import { sealingStk } from "./serverPins.js";
import { controlApex } from "./apex.js";
import { fetchVerifiedBoxKem } from "./boxKem.js";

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
 * STK this browser pinned). A family it cannot build (the disk: the server's own) is left out.
 */
async function rekeysFor(t, families, { toEpoch, oldUmk, newUmk, adminRootSeed, now }, deps = {}) {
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
  return out;
}

/** Every re-key for every server, for the hop to `toEpoch`. `adminRootSeed` is the root the servers pin after it. */
export async function buildServerRekeys({ pods, toEpoch, oldUmk, newUmk, adminRootSeed, now = Date.now() }, deps = {}) {
  const items = [];
  for (const t of rekeyTargets(pods)) {
    try {
      items.push(...(await rekeysFor(t, ["cgk", "swk"], { toEpoch, oldUmk, newUmk, adminRootSeed, now }, deps)));
    } catch {
      // No verified receive key for this server yet: it keeps reporting the re-keys due, and resendDueRekeys sends them.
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
export async function resendDueRekeys({ username, statuses, pods, keyEpoch, umk, retiredUmks, adminRootSeed, now = Date.now() }, deps = {}) {
  const waiting = new Set(readOutbox(username).map((i) => lower(i.serverDomain)));
  const targets = new Map(rekeyTargets(pods).map((t) => [t.serverDomain, t]));
  const queued = [];
  for (const s of statuses ?? []) {
    const domain = lower(s.domain);
    const due = Array.isArray(s.status?.rekeyDue) ? s.status.rekeyDue : [];
    const t = targets.get(domain);
    if (!t || waiting.has(domain) || s.status?.trustedEpoch !== keyEpoch || due.length === 0) continue;
    const items = await rekeysFor(t, due, { toEpoch: keyEpoch, oldUmk: retiredUmks?.[0] ?? null, newUmk: umk, adminRootSeed, now }, deps).catch(() => []);
    if (!items.length) continue;
    queueServerRekeys(username, items);
    queued.push(domain);
  }
  if (queued.length) await flushServerRekeys(username, deps).catch(() => null);
  return queued;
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
