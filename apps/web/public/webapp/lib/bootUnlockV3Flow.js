// The browser's side of a start-up unlock (pq-suites.md §30.4-§30.9): list the account's pending requests, check each under
// the boot key the STK vouches for, answer one with a reply this browser's credential signs (the share S comes from its own
// unlock wrap), and keep an unattended-start lease (O-11) deposited while the server's mode is `lease`.
// Nothing here holds the account key: every signature is this browser credential's, and a credential without the
// permission is refused before any key is opened.

import { getSession } from "./state.js";
import { holds, sessionReadToken, signSessionCommand, refreshAuthState } from "./browserSession.js";
import { openBrowserCredential, signWithBrowserCredential, wipeSecrets } from "./credential.js";
import { bootPqMaterial } from "./bootKey.js";
import { controlApex, bootOrigin } from "./apex.js";
import { tr } from "./i18n.js";
import { BOOT_SECRET_LEN, LEASE_MAX_USES, buildBootReplyV3, openUnlockWrap, sealLeaseV4, verifySecretRequestV3 } from "./bootUnlockV3.js";

/** An unattended lease lasts this long before it is deposited again. */
export const LEASE_TTL_MS = 7 * 86_400_000;
/** …and is deposited again when less than this is left. */
export const LEASE_RENEW_MS = 86_400_000;

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const coded = (code, message) => Object.assign(new Error(message ?? code), { code, userMessage: message });

export const needsUnlockPermission = () => coded("needs-unlock-permission", tr("This browser isn't allowed to approve this server's start-up. Use an admin device."));
export const staleShare = () => coded("share-stale", tr("This server's start-up key changed. Wait a moment and try again."));

/** The head's entry for `serverDomain` (the verified chain names every server's id, domain and STK). */
export function serverEntryOf(session, serverDomain) {
  const d = String(serverDomain).toLowerCase();
  return session?.authState?.body?.servers?.find((s) => String(s.domain).toLowerCase() === d) ?? null;
}

function mayUnlock(session, serverId) {
  return holds(session, `unlock:${serverId}`) || holds(session, "unlock:*");
}

/**
 * The pending requests for the account, each verified under the boot key `.com` serves for it (checked against the STK the
 * account's own chain names). Requests that fail any check are left out. `deps`: fetch, comBase, now, session.
 */
export async function fetchBootRequestsV3(deps = {}) {
  const session = deps.session ?? getSession();
  if (!session?.credential || !session.username) throw coded("no-credential", tr("Sign in to approve a server."));
  const f = deps.fetch || fetch;
  const comBase = deps.comBase || controlApex();
  const now = (deps.now || Date.now)();
  const token = await sessionReadToken(session, { fetchImpl: f, apex: comBase, now: () => now });
  const r = await f(`${comBase}/api/users/${encodeURIComponent(session.username)}/boot-requests`, { cache: "no-store", headers: { authorization: `Bearer ${token}` } });
  if (!r.ok) throw Object.assign(new Error(`boot-requests: HTTP ${r.status}`), { status: r.status });
  const rows = (await r.json()).requests ?? [];
  const out = [];
  for (const row of rows) {
    const entry = serverEntryOf(session, row.serverDomain);
    if (!entry || entry.serverId !== row.serverId) continue;
    let wire;
    try {
      const material = await (deps.pqMaterial || bootPqMaterial)(entry.domain, entry.stkEd, row.request?.bootPubHex, { fetch: f, comBase, now: () => now });
      if (!material) continue;
      wire = verifySecretRequestV3(row.request, material.bootHybridPublicKey, now);
    } catch {
      continue;
    }
    out.push({
      id: `${entry.domain}#${wire.nonce}`,
      v3: true,
      serverDomain: entry.domain,
      serverId: entry.serverId,
      purpose: "unlock-key",
      requestNonceHex: wire.nonce,
      requestIssuedAt: wire.issuedAt,
      expiresAt: wire.expiresAt,
      directoryStkPubHex: entry.stkEd,
      deviceInfo: null,
      firstContact: null,
      request: wire,
    });
  }
  return out;
}

/** This credential's share S for `entry` (its own unlock wrap, read with a signed `com.unlock-wraps-read`). */
async function readShare(session, entry, deps) {
  const f = deps.fetch || fetch;
  const comBase = deps.comBase || controlApex();
  const now = deps.now || Date.now;
  const cmd = await signSessionCommand(session, { op: "com.unlock-wraps-read", payload: { server: entry.serverId }, now, fetchImpl: f, apex: comBase });
  const r = await f(`${comBase}/api/accounts/${encodeURIComponent(session.accountId)}/unlock-wrap`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(cmd),
  });
  if (!r.ok) throw Object.assign(new Error(`unlock-wrap: HTTP ${r.status}`), { status: r.status });
  const { wrap } = await r.json();
  const secrets = await openBrowserCredential(session.credential);
  try {
    return openUnlockWrap(secrets.kemUnlockSeed, wrap, { accountId: session.accountId, serverId: entry.serverId, credId: session.credId });
  } finally {
    wipeSecrets(secrets);
  }
}

const signer = (session) => (purpose, payload) => signWithBrowserCredential(session.credential, purpose, payload);

/** Answer a verified request (§30.5): the reply carries S for the request's generation, signed by this credential. */
export async function respondUnlockV3(req, deps = {}) {
  const session = deps.session ?? getSession();
  const f = deps.fetch || fetch;
  const now = (deps.now || Date.now)();
  const entry = serverEntryOf(session, req.serverDomain);
  if (!entry || entry.serverId !== req.serverId) throw coded("wrong-server", tr("This isn't one of your servers."));
  if (!mayUnlock(session, entry.serverId)) throw needsUnlockPermission();
  const { share, wrap } = await readShare(session, entry, deps);
  try {
    if (wrap.shareGen !== req.request.shareGen) throw staleShare();
    const reply = await buildBootReplyV3(
      { kind: "unlock", accountId: session.accountId, serverId: entry.serverId, request: req.request, signer: session.credId, secret: share, issuedAt: now },
      signer(session),
    );
    const bootBase = deps.bootBase || bootOrigin();
    const r = await f(`${bootBase}/api/boot/unlock/reply`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ serverId: entry.serverId, nonce: req.request.nonce, reply }),
    });
    if (!(r.status === 200 || r.status === 201 || r.status === 204)) {
      const txt = await r.text().catch(() => "");
      throw Object.assign(new Error(`post boot reply failed: ${r.status} ${txt}`.trim()), { status: r.status, body: txt });
    }
  } finally {
    share.fill(0);
  }
  if (entry.unlockMode === "lease") {
    try {
      await ensureLeaseDeposited(session, req.serverDomain, deps);
    } catch (e) {
      console.warn("[unlock] lease not deposited:", e?.message || e);
    }
  }
  return { ok: true };
}

const leaseMarkKey = (serverId) => `lease-v4:${serverId}`;

/**
 * O-11: while the server's `unlockMode` is `lease` and this credential holds `lease:<server>`, keep one lease at `.com`
 * for the current head and share generation. A lease is made again when the head's version or the share generation moved
 * (the box refuses a lease that names another projection) or when under a day is left. Returns `"deposited"`, `"current"`
 * or `"not-applicable"`.
 */
export async function ensureLeaseDeposited(session, serverDomain, deps = {}) {
  const entry = serverEntryOf(session, serverDomain);
  if (!entry || entry.unlockMode !== "lease" || !holds(session, `lease:${entry.serverId}`) || !mayUnlock(session, entry.serverId)) return "not-applicable";
  const f = deps.fetch || fetch;
  const comBase = deps.comBase || controlApex();
  const now = (deps.now || Date.now)();
  const kv = deps.kv ?? (await import("../keystore.js").then((m) => ({ get: m.kvGet, put: m.kvPut })));
  const head = session.authState;
  const mark = await kv.get(leaseMarkKey(entry.serverId)).catch(() => null);
  const { share, wrap } = await readShare(session, entry, deps);
  try {
    if (mark && mark.authVersion === head.body.version && mark.shareGen === wrap.shareGen && mark.expiresAt - now > LEASE_RENEW_MS) return "current";
    const material = await (deps.pqMaterial || bootPqMaterial)(entry.domain, entry.stkEd, deps.bootPubHex ?? (await bootPubOf(entry, f, comBase)), { fetch: f, comBase, now: () => now });
    if (!material) throw coded("box-has-no-v3", tr("This server hasn't published its start-up key yet."));
    const leaseId = toHex(crypto.getRandomValues(new Uint8Array(16)));
    const lease = await sealLeaseV4(
      {
        accountId: session.accountId, serverId: entry.serverId, leaseKemPub: material.leaseKemPublicKey, leaseId, shareGen: wrap.shareGen,
        credId: session.credId, authVersion: head.body.version, projHash: head.stateHash, share,
        issuedAt: now, expiresAt: now + LEASE_TTL_MS, maxUses: LEASE_MAX_USES,
      },
      signer(session),
    );
    const bootBase = deps.bootBase || bootOrigin();
    const r = await f(`${bootBase}/api/boot/unlock/lease/${encodeURIComponent(entry.domain)}`, {
      method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ lease }),
    });
    if (!r.ok) throw Object.assign(new Error(`lease deposit failed: ${r.status} ${await r.text().catch(() => "")}`.trim()), { status: r.status });
    await kv.put(leaseMarkKey(entry.serverId), { authVersion: head.body.version, shareGen: wrap.shareGen, expiresAt: lease.expiresAt });
    return "deposited";
  } finally {
    share.fill(0);
  }
}

async function bootPubOf(entry, f, comBase) {
  const r = await f(`${comBase}/api/server/${encodeURIComponent(entry.domain)}/boot-key`, { cache: "no-store" });
  const b = r.ok ? await r.json() : null;
  const hex = b?.binding?.bootPubHex;
  if (typeof hex !== "string") throw coded("box-has-no-v3", tr("This server hasn't published its start-up key yet."));
  return hex;
}

/** Re-deposit for every `lease`-mode server of the session (call after a head refresh or on the renewal tick). */
export async function tickLeaseDeposits(session, deps = {}) {
  let fresh = session;
  try {
    Object.assign(session, await refreshAuthState(session, { fetchImpl: deps.fetch || fetch, apex: deps.comBase || controlApex(), now: deps.now || Date.now }));
    fresh = session;
  } catch {
    /* keep the head we have */
  }
  const out = {};
  for (const s of fresh.authState?.body?.servers ?? []) {
    if (s.unlockMode !== "lease") continue;
    try {
      out[s.domain] = await ensureLeaseDeposited(fresh, s.domain, deps);
    } catch (e) {
      out[s.domain] = e?.code || "failed";
    }
  }
  return out;
}

export { BOOT_SECRET_LEN, fromHex };
