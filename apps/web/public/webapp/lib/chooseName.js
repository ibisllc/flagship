// "Choose your own account name" at sign-up (owner decision 2026-11-23).
//
// `.com` has no free choice of name at sign-up: an account opens under a name it suggested. So the webapp opens the
// account under the suggested name as always, then at once runs the paid rename (`POST /api/account/name-change`,
// packages/control-plane/src/nameChange.ts) to the name the person chose, paid with a name code or with ten $1
// vouchers bought by card. To the person it looks like naming the account before it exists. `.com`'s rename moves
// the account's rows and its names-registry entry (a sign-up rename releases the suggested name at once); what it
// can't move is anything signed over the old name, so this device then:
//   1. keeps its device key (derived from the old name) as a stored key under the new name;
//   2. mints its device grant again under the new name (admin root) and revokes the old one (IRK);
//   3. puts the account profile and its own device profile again, encrypted and signed for the new name;
//   4. moves this browser's copy of the account (keys, profile records) to the new name, and mints a read token.
// Only after that may the admin root's quantum-safe binding run (adminSigning.js waits while a choice is pending:
// a binding under the suggested name would make `.com` refuse the rename) and the voi.ci intro show.
//
// A name held for a `.com` holder (nameDibs.ts) is claimed the same way, at sign-up only: once the account is open
// under the suggested name, the person proves they control `<name>.com` (the dibs challenge, signed with this
// account's key, published as a DNS TXT record or a file on the site), and the rename is then the $20 dibs claim
// (twenty vouchers, a dibs voucher code, or the owner's name grant).
//
// A small record (`flagship.nameChoice.v1`) survives a reload, a crash and the trip to Stripe's page, so the choice
// is finished (or dropped, keeping the suggested name) at the next unlock. Nothing paid is lost: `.com` puts a code
// or the vouchers back when the rename fails, and bought vouchers stay in the account's wallet.

import { controlApex } from "./apex.js";
import { sha256Hex } from "./voiciCore.js";
import { renamedServerName } from "./accountRenamed.js";

export { renamedServerName };
import { canonicalNameChangeBytes } from "./nameChange.js";
import { nameProblemText, nameTakenText, voiciNameProblem } from "./nameRules.js";
import { currentLanguage, dateLocale, tr } from "./i18n.js";

/** The smallest voucher pack ($10). A dearer name (the $20 dibs claim) takes as many packs as it needs. */
export const NAME_PACK_UNITS = 10;
export const NAME_CHOICE_KEY = "flagship.nameChoice.v1";
const SCOPES = ["browse", "install-service", "vibe-code", "add-device", "manage-services", "revoke-others", "admin", "view-directory"];

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const enc = (parts) => new TextEncoder().encode(parts.join("|"));

// ── the pending record ───────────────────────────────────────────────────────

function store(storage) {
  try {
    return storage ?? globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

/** The pending choice `{suggested, wanted, method, stage, deviceId, oldGrantId}`, or null. */
export function loadNameChoice(storage) {
  try {
    const v = JSON.parse(store(storage)?.getItem(NAME_CHOICE_KEY) ?? "null");
    return v && typeof v.suggested === "string" && typeof v.wanted === "string" ? v : null;
  } catch {
    return null;
  }
}

export function saveNameChoice(rec, storage) {
  try {
    // A name code is a bearer secret: it stays in memory, never in storage.
    const { code: _code, ...kept } = rec;
    store(storage)?.setItem(NAME_CHOICE_KEY, JSON.stringify(kept));
  } catch {
    /* storage blocked: the choice then lives only for this page */
  }
  return rec;
}

export function clearNameChoice(storage) {
  try {
    store(storage)?.removeItem(NAME_CHOICE_KEY);
  } catch {
    /* nothing kept */
  }
}

/** True while a choice for `username` (either name) is not finished: nothing may bind its keys to that name yet. */
export function nameChoicePendingFor(username, storage) {
  const p = loadNameChoice(storage);
  const u = String(username ?? "").toLowerCase();
  return !!p && !!u && (p.suggested === u || p.wanted === u);
}

// ── a name set aside by the owner (packages/control-plane/src/nameGrant.ts) ──

export const NAME_GRANT_KEY = "flagship.nameGrant.v1";
export const NAME_GRANT_PATH = "/app/choose-name";

/** `https://<apex>/app/choose-name#n=<name>&g=<code>&e=<expiresAt>[&f=1]` → `{name, code, expiresAt, paid}`, or null. */
export function parseNameGrantLink(href) {
  try {
    const u = new URL(href);
    if (u.pathname.replace(/\/+$/, "") !== NAME_GRANT_PATH) return null;
    const f = new URLSearchParams(u.hash.replace(/^#/, ""));
    const name = String(f.get("n") ?? "").trim().toLowerCase();
    const code = String(f.get("g") ?? "").trim();
    const expiresAt = Number(f.get("e"));
    if (!name || voiciNameProblem(name) || !code || !Number.isSafeInteger(expiresAt)) return null;
    return { name, code, expiresAt, paid: f.get("f") === "1" };
  } catch {
    return null;
  }
}

/** On load: keep a grant link for after the sign-up or unlock (this tab only) and take it off the address bar. */
export function stashNameGrantFromLocation(loc = globalThis.location, hist = globalThis.history, session = globalThis.sessionStorage) {
  const g = parseNameGrantLink(loc?.href ?? "");
  if (!g) return null;
  try {
    session?.setItem(NAME_GRANT_KEY, JSON.stringify(g));
    hist?.replaceState({}, "", "/");
  } catch {
    /* storage blocked: the link can be opened again */
  }
  return g;
}

export function peekNameGrant(session = globalThis.sessionStorage) {
  try {
    const g = JSON.parse(session?.getItem(NAME_GRANT_KEY) ?? "null");
    return g && typeof g.name === "string" && typeof g.code === "string" && typeof g.expiresAt === "number" ? g : null;
  } catch {
    return null;
  }
}

export function forgetNameGrant(session = globalThis.sessionStorage) {
  try {
    session?.removeItem(NAME_GRANT_KEY);
  } catch {
    /* nothing kept */
  }
}

const grantWire = (g) => (g ? { nameGrant: { code: g.code, expiresAt: g.expiresAt } } : {});

// ── sentences ───────────────────────────────────────────────────────────────

/** The account's public address before its name. A domain: never translated. */
export const ADDRESS_PREFIX = "voi.ci/";

/** What the person typed or pasted, without a leading `https://voi.ci/` (scheme optional, any case). */
export function stripAddressPrefix(typed) {
  const raw = String(typed ?? "");
  let rest = raw.replace(/^\s+/, "");
  const lower = (s) => s.toLowerCase();
  for (const scheme of ["https://", "http://"]) {
    if (lower(rest).startsWith(scheme) && lower(rest.slice(scheme.length)).startsWith(ADDRESS_PREFIX)) rest = rest.slice(scheme.length);
  }
  return lower(rest).startsWith(ADDRESS_PREFIX) ? rest.slice(ADDRESS_PREFIX.length) : raw;
}

/** The sentence for a typed name that can't be one, or null (the local check; `.com` has the last word). */
export function localNameProblem(raw) {
  const p = voiciNameProblem(String(raw ?? "").trim());
  return p ? nameProblemText(p) : null;
}

export function heldDate(ms) {
  try {
    return new Date(ms).toLocaleDateString(dateLocale(), { year: "numeric", month: "long", day: "numeric" });
  } catch {
    return new Date(ms).toISOString().slice(0, 10);
  }
}

/**
 * The sentence for a refusal of the chosen name or its payment. `kept` is the name the account keeps; `paidWith` is
 * "vouchers" or "code" once something was paid (it is not lost: say so); `paidUnits` is how many $1 vouchers were
 * spent ($10 for a name, $20 for a dibs claim).
 */
export function nameChoiceRefusalText(body, { wanted = "", kept = "", paidWith = null, paidUnits = NAME_PACK_UNITS, existing = false } = {}) {
  const code = body?.code ?? "";
  if (existing && ["rename-unavailable", "has-servers", "cooldown", "demo", "other-devices"].includes(code)) {
    return tr("Open this link when you create your account.");
  }
  switch (code) {
    case "cooldown":
      return tr("You can change your account name once every 30 days. Your account keeps the name {0}.", kept);
    case "demo":
      return tr("A demo account can't change its name.");
    case "voici-drafts-pending":
      return tr("Publish or discard the posts waiting for your voi.ci page first. Your account keeps the name {0}.", kept);
    case "grant-expired":
      return tr("This link has expired. Ask for a new one.");
    case "grant-invalid":
    case "grant-used":
      return tr("This link doesn't work any more. Ask for a new one.");
    case "invalid":
      return nameProblemText(body?.problem);
    case "taken":
    case "offered":
    case "same-name":
      return nameTakenText();
    case "dibs-held":
      return heldStatusText(wanted, body);
    case "dibs-used":
      return nameTakenText();
    case "code-invalid":
    case "code-wrong-kind":
    case "code-needs-dibs":
      return tr("That voucher code isn't valid for an account name.");
    case "code-used":
      return tr("That voucher code was already used.");
    case "cancelled":
      return tr("Payment cancelled. Your account keeps the name {0}.", kept);
    case "pay-failed":
      return tr("The payment didn't go through. Your account keeps the name {0}.", kept);
    default:
      return paidWith === "vouchers"
        ? tr("The name change didn't go through. Your account keeps the name {0}, and your {1} stays in your account as vouchers.", kept, `$${paidUnits}`)
        : tr("The name change didn't go through. Your account keeps the name {0}, and your voucher code still works.", kept);
  }
}

// ── the held-name status line and its "Why?" (a name held for a .com holder: nameDibs.ts) ────────────────────

/** Where people write about a held name. */
export const SUPPORT_EMAIL = "support@flagshipserver.com";

/** The `.com` that holds `name`: the one `.com` named (maybe the de-hyphenated label), else `<name>.com`. */
export function heldDomain(name, body) {
  const d = typeof body?.domain === "string" ? body.domain.trim().toLowerCase() : "";
  return d || `${String(name ?? "").toLowerCase()}.com`;
}

/** The status line under the field for a held name (a `dibs-held` answer). */
export function heldStatusText(name, body) {
  const domain = heldDomain(name, body);
  if (body?.checked === false) return tr("Couldn't check {0} just now. Try again in a minute.", domain);
  return typeof body?.heldUntil === "number"
    ? tr("Held for the owner of {0} until {1}.", domain, heldDate(body.heldUntil))
    : tr("Held for the owner of {0}.", domain);
}

/** The "Why is {name} held?" sheet's sentences. */
export function heldWhyText(name, body) {
  const domain = heldDomain(name, body);
  return {
    title: tr("Why is {0} held?", name),
    rule: typeof body?.heldUntil === "number"
      ? tr("Until {0}, a Flagship name that matches a registered .com is kept for whoever controls that domain. Then it opens to everyone.", heldDate(body.heldUntil))
      : tr("For a limited time, a Flagship name that matches a registered .com is kept for whoever controls that domain. Then it opens to everyone."),
    yoursTitle: tr("Is this name yours?"),
    yours: tr("If {0} is yours, it's your own name, or you have another good reason, email support@flagshipserver.com before you create your account. Say which name you want and why. If we can, we'll send a link that sets it aside for you.", domain),
  };
}

/** `mailto:` for "Email us", subject and body in the person's language. */
export function heldMailto(name) {
  const subject = tr("Account name: {0}", name);
  const body = tr("Name I want: {0}", name) + "\n" + tr("Why:") + "\n";
  return `mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

const SITE_PATHS = { es: "es", fr: "fr", de: "de", "pt-BR": "pt-br", ja: "ja", "zh-Hans": "zh-hans" };

/**
 * True when the person can prove the hold away at sign-up: `.com` could check it and it is held by `<name>.com`
 * itself (a dibs claim is for the name as typed; a hold by the de-hyphenated `.com` is lifted only by a name grant).
 */
export function canProveHold(name, body) {
  const n = String(name ?? "").toLowerCase();
  return !!n && body?.checked !== false && heldDomain(n, body) === `${n}.com`;
}

/** The sentence for a refused dibs start or check (`.com`'s `code`, nameDibs.ts), or null for the generic one. */
export function dibsRefusalText(err, name) {
  const domain = `${String(name ?? "").toLowerCase()}.com`;
  switch (err?.code) {
    case "no-proof":
      return tr("We couldn't find the code yet. DNS changes can take a few minutes, then tap Check now again.");
    case "proven-elsewhere":
      return tr("Another account has already proven it owns {0}.", domain);
    case "lookup-failed":
      return tr("Couldn't check {0} just now. Try again in a minute.", domain);
    case "taken":
      return nameTakenText();
    default:
      return null;
  }
}

/** The site's ".com dibs" page in the person's language (English at the root). */
export function dibsPageUrl(lang = currentLanguage()) {
  const p = SITE_PATHS[lang];
  return `https://flagshipserver.com/${p ? `${p}/` : ""}dibs`;
}

/**
 * The precheck while typing: `.com`'s quote without a username (control-plane nameChange.ts). Resolves to
 * `{state: "open"}`, `{state: "held", body}` (a `dibs-held` answer, `body.checked === false` when its lookup failed),
 * `{state: "refused", body}` (taken, invalid, a bad link …) or `{state: "unknown"}` when `.com` couldn't answer it (an
 * older `.com` refuses the shape, or the network is down): the name is then checked at Pay, as before.
 */
export async function precheckName(name, io, grant = null) {
  try {
    const r = await io.fetch(`${io.apex ?? controlApex()}/api/account/name-change/quote`, {
      method: "POST",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ newUsername: name, ...grantWire(grant && grant.name === name ? grant : null) }),
      signal: io.signal,
    });
    if (!r.ok) return { state: "unknown" };
    const body = await json(r);
    if (body?.available === true) return { state: "open", body };
    if (body?.available !== false) return { state: "unknown" };
    if (body.code === "dibs-held") return { state: "held", body };
    if (body.code === "has-servers" || body.code === "same-name") return { state: "unknown" };
    return { state: "refused", body };
  } catch {
    return { state: "unknown" };
  }
}

/** The grant this choice carries, only while it is for the chosen name (it opens nothing else). */
function grantFor(rec) {
  return rec.grant && rec.grant.name === rec.wanted ? rec.grant : null;
}

/** Refusals the person can fix on the same screen (another name, another code); the rest end the choice. */
export function isFixableRefusal(code) {
  return ["invalid", "taken", "offered", "same-name", "dibs-held", "dibs-used", "code-invalid", "code-wrong-kind", "code-needs-dibs", "code-used"].includes(code);
}

// ── .com ────────────────────────────────────────────────────────────────────

async function json(r) {
  return r.json().catch(() => ({}));
}

/** `POST /api/account/name-change/quote` (public; the account must exist). */
export async function quoteName(oldName, newName, io, grant = null) {
  const r = await io.fetch(`${io.apex ?? controlApex()}/api/account/name-change/quote`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: oldName, newUsername: newName, ...grantWire(grant) }),
  });
  const body = await json(r);
  if (!r.ok) return { available: false, code: body?.code ?? "rename-failed" };
  return body;
}

/** What a 0.5 name row holds where an account key was: SHA-256("flagship/no-account-key/v1|" ‖ accountId), hex. */
export function noAccountKeyMarker(accountId) {
  return sha256Hex(new TextEncoder().encode(`flagship/no-account-key/v1|${accountId}`));
}

/**
 * `POST /api/account/name-change`, paid by `{voucherCode}` or `{vouchers}`. A 0.5 account (`io.signRenameCommand`)
 * sends a `com.account-rename` command its credential signs; an older account a request signed by its admin root.
 */
export async function renameOnCom({ aidPubHex, oldName, newName, payment, grant = null, op = null }, io) {
  if (io.signRenameCommand) {
    const opId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
    const command = await io.signRenameCommand({ from: oldName, to: newName, opId });
    const r = await io.fetch(`${io.apex ?? controlApex()}/api/account/name-change`, {
      method: "POST",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ command, ...payment, ...grantWire(grant), ...(op ? { op } : {}) }),
    });
    const body = await json(r);
    return r.ok ? { ok: true, body } : { ok: false, status: r.status, body };
  }
  const request = { aidPubHex: aidPubHex.toLowerCase(), oldUsername: oldName, newUsername: newName, issuedAt: io.now() };
  const signature = hex(await io.signAdmin(canonicalNameChangeBytes(request)));
  const r = await io.fetch(`${io.apex ?? controlApex()}/api/account/name-change`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ request, signature, ...payment, ...grantWire(grant), ...(op ? { op } : {}) }),
  });
  const body = await json(r);
  return r.ok ? { ok: true, body } : { ok: false, status: r.status, body };
}

/** The founding device's grant canonical bytes (openAccount.js signs the same shape). */
export function canonicalGrantBytes(g) {
  return enc(["flagship/device-capability-grant/v2", g.grantId, g.username, g.deviceId, g.devicePubHex, g.scopes.join(","), g.issuedAt, g.expiresAt]);
}

export function canonicalGrantRevokeBytes(r) {
  return enc(["flagship/revoke-device-capability-grant/v1", r.grantId, r.username, r.reason, r.issuedAt]);
}

/**
 * Everything `.com`'s rename leaves signed over the old name, done again for the new one (header, steps 1 to 4).
 * Safe to run twice (a resume after a crash): the key is stored again, a second grant is harmless, a revoked grant
 * stays revoked, and a profile already readable under the new name is left alone.
 */
export async function settleRenamedAccount({ oldName, newName, deviceId, oldGrantId, oldGrantIds = [], carry = null }, io) {
  // A 0.5 account: its credentials and chain name the accountId, which a rename keeps; only this browser's copy moves.
  if (io.credentialAccount) {
    await io.moveLocalAccount(oldName, newName);
    await io.mintReadToken(newName);
    return;
  }
  const umk = io.session.umk;
  // 1. The key `.com` registered was derived from the old name.
  const seed = await io.deriveAccountDeviceSeed(umk, oldName, deviceId);
  await io.persistAccountDeviceSeed(umk, newName, deviceId, seed);
  const deviceKey = await io.deriveAccountDeviceKey(umk, newName, deviceId);
  const apex = io.apex ?? controlApex();
  // 2. A grant that verifies under the new name, then the old one revoked (.com's admin check takes the first grant
  //    it finds for the device key, so the broken one must not stay).
  const issuedAt = io.now();
  const grant = {
    grantId: io.randomUUID(),
    username: newName,
    deviceId,
    devicePubHex: hex(deviceKey.publicKey),
    scopes: SCOPES,
    issuedAt,
    expiresAt: issuedAt + 90 * 24 * 3_600_000,
  };
  const minted = await io.fetch(`${apex}/api/users/${encodeURIComponent(newName)}/device-grants`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grant: { grantId: grant.grantId, username: newName, deviceId, devicePubKey: grant.devicePubHex, scopes: SCOPES, issuedAt, expiresAt: grant.expiresAt },
      signature: hex(await io.signAdmin(canonicalGrantBytes(grant))),
    }),
  });
  if (!minted.ok) throw new Error(`device grant (${minted.status})`);
  for (const id of [...new Set([oldGrantId, ...oldGrantIds].filter(Boolean))]) {
    const revoke = { grantId: id, username: newName, reason: "replaced", issuedAt: io.now() };
    const r = await io.fetch(`${apex}/api/users/${encodeURIComponent(newName)}/device-grants/revoke`, {
      method: "POST",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request: revoke, signature: hex(await io.signIrk(canonicalGrantRevokeBytes(revoke))) }),
    });
    if (!r.ok && r.status !== 404) throw new Error(`grant revoke (${r.status})`);
  }
  // 3. The two profiles, readable and signed under the new name.
  const profile = { accountId: newName, deviceId };
  await io.reputProfiles({ oldName, newName, profile });
  // 4. This browser's copy, and a read token for the new name.
  await io.moveLocalAccount(oldName, newName);
  await io.mintReadToken(newName);
  // 5. Every other device's grant was signed over the old name too: sign each again under the new one, same key and
  //    scopes. An admin grant takes the admin root, any other the account key (as .com checks them).
  if (io.listDeviceGrants) await remintOtherDeviceGrants({ newName, deviceId, before: issuedAt }, io);
  // 6. The server order names the account: `.com` dropped it with the rename, so the same order is signed again under
  //    the new name. Best effort: without it the servers fall back to their default order until the next drag.
  if (io.resignServerOrder) await io.resignServerOrder(oldName, newName).catch(() => null);
  // 7. What `.com` dropped or left under the old names, read before the rename (`carry`): each server's serving
  //    setting is signed again under the new name (its first lease with it), and the direct-access and direct-name
  //    orders again for the new server names and the derived names that end in the new account name. Best effort,
  //    one at a time: a server keeps the default setting (no time limit) until its policy arrives.
  if (carry) await reissueCarried(carry, { oldName, newName }, io);
  // 8. The voi.ci page's index and the sealed Messages state and call hours name the account: signed and sealed again
  //    under the new name (lib/voiciOwner.js carryVoiciToNewName). Best effort.
  if (io.carryVoici) await io.carryVoici(oldName, newName).catch(() => null);
  // 9. Quantum-safe: the admin root's key binding names the account, and each server's assurance-policy chain was
  //    signed under the old name. The binding is signed again (same ML-DSA key) and each chain carried to the new name
  //    (lib/renameQuantumSafe.js); a strict server stays strict meanwhile. Best effort: a chain left waits for the
  //    next settle or an admin phone.
  if (io.carryQuantumSafe) await io.carryQuantumSafe(oldName, newName).catch(() => null);
}

// ── what the rename drops, signed again ─────────────────────────────────────

/**
 * The records to carry, read under the old name before the rename: `{serving: [...], direct: {apex, servers, names}}`
 * as `.com` serves them, cut to what {@link carriedOrders} needs so the saved choice stays small.
 */
export function carryOf({ serving = null, direct = null } = {}) {
  const policies = (Array.isArray(serving) ? serving : [])
    .map((row) => ({ serverDomain: String(row?.serverDomain ?? "").toLowerCase(), record: row?.policy?.record ?? null }))
    .filter((x) => x.serverDomain && x.record && typeof x.record === "object")
    .map((x) => ({
      serverDomain: x.serverDomain,
      box: x.record.box,
      regGen: x.record.regGen,
      policyGen: x.record.policyGen,
      grace: x.record.grace,
      onLapse: x.record.onLapse,
    }));
  const servers = (Array.isArray(direct?.servers) ? direct.servers : [])
    .filter((s) => s?.on === true && typeof s.serverDomain === "string")
    .map((s) => ({ serverDomain: s.serverDomain.toLowerCase(), addresses: s.addresses ?? [], prefixes: s.prefixes ?? [], port: s.port ?? 443 }));
  const names = (Array.isArray(direct?.names) ? direct.names : [])
    .filter((n) => n?.kind === "derived" && n.enabled === true && typeof n.name === "string" && typeof n.serverDomain === "string")
    .map((n) => ({ name: n.name.toLowerCase(), serverDomain: n.serverDomain.toLowerCase(), addresses: n.addresses ?? [], caa: n.caa === "off" ? "off" : "pin" }));
  return { policies, direct: { apex: typeof direct?.apex === "string" ? direct.apex : null, servers, names } };
}

/** The derived direct name `<slug>--<old>.<apex>` → `<slug>--<new>.<apex>`, or null for any other name. */
export function renamedDirectName(name, oldName, newName) {
  const n = String(name ?? "").toLowerCase();
  const dot = n.indexOf(".");
  if (dot < 0) return null;
  const label = n.slice(0, dot);
  const suffix = `--${String(oldName).toLowerCase()}`;
  if (!label.endsWith(suffix) || label.length === suffix.length) return null;
  return `${label.slice(0, -suffix.length)}--${String(newName).toLowerCase()}${n.slice(dot)}`;
}

/**
 * The orders to sign again under the new name, from a {@link carryOf} record: `{policies, access, names}`. Each
 * policy is the old setting for the server's new name (policyGen one above the old, so a box still holding the old
 * one takes it); `access` and `names` are unsigned direct orders dated `now`. Anything not under the old name is left.
 */
export function carriedOrders(carry, { oldName, newName, now }) {
  const policies = [];
  for (const p of carry?.policies ?? []) {
    const serverDomain = renamedServerName(p.serverDomain, oldName, newName);
    if (!serverDomain || !Number.isSafeInteger(p.regGen) || !Number.isSafeInteger(p.policyGen)) continue;
    policies.push({ serverDomain, view: { boxPub: p.box, regGen: p.regGen, policyGen: p.policyGen }, grace: p.grace, onLapse: p.onLapse });
  }
  const access = [];
  for (const s of carry?.direct?.servers ?? []) {
    const serverDomain = renamedServerName(s.serverDomain, oldName, newName);
    if (!serverDomain) continue;
    access.push({ serverDomain, enabled: true, addresses: [...s.addresses], prefixes: [...s.prefixes], port: s.port, issuedAt: now });
  }
  const names = [];
  for (const n of carry?.direct?.names ?? []) {
    const serverDomain = renamedServerName(n.serverDomain, oldName, newName);
    const name = renamedDirectName(n.name, oldName, newName);
    if (!serverDomain || !name) continue;
    names.push({ name, serverDomain, enabled: true, addresses: [...n.addresses], caa: n.caa, issuedAt: now });
  }
  return { policies, access, names };
}

async function reissueCarried(carry, { oldName, newName }, io) {
  const { policies, access, names } = carriedOrders(carry, { oldName, newName, now: io.now() });
  for (const p of policies) if (io.reissueServingPolicy) await io.reissueServingPolicy(p, newName).catch(() => null);
  for (const o of access) if (io.reorderDirectAccess) await io.reorderDirectAccess(o, newName).catch(() => null);
  for (const o of names) if (io.reorderDirectName) await io.reorderDirectName(o, newName, carry.direct?.apex ?? null).catch(() => null);
}

/** Re-signs, under `newName`, each live grant of another device issued before `before`. Returns how many. */
export async function remintOtherDeviceGrants({ newName, deviceId, before }, io) {
  const apex = io.apex ?? controlApex();
  const own = String(deviceId).toLowerCase();
  let done = 0;
  for (const g of await io.listDeviceGrants(newName)) {
    const id = String(g?.deviceId ?? "").toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(id) || id === own || !(g.issuedAt < before)) continue;
    if (!Array.isArray(g.scopes) || g.scopes.length === 0 || !/^[0-9a-f]{64}$/.test(g.devicePubHex ?? "")) continue;
    const admin = g.scopes.includes("admin");
    // .com keeps one live grant per device: the old one goes first (an admin grant replaces it itself).
    if (!admin) {
      const revoke = { grantId: g.grantId, username: newName, reason: "replaced", issuedAt: io.now() };
      const r = await io.fetch(`${apex}/api/users/${encodeURIComponent(newName)}/device-grants/revoke`, {
        method: "POST",
        cache: "no-store",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ request: revoke, signature: hex(await io.signIrk(canonicalGrantRevokeBytes(revoke))) }),
      });
      if (!r.ok && r.status !== 404) throw new Error(`grant revoke (${r.status})`);
    }
    const issuedAt = io.now();
    const grant = {
      grantId: io.randomUUID(),
      username: newName,
      deviceId: id,
      devicePubHex: g.devicePubHex.toLowerCase(),
      scopes: g.scopes,
      issuedAt,
      expiresAt: Math.max(issuedAt + 24 * 3_600_000, Number(g.expiresAt) || 0),
    };
    const bytes = canonicalGrantBytes(grant);
    const minted = await io.fetch(`${apex}/api/users/${encodeURIComponent(newName)}/device-grants`, {
      method: "POST",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant: { grantId: grant.grantId, username: newName, deviceId: id, devicePubKey: grant.devicePubHex, scopes: grant.scopes, issuedAt, expiresAt: grant.expiresAt },
        signature: hex(await (admin ? io.signAdmin(bytes) : io.signIrk(bytes))),
      }),
    });
    if (!minted.ok) throw new Error(`device grant (${minted.status})`);
    done++;
  }
  return done;
}

// ── the whole choice ────────────────────────────────────────────────────────

/**
 * Finishes (or starts paying for) the choice in `rec` for the account opened as `rec.suggested`. Returns one of
 * `{ok:true, name}`, `{ok:false, refusal, fixable}` (the account keeps `rec.suggested`), or `{redirected:true}` (off
 * to Stripe; the choice resumes after the unlock).
 */
export async function claimChosenName(rec, io) {
  const kept = rec.suggested;
  const buyPack = async (next) => {
    saveNameChoice({ ...next, stage: "paying" }, io.storage);
    let url;
    try {
      ({ url } = await io.buyPack(NAME_PACK_UNITS));
    } catch {
      clearNameChoice(io.storage);
      return { ok: false, code: "pay-failed", fixable: false, refusal: nameChoiceRefusalText({ code: "pay-failed" }, { kept }) };
    }
    io.navigate(url);
    return { redirected: true };
  };
  const fail = (body, paidWith = null) => {
    const code = body?.code ?? "rename-failed";
    const fixable = isFixableRefusal(code);
    if (!fixable) clearNameChoice(io.storage);
    return { ok: false, code, fixable, refusal: nameChoiceRefusalText(body, { wanted: rec.wanted, kept, paidWith, paidUnits: rec.units ?? NAME_PACK_UNITS, existing: rec.existing === true }) };
  };
  saveNameChoice(rec, io.storage);

  if (rec.stage !== "paying") {
    const q = await quoteName(kept, rec.wanted, io, grantFor(rec));
    if (!q.available) return fail(q);
    // A held name the person proved is the $20 dibs claim: `.com` says how many vouchers it takes.
    rec = { ...rec, units: Number.isSafeInteger(q.units) && q.units > 0 ? q.units : NAME_PACK_UNITS };
  }
  const units = rec.units ?? NAME_PACK_UNITS;
  const packs = rec.packs ?? 1;

  let payment;
  let vouchers = null;
  if (grantFor(rec)?.paid) {
    payment = {};
  } else if (rec.method === "code") {
    payment = { voucherCode: rec.code };
  } else if (rec.stage === "paying") {
    const back = io.consumeShopReturn();
    if (back === "cancel") {
      clearNameChoice(io.storage);
      return { ok: false, code: "cancelled", fixable: false, refusal: nameChoiceRefusalText({ code: "cancelled" }, { kept }) };
    }
    await io.finishShopOrders();
    vouchers = await io.takeVouchers(units);
    if (vouchers.length < units) {
      // A dearer name takes another pack once the one bought has landed (all of it is in the wallet now).
      if (packs * NAME_PACK_UNITS < units && vouchers.length >= packs * NAME_PACK_UNITS) return buyPack({ ...rec, packs: packs + 1 });
      // Not paid (yet): Stripe can take a moment. The choice waits for the next unlock (a day at most, as the order).
      return { ok: false, code: "payment-pending", fixable: false, pending: true, refusal: null };
    }
    payment = { vouchers };
  } else {
    // Pay: the ten-voucher pack by card; the choice resumes when Stripe sends the person back.
    return buyPack({ ...rec, packs: 1 });
  }

  // What `.com` drops or leaves under the old names, read while the old name still opens them (settle step 7).
  if (io.readCarry && rec.carry === undefined) rec = { ...rec, carry: await io.readCarry(kept).catch(() => null) };
  // One op per paid rename, kept with the choice: a retry after a lost reply gets `.com`'s stored reply, never a second payment.
  if (typeof rec.op !== "string" || !/^[0-9a-f]{32}$/.test(rec.op)) rec = { ...rec, op: Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("") };
  saveNameChoice({ ...rec, stage: "renaming" }, io.storage);
  const r = await renameOnCom({ aidPubHex: io.aidPubHex, oldName: kept, newName: rec.wanted, payment, grant: grantFor(rec), op: rec.op }, io);
  if (!r.ok) {
    if (vouchers && r.body?.code === "voucher-spent" && Array.isArray(r.body.spent)) await io.dropSpentVouchers(r.body.spent);
    return fail(r.body, vouchers ? "vouchers" : "code");
  }
  saveNameChoice({ ...rec, stage: "settling" }, io.storage);
  await settleRenamedAccount({ oldName: kept, newName: rec.wanted, deviceId: rec.deviceId, oldGrantId: rec.oldGrantId, oldGrantIds: rec.oldGrantIds, carry: rec.carry ?? null }, io);
  if (vouchers) await io.dropSpentVouchers(vouchers.map((v) => io.voucherNullifier(v)));
  clearNameChoice(io.storage);
  return { ok: true, name: rec.wanted };
}

/**
 * After an unlock: a choice this browser left unfinished for the signed-in account. Paying resumes; a rename `.com`
 * already made is settled (`GET /api/username/<wanted>` names this account's key); anything else is dropped and the
 * account keeps its suggested name. Returns what {@link claimChosenName} returns, or null when there is nothing.
 */
export async function resumeNameChoice(io) {
  const rec = loadNameChoice(io.storage);
  const u = String(io.session?.username ?? "").toLowerCase();
  if (!rec || !u) return null;
  if (u === rec.wanted) {
    clearNameChoice(io.storage);
    return null;
  }
  if (u !== rec.suggested) return null;
  if (rec.stage === "paying") return claimChosenName(rec, io);
  if (rec.stage === "renaming" || rec.stage === "settling") {
    const r = await io.fetch(`${io.apex ?? controlApex()}/api/username/${encodeURIComponent(rec.wanted)}`, { cache: "no-store" });
    const body = r.ok ? await json(r) : null;
    if (body?.irkPub && String(body.irkPub).toLowerCase() === io.irkPubHex.toLowerCase()) {
      await settleRenamedAccount({ oldName: rec.suggested, newName: rec.wanted, deviceId: rec.deviceId, oldGrantId: rec.oldGrantId, oldGrantIds: rec.oldGrantIds, carry: rec.carry ?? null }, io);
      clearNameChoice(io.storage);
      return { ok: true, name: rec.wanted };
    }
  }
  clearNameChoice(io.storage);
  return null;
}
