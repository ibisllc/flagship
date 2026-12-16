// The recovery surface page (https://recovery.<apex>/; docs/architecture-v2/pq-suites.md §32.5, owner decision D1).
// Its own origin, its own WebAuthn RP ID, its own Worker and signed release: nothing the app origin runs can reach
// what this page holds. Opened by the webapp as a top-level popup:
//
//   #signup  make the account: UMK, SRK, the founder's person and recovery authority, this browser's key-surface admin
//            credential, the founder's record v4 and UMK seal behind a new recovery passkey, and the enrolment of the
//            webapp's browser credential;
//   #enrol   enrol another browser credential with the key-surface credential this browser keeps for an account.
//   #add     "Add a device": enrol a browser elsewhere over QR pipe v3; this page is the QR's displayer and holds every
//            key of the channel, the webapp only shows the QR and carries the sealed frames to the relay.
//   #edit    remove a device, narrow its permissions or set its managed name (§33.1): this page signs the `change`
//            with the key-surface admin credential (a browser never holds `admin`); the webapp can only ask to
//            remove, narrow or name, never to grant.
//
// Opened directly by the owner (no webapp involved):
//
//   #check   "Check my recovery": passkey + passphrase open the record and UMK seal, derived and compared with the head;
//   #factors "Set my recovery": replace this person's own factors at once (new passkey + passphrase).
//
// The webapp sends only its credential's public record and proof (rsFlows.js); it gets back only the public
// enrolment result. Every request is shown here with the credential's fingerprint and its permissions, and confirmed
// with a passkey (user verification) on this page.

import { attestationField, challengeBytes, fetchPasskeyField } from "./recoveryPasskey.js";
import { tr } from "./recoveryI18n.js";
import { PASSPHRASE_MIN, SurfaceRefusal, ceilingRefusal } from "./rsSurface.js";
import { runAddDevice, runCheckRecovery, runCredentialEdit, runEnrol, runServerCreate, runSetRecovery, runSignup, savedKeySurface } from "./rsFlows.js";

// The page serves only at its recovery host (prod recovery.flagshipserver.com, the gym recovery.gym.flagshipserver.com),
// so its own host names the apex, the RP ID and the one webapp it talks to. RECOVERY_HOST_PREFIX is the one constant to
// change if the owner moves the recovery surface (the RP ID is always this page's own host; `.com`'s side is
// `recoveryPasskeyPolicy`).
const RECOVERY_HOST_PREFIX = "recovery.";
const PROD_APEX_HOST = "flagshipserver.com";
const OWN_HOST = typeof location !== "undefined" && location.hostname.startsWith(RECOVERY_HOST_PREFIX) ? location.hostname : `${RECOVERY_HOST_PREFIX}${PROD_APEX_HOST}`;
const APEX_HOST = OWN_HOST.slice(RECOVERY_HOST_PREFIX.length);
const APEX = `https://${APEX_HOST}`;
const RP_ID = OWN_HOST;
const RP_NAME = "Flagship recovery"; // i18n: keep (saved with the passkey: one name in every language)
// One peer: the owner webapp. Never remote.<apex> (a keyless browser session has no business here).
const PARENT_ORIGIN = `https://webapp.${APEX_HOST}`;

const PERMISSION_LINES = {
  admin: tr("Add and remove devices, and change who can do what"),
  "restore-unlock": tr("Unlock a server's disk after a restore"),
  "use:household": tr("Use your household's shared key"),
  "use:calls": tr("Make and receive voi.ci calls and messages"),
  "use:vault": tr("Open your Vault"),
  "order:apps": tr("Install, change and remove apps"),
  "order:lifecycle": tr("Update, restart, move and delete servers"),
  "order:members": tr("Invite people to apps as members"),
  "order:debug": tr("Turn on debug access to a server"),
  "unlock:*": tr("Start your servers after a restart"),
  "use:apps": tr("Sign in to your apps as you"),
  "use:directory": tr("See your devices' names"),
  wallet: tr("Spend from your voucher wallet"),
};

const REFUSALS = {
  cancelled: tr("Cancelled. Nothing was changed."),
  taken: tr("That name was just taken. Go back to the webapp and pick another."),
  "permission-denied": tr("The webapp asked for more than a browser may hold. Nothing was changed."),
  "enrol-mismatch": tr("The webapp's key check failed. Close this window and try again."),
  "pop-bad-signature": tr("The webapp's key check failed. Close this window and try again."),
  "kem-confirm-failed": tr("The webapp's key check failed. Close this window and try again."),
  "no-key-surface": tr("This browser doesn't hold the recovery key for that account."),
  "prf-unsupported": tr("WebAuthn PRF is not supported by this authenticator."),
  "auth-state-rollback": tr("The account's records don't match what this browser saw before. Nothing was changed."),
  "auth-state-fork": tr("The account's records don't match what this browser saw before. Nothing was changed."),
  "recovery-mismatch": tr("This recovery record does not match the account. Nothing was changed."),
  "recovery-retired": tr("Cloud recovery is off for you. Set it up again from this page or an admin device."),
  "decrypt-failed": tr("That passphrase doesn't open your recovery. Check it and try again."),
  expired: tr("This window waited too long. Close it and start again from the webapp."),
  "session-closed": tr("The other device left or the code didn't match. Nothing was changed. Start again with a new code."),
  "qr-commit-mismatch": tr("The other device's code check failed. Nothing was changed. Start again with a new code."),
  "signer-unknown": tr("That device is no longer on the account. Nothing was changed."),
  "no-admin-left": tr("This is the last admin device. Add another admin device first. Nothing was changed."),
};

/** What a removed device may still hold, and what ends each copy (§33.1 R2; lib/revocation.js items). */
const DELIVERED_LINES = {
  "umk": tr("Your account key"),
  "srk": tr("Your account key"),
  "visitor-root": tr("Signing in to your apps as you"),
  "directory-key": tr("Your devices' names"),
  "household-key": tr("Your household's shared key"),
  "thread-seed-root": tr("Your voi.ci calls and messages"),
  "vault-root": tr("Your Vault"),
  "wallet-key": tr("Your voucher wallet"),
  "unlock-wraps": tr("Starting your servers"),
  "backup-wraps": tr("Server backups made so far"),
};
const ACTION_LINES = {
  "umk-rotate": tr("Ends only with an account key change"),
  "wallet-reissue": tr("Ends when the wallet is reissued"),
  automatic: tr("Ends now: the servers change their start-up keys"),
  "later-backups-only": tr("Backups made from now on leave it out; earlier ones stay readable to it"),
};
const ROTATION_LINES = {
  required: tr("This device held your account key in software. Change the account key after removing it."),
  recommended: tr("This device held your account key. Changing the account key is recommended."),
  offered: tr("A copy of what this device received keeps working until the account key changes."),
  none: "",
};

const $ = (id) => document.getElementById(id);
const show = (id) => $(id)?.classList.remove("hidden");
const hide = (id) => $(id)?.classList.add("hidden");

function setStatus(id, msg, kind) {
  const el = $(id);
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("err", kind === "err");
  el.classList.toggle("ok", kind === "ok");
}

/** The code posted to the webapp: a refusal's own, `cancelled` for a dismissed passkey prompt (a DOMException, whose numeric `code` is not one). */
function refusalCode(e) {
  if (typeof e?.code === "string") return e.code;
  return e?.name === "NotAllowedError" || e?.name === "AbortError" ? "cancelled" : "failed";
}

function refusalText(e) {
  const code = refusalCode(e);
  if (code && REFUSALS[code]) return REFUSALS[code];
  return tr("Couldn't finish ({0}). Try again.", String(code ?? e?.message ?? e));
}

// ── the webapp ↔ this page ────────────────────────────────────────────────

function post(msg) {
  if (window.opener && !window.opener.closed) window.opener.postMessage(msg, PARENT_ORIGIN);
}

/**
 * The next message of `type` from the webapp: its exact origin and the window that opened this one only. Every message
 * from it, whatever its type, is first held to the browser ceiling (§32.5 R2); one above it ends the transaction.
 */
function nextMessage(type) {
  return new Promise((resolve, reject) => {
    const listener = (ev) => {
      if (ev.origin !== PARENT_ORIGIN || ev.source !== window.opener) return;
      const above = ceilingRefusal(ev.data);
      if (above) {
        window.removeEventListener("message", listener);
        reject(new SurfaceRefusal(above));
        return;
      }
      if (ev.data?.type !== type) return;
      window.removeEventListener("message", listener);
      resolve(ev.data);
    };
    window.addEventListener("message", listener);
  });
}

async function proofFrom(challenge) {
  const reply = nextMessage("flagship-recovery-msg");
  post({ type: "flagship-recovery-msg", msg: challenge });
  return (await reply).msg;
}

// ── what the user confirms ────────────────────────────────────────────────

/** Orchestrator decision 2026-12-05 (least privilege): a phone is added at member level; these come only with
 * "Make this an admin phone", which starts off. */
const ADMIN_LEVEL = ["admin", "restore-unlock"];

function renderRequest(prefix, { fingerprint, label, requested, kind }) {
  $(`${prefix}-fingerprint`).textContent = kind === "phone" ? tr("Phone \"{0}\", key {1}", label, fingerprint) : tr("Browser \"{0}\", key {1}", label, fingerprint);
  const list = $(`${prefix}-perms`);
  list.replaceChildren();
  const adminLevel = kind === "phone" ? requested.filter((p) => ADMIN_LEVEL.includes(p)) : [];
  list.dataset.adminLevel = adminLevel.join(" ");
  for (const p of requested.filter((x) => !adminLevel.includes(x))) {
    const li = document.createElement("li");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = true;
    box.value = p;
    box.id = `${prefix}-perm-${p}`;
    const text = document.createElement("label");
    text.htmlFor = box.id;
    text.textContent = PERMISSION_LINES[p] ?? p;
    li.append(box, text);
    list.append(li);
  }
  if (adminLevel.length) {
    const li = document.createElement("li");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = false;
    box.id = `${prefix}-make-admin`;
    box.dataset.makeAdmin = "1";
    const text = document.createElement("label");
    text.htmlFor = box.id;
    text.textContent = tr("Make this an admin phone");
    const note = document.createElement("p");
    note.className = "hint";
    note.textContent = tr("An admin device can add and remove devices and holds your account key. Only allow it for a device you fully control.");
    li.append(box, text, note);
    list.append(li);
  }
}

function keptPermissions(prefix) {
  const list = $(`${prefix}-perms`);
  const kept = Array.from(list.querySelectorAll("input:checked:not([data-make-admin])"), (b) => b.value);
  const admin = list.querySelector("input[data-make-admin]:checked") ? (list.dataset.adminLevel ?? "").split(" ").filter(Boolean) : [];
  return [...kept, ...admin];
}

function clicked(id) {
  return new Promise((resolve) => $(id).addEventListener("click", () => resolve(), { once: true }));
}

async function confirmSignup(req) {
  $("signup-name").textContent = tr("Account name: @{0}", req.username);
  renderRequest("signup", req);
  show("signup-form");
  for (;;) {
    await clicked("signup-go");
    const pp1 = $("signup-passphrase").value;
    const pp2 = $("signup-passphrase-2").value;
    if (pp1.length < PASSPHRASE_MIN) setStatus("signup-status", tr("Use at least 8 characters."), "err");
    else if (pp1 !== pp2) setStatus("signup-status", tr("Passphrases don't match."), "err");
    else {
      $("signup-go").disabled = true;
      setStatus("signup-status", tr("Hardening your passphrase (Argon2id, ~1.5s)…"), null);
      const displayName = $("signup-display-name").value.trim();
      return { permissions: keptPermissions("signup"), passphrase: pp1, ...(displayName ? { displayName } : {}) };
    }
  }
}

/** "Add a device": the code from the other screen, then the request; both confirmed together. */
async function confirmAdd(req) {
  $("add-title").textContent = req.kind === "phone" ? tr("Add a phone to @{0}", req.username) : tr("Add a browser to @{0}", req.username);
  $("add-sas").textContent = [req.sas.slice(0, 3), req.sas.slice(3)].join(" ");
  renderRequest("add", req);
  show("add-form");
  for (;;) {
    await clicked("add-go");
    if (!$("add-sas-match").checked) {
      setStatus("add-status", tr("Check that the other screen shows the same code first."), "err");
      continue;
    }
    $("add-go").disabled = true;
    setStatus("add-status", tr("Confirm with your passkey…"), null);
    return { permissions: keptPermissions("add") };
  }
}

/** The webapp's side of the QR pipe: frames in order from the opener (each held to the ceiling), out through it. */
function webappPipe() {
  const frames = [];
  const waiters = [];
  let joined = false;
  let joinWaiter = null;
  let ended = null;
  const fail = (code) => {
    ended = ended ?? code;
    for (const w of waiters.splice(0)) w.reject(new SurfaceRefusal(ended));
    joinWaiter?.reject(new SurfaceRefusal(ended));
  };
  window.addEventListener("message", (ev) => {
    if (ev.origin !== PARENT_ORIGIN || ev.source !== window.opener || ev.data?.type !== "flagship-recovery-pipe") return;
    const above = ceilingRefusal(ev.data);
    if (above) return fail(above);
    if (ev.data.event === "peer-joined") {
      joined = true;
      joinWaiter?.resolve();
    } else if (ev.data.event === "closed") fail(ev.data.code === "expired" ? "expired" : "session-closed");
    else if (typeof ev.data.frame === "string") {
      const w = waiters.shift();
      if (w) w.resolve(ev.data.frame);
      else frames.push(ev.data.frame);
    }
  });
  return {
    async showQr(url) {
      post({ type: "flagship-recovery-qr", url });
      setStatus("add-status", tr("Scan the code in the webapp with the other device, or open its link there."), null);
    },
    peerJoined: () => (joined ? Promise.resolve() : ended ? Promise.reject(new SurfaceRefusal(ended)) : new Promise((resolve, reject) => (joinWaiter = { resolve, reject }))),
    send: (frame) => post({ type: "flagship-recovery-pipe", frame }),
    next: () => (frames.length ? Promise.resolve(frames.shift()) : ended ? Promise.reject(new SurfaceRefusal(ended)) : new Promise((resolve, reject) => waiters.push({ resolve, reject }))),
  };
}

async function add() {
  hide("view-idle");
  show("view-add");
  setStatus("add-status", tr("Waiting for the webapp…"), null);
  try {
    const start = await nextMessage("flagship-recovery-add");
    if (!(await savedKeySurface(store, String(start.account ?? "")))) throw new SurfaceRefusal("no-key-surface");
    const out = await runAddDevice({ account: String(start.account), pipe: webappPipe(), confirm: confirmAdd, deps, tx, apexHost: APEX_HOST });
    post({ type: "flagship-recovery-status", op: "add", ok: true, credId: out.credId });
    setStatus("add-status", tr("Done. The other browser is now part of @{0}.", out.username), "ok");
  } catch (e) {
    setStatus("add-status", refusalText(e), "err");
    post({ type: "flagship-recovery-status", op: "add", ok: false, code: refusalCode(e) });
  }
}

async function confirmEnrol(req) {
  $("enrol-title").textContent = tr("Add a browser to @{0}", req.username);
  renderRequest("enrol", req);
  show("enrol-form");
  await clicked("enrol-go");
  $("enrol-go").disabled = true;
  setStatus("enrol-status", tr("Confirm with your passkey…"), null);
  return { permissions: keptPermissions("enrol") };
}

// ── this origin's browser pieces ──────────────────────────────────────────

const bytes = (b) => new Uint8Array(b);

function prfResults(cred) {
  const r = cred?.getClientExtensionResults?.()?.prf?.results;
  return r?.first && r?.second ? { first: bytes(r.first), second: bytes(r.second) } : r?.second ? { second: bytes(r.second) } : null;
}

const webauthn = {
  async create({ accountId, personId, username, first, second, challenge }) {
    if (!window.PublicKeyCredential) throw new SurfaceRefusal("prf-unsupported");
    setStatus("signup-status", tr("Creating passkey on this device…"), null);
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { id: RP_ID, name: RP_NAME },
        // §32.7 step 1: the user handle is accountId ‖ personId, so a clean device finds the person by the passkey.
        user: { id: Uint8Array.from((accountId + personId).match(/../g), (x) => parseInt(x, 16)), name: username, displayName: username },
        pubKeyCredParams: [{ type: "public-key", alg: -8 }, { type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        timeout: 120_000,
        extensions: { prf: { eval: { first, second } } },
      },
    });
    if (!cred) throw new SurfaceRefusal("cancelled");
    return { credentialId: bytes(cred.rawId), attestationObject: attestationField(cred.response.attestationObject), prf: prfResults(cred) };
  },
  // `challenge`: `.com`'s (base64url) for a gated download, the transaction's (bytes) for a confirmation, else random.
  async get({ credentialId, first, second, challenge }) {
    const evalIn = first && second ? { first, second } : { first: first ?? second };
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: typeof challenge === "string" ? challengeBytes(challenge) : (challenge ?? crypto.getRandomValues(new Uint8Array(32))),
        rpId: RP_ID,
        allowCredentials: [{ type: "public-key", id: credentialId }],
        userVerification: "required",
        timeout: 120_000,
        extensions: { prf: { eval: evalIn } },
      },
    });
    if (!cred) throw new SurfaceRefusal("cancelled");
    const r = cred.getClientExtensionResults?.()?.prf?.results;
    if (!r?.first) return null;
    const assertion = typeof challenge === "string" ? fetchPasskeyField(challenge, cred).assertion : undefined;
    if (first && second) return r.second ? { first: bytes(r.first), second: bytes(r.second), assertion } : null;
    return first ? { first: bytes(r.first), assertion } : { second: bytes(r.first), assertion };
  },
};

function idb() {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("flagship-recovery", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("kv");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
}

const store = {
  async get(key) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const r = db.transaction("kv").objectStore("kv").get(key);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  },
  async put(key, value) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("kv", "readwrite");
      tx.objectStore("kv").put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  },
  async del(key) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("kv", "readwrite");
      tx.objectStore("kv").delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  },
};

async function call(method, path, body, token) {
  const r = await fetch(`${APEX}/api/recovery${path}`, {
    method,
    headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

const api = {
  signup: (body) => call("POST", "/signup", body),
  head: (id) => call("GET", `/accounts/${id}/auth-state/head`),
  readToken: (accountId, command) => call("POST", `/accounts/${encodeURIComponent(accountId)}/read-token`, { command }),
  chain: (id, token) => call("GET", `/accounts/${id}/auth-state?after=0`, undefined, token),
  postHops: (id, hops, recovery) => call("POST", `/accounts/${id}/auth-state`, recovery ? { hops, recovery } : { hops }),
  postDelivery: (id, delivery) => call("POST", `/accounts/${id}/deliveries`, delivery),
  profileWrite: (id, body) => call("POST", `/accounts/${id}/profile`, body),
  escrowChallenge: (id, person) => call("POST", `/accounts/${id}/people/${person}/challenge`),
  escrowFetch: (id, person, body) => call("POST", `/accounts/${id}/people/${person}/fetch`, body),
};

// The data-plane apex a new server's name lives under: the control apex's twin (flagshipserver.com -> flagship.services).
const deps = { api, webauthn, store, now: () => Date.now(), servicesApex: APEX_HOST.replace(/flagshipserver\.com$/, "flagship.services") };

// ── the modes ─────────────────────────────────────────────────────────────

function modeOf() {
  return (location.hash || "").replace(/^#/, "").split("&")[0].trim().toLowerCase();
}

// §32.5 R2 step 1: the transaction's nonce and start, sent in `ready`; txId and the 10-minute window derive from them.
const surfaceNonce = crypto.getRandomValues(new Uint8Array(32));
let tx = null;

async function signup() {
  hide("view-idle");
  show("view-signup");
  setStatus("signup-status", tr("Waiting for the webapp…"), null);
  try {
    const start = await nextMessage("flagship-recovery-signup");
    setStatus("signup-status", "", null);
    const out = await runSignup({ username: String(start.username ?? ""), request: start.msg, proofFrom, confirm: confirmSignup, deps, tx });
    post({ type: "flagship-recovery-msg", msg: out.result });
    setStatus("signup-status", tr("Done — return to the webapp to finish."), "ok");
  } catch (e) {
    setStatus("signup-status", refusalText(e), "err");
    post({ type: "flagship-recovery-status", op: "signup", ok: false, code: refusalCode(e) });
  }
}

async function enrol() {
  hide("view-idle");
  show("view-enrol");
  setStatus("enrol-status", tr("Waiting for the webapp…"), null);
  try {
    const start = await nextMessage("flagship-recovery-enrol");
    setStatus("enrol-status", "", null);
    if (!(await savedKeySurface(store, String(start.account ?? "")))) throw new SurfaceRefusal("no-key-surface");
    const out = await runEnrol({ account: String(start.account), request: start.msg, proofFrom, confirm: confirmEnrol, deps, tx });
    post({ type: "flagship-recovery-msg", msg: out.result });
    setStatus("enrol-status", tr("Done — return to the webapp to finish."), "ok");
  } catch (e) {
    setStatus("enrol-status", refusalText(e), "err");
    post({ type: "flagship-recovery-status", op: "enrol", ok: false, code: refusalCode(e) });
  }
}

/** What the owner confirms before a device is removed, narrowed or named (§33.1). */
async function confirmEdit(view) {
  const kind = { phone: tr("Phone"), browser: tr("Browser"), "key-surface": tr("Recovery window"), watch: tr("Watch"), share: tr("Shared server") }[view.kind] ?? view.kind;
  $("edit-title").textContent = view.op === "revoke" ? (view.self ? tr("Remove this recovery window") : tr("Remove a device")) : view.op === "permissions" ? tr("Change what a device can do") : tr("Name a device");
  $("edit-fingerprint").textContent = tr("{0}, key {1}", kind, view.fingerprint);
  const list = $("edit-list");
  list.replaceChildren();
  const line = (text) => {
    const li = document.createElement("li");
    li.textContent = text;
    list.append(li);
  };
  if (view.op === "revoke") {
    $("edit-lead").textContent = tr("It loses access to your account and your servers. It may still hold:");
    for (const i of view.report.items.filter((x, n, all) => all.findIndex((y) => DELIVERED_LINES[y.item] === DELIVERED_LINES[x.item]) === n)) {
      line(`${DELIVERED_LINES[i.item] ?? i.item}: ${ACTION_LINES[i.action] ?? ""}`);
    }
    $("edit-note").textContent = ROTATION_LINES[view.report.rotation] ?? "";
  } else if (view.op === "permissions") {
    $("edit-lead").textContent = view.added?.length ? tr("It will be able to:") : tr("It keeps only:");
    for (const p of view.keep) line(view.added?.includes(p) ? tr("New: {0}", PERMISSION_LINES[p] ?? p) : PERMISSION_LINES[p] ?? p);
    const narrowed = view.permissions.some((p) => !view.keep.includes(p));
    $("edit-note").textContent = [
      narrowed ? ROTATION_LINES[view.report.rotation === "none" ? "none" : "offered"] : "",
      view.added?.includes("admin") ? tr("As an admin device it also receives your account's key.") : "",
    ].filter(Boolean).join(" ");
  } else {
    $("edit-lead").textContent = view.name === null ? tr("Its managed name is removed; its own name shows again.") : tr("Managed name: {0}", view.name);
    $("edit-note").textContent = "";
  }
  show("edit-form");
  await clicked("edit-go");
  $("edit-go").disabled = true;
  setStatus("edit-status", tr("Confirm with your passkey…"), null);
  return true;
}

async function edit() {
  hide("view-idle");
  show("view-edit");
  setStatus("edit-status", tr("Waiting for the webapp…"), null);
  try {
    const start = await nextMessage("flagship-recovery-edit");
    setStatus("edit-status", "", null);
    const out = await runCredentialEdit({ account: String(start.account ?? ""), request: start.msg, confirm: confirmEdit, deps, tx });
    post({ type: "flagship-recovery-edited", version: out.version, stateHash: out.stateHash, revoked: out.revoked, rotation: out.report.rotation });
    setStatus("edit-status", tr("Done — return to the webapp to finish."), "ok");
  } catch (e) {
    setStatus("edit-status", refusalText(e), "err");
    post({ type: "flagship-recovery-status", op: "edit", ok: false, code: refusalCode(e) });
  }
}

/** What the owner confirms before a server is reserved, pinned and registered (§28.12, §36). */
async function confirmCreate(view) {
  $("create-fingerprint").textContent = tr("Server key {0}", view.fingerprint);
  $("create-lead").textContent = tr("Create {0} on your account {1}.", view.domain, view.username);
  const list = $("create-list");
  list.replaceChildren();
  const line = (text) => {
    const li = document.createElement("li");
    li.textContent = text;
    list.append(li);
  };
  line(tr("Reserves this server's place in your account for 24 hours at most."));
  line(view.unlockMode === "approve" ? tr("It asks your phone to approve each start-up.") : tr("It starts on its own when it restarts."));
  line(tr("Registers its name and its routing key."));
  $("create-note").textContent = tr("One passkey confirmation signs all of this. The webapp receives only the public results.");
  show("create-form");
  await clicked("create-go");
  $("create-go").disabled = true;
  setStatus("create-status", tr("Confirm with your passkey…"), null);
  return true;
}

async function create() {
  hide("view-idle");
  show("view-create");
  setStatus("create-status", tr("Waiting for the webapp…"), null);
  try {
    const start = await nextMessage("flagship-recovery-create");
    setStatus("create-status", "", null);
    const out = await runServerCreate({ account: String(start.account ?? ""), request: start.msg, confirm: confirmCreate, deps, tx });
    post({ type: "flagship-recovery-created", authPin: out.authPin, delegation: out.delegation, credential: out.credential, blob: out.blob, serverCreate: out.serverCreate, rckRegister: out.rckRegister, authCode: out.authCode, version: out.version, stateHash: out.stateHash });
    setStatus("create-status", tr("Done — return to the webapp to finish."), "ok");
  } catch (e) {
    setStatus("create-status", refusalText(e), "err");
    post({ type: "flagship-recovery-status", op: "create", ok: false, code: refusalCode(e) });
  }
}

/** "Check my recovery": the owner's own factors on this browser's key surface (no webapp involved). */
async function check() {
  hide("view-idle");
  show("view-check");
  for (;;) {
    await clicked("check-go");
    const account = $("check-account").value.trim().toLowerCase();
    const passphrase = $("check-passphrase").value;
    if (passphrase.length < PASSPHRASE_MIN) {
      setStatus("check-status", tr("Use at least 8 characters."), "err");
      continue;
    }
    $("check-go").disabled = true;
    setStatus("check-status", tr("Checking your recovery…"), null);
    try {
      const out = await runCheckRecovery({ account, passphrase, deps });
      setStatus("check-status", out.ok ? tr("Cloud recovery is ready.") : tr("This recovery record does not match the account. Nothing was changed."), out.ok ? "ok" : "err");
      return;
    } catch (e) {
      setStatus("check-status", refusalText(e), "err");
      $("check-go").disabled = false;
    }
  }
}

/** "Set my recovery": replace this person's own factors at once; every admin is told by `.com`. */
async function factors() {
  hide("view-idle");
  show("view-factors");
  $("factors-forgot").addEventListener("change", () => $("factors-old").toggleAttribute("disabled", $("factors-forgot").checked));
  for (;;) {
    await clicked("factors-go");
    const account = $("factors-account").value.trim().toLowerCase();
    // "I forgot my current passphrase": this key surface keeps the UMK ‖ SRK behind the recovery passkey (§32.5).
    const forgot = $("factors-forgot").checked;
    const oldPassphrase = forgot ? null : $("factors-old").value;
    const pp1 = $("factors-new").value;
    const pp2 = $("factors-new-2").value;
    if ((!forgot && oldPassphrase.length < PASSPHRASE_MIN) || pp1.length < PASSPHRASE_MIN) {
      setStatus("factors-status", tr("Use at least 8 characters."), "err");
      continue;
    }
    if (pp1 !== pp2) {
      setStatus("factors-status", tr("Passphrases don't match."), "err");
      continue;
    }
    $("factors-go").disabled = true;
    setStatus("factors-status", tr("Hardening your passphrase (Argon2id, ~1.5s)…"), null);
    try {
      await runSetRecovery({ account, oldPassphrase, newPassphrase: pp1, deps });
      setStatus("factors-status", tr("Your recovery was replaced. Every admin was told."), "ok");
      return;
    } catch (e) {
      setStatus("factors-status", refusalText(e), "err");
      $("factors-go").disabled = false;
    }
  }
}

function start() {
  const mode = modeOf();
  tx = { surfaceNonce, appOrigin: PARENT_ORIGIN, readyAt: Date.now() };
  if (mode === "signup") void signup();
  else if (mode === "enrol") void enrol();
  else if (mode === "check") void check();
  else if (mode === "factors") void factors();
  else if (mode === "add") void add();
  else if (mode === "edit") void edit();
  else if (mode === "create") void create();
  if (mode === "signup" || mode === "enrol" || mode === "add" || mode === "edit" || mode === "create") {
    post({ type: "flagship-recovery-ready", mode, surfaceNonce: Array.from(surfaceNonce, (b) => b.toString(16).padStart(2, "0")).join("") });
  }
}
if (document.readyState === "complete") start();
else window.addEventListener("load", start);
