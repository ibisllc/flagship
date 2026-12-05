// The admin's optional code check on the cloud-recovery download (docs/recovery-passkey-gate.md). While it is on,
// downloading the recovery copy needs the recovery passkey AND a code from an authenticator app. `.com` keeps the
// authenticator secret; it only gates the download and never opens the recovery copy.
//
// Turning it on or off is an admin order, `flagship/recovery-totp/v1` (packages/protocol/src/recoveryTotp.ts, shared
// vectors packages/protocol/test-vectors/recovery-totp): the admin root signs it here (with its hybrid half when this
// browser holds the bound ML-DSA half), an admin by grant with its device key, and an account that pins no admin root
// (legacy, demo) with its account key.

import { bytesToHex, signWithIrk } from "../keystore.js";
import { controlApex } from "./apex.js";
import { getSession } from "./state.js";
import { adminKeyFor } from "./adminRoot.js";
import { isAdminRootKey } from "./keyCustody.js";
import { signAdminOrder } from "./adminSigning.js";
import { throwIfRateLimited } from "./rateLimited.js";
import { ensureHost, buildOverlay } from "./modal.js";
import { tr } from "./i18n.js";

export const TAG_RECOVERY_TOTP = "flagship/recovery-totp/v1";

/** The apps' sentence for each refusal `.com` gives (same keys as iOS and Android). */
export const RECOVERY_TOTP_ERRORS = Object.freeze({
  "recovery-totp-admin-only": tr("Only an admin device of this account can change the code check on cloud recovery."),
  "invalid-totp-code": tr("That code isn't right. Check the time on your phone and try again."),
  "recovery-totp-pending-expired": tr("Set-up expired. Start again."),
  "recovery-totp-stale": tr("Set-up expired. Start again."),
  "recovery-totp-secret-mismatch": tr("Set-up expired. Start again."),
  "totp-not-configured": tr("The code check isn't available right now. Try again later."),
});

export const RECOVERY_TOTP_COPY = Object.freeze({
  title: tr("Ask for a code when recovering"),
  explainer: tr("When on, downloading your cloud recovery also needs a code from an authenticator app. Flagship keeps the authenticator secret; it never unlocks your recovery."),
  turnOn: tr("Turn on"),
  turnOff: tr("Turn off"),
  scan: tr("Scan this with your authenticator app, or type the key into it. It is shown only now."),
  codeLabel: tr("Code from your authenticator app"),
  on: tr("Cloud recovery now asks for a code."),
  off: tr("Cloud recovery no longer asks for a code."),
  confirmOff: tr("Stop asking for a code when recovering?"),
});

const HEX64 = /^[0-9a-f]{64}$/;

/** The canonical bytes both halves of the admin's signature cover. Mirrors canonicalRecoveryTotpChange. */
export function canonicalRecoveryTotpBytes(c) {
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(c.username)) throw new Error("invalid username");
  if (typeof c.enabled !== "boolean") throw new Error("enabled must be a boolean");
  if (c.enabled ? !HEX64.test(c.secretDigestHex) : c.secretDigestHex !== "none") throw new Error("invalid secretDigestHex");
  if (!Number.isSafeInteger(c.issuedAt) || c.issuedAt < 0) throw new Error("invalid issuedAt");
  if (!/^[0-9a-f]{32}$/.test(c.nonceHex)) throw new Error("invalid nonceHex");
  return new TextEncoder().encode([TAG_RECOVERY_TOTP, c.username.toLowerCase(), c.enabled ? "on" : "off", c.secretDigestHex, c.issuedAt, c.nonceHex].join("|"));
}

/** SHA-256 (hex) of the secret's base32 text, upper case without spaces or padding. */
export async function recoveryTotpSecretDigestHex(secretBase32) {
  const text = String(secretBase32).replace(/[\s=]/g, "").toUpperCase();
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

/** `{ signatureHex, pqSignature }` from whichever key this browser may sign the order with. */
async function signChange(bytes, session) {
  if (isAdminRootKey(session?.adminRootSeed)) {
    const s = await signAdminOrder(session.adminRootSeed, bytes);
    return { signatureHex: s.signatureHex, pqSignature: s.pqSignature };
  }
  const admin = await adminKeyFor(session);
  if (admin) return { signatureHex: bytesToHex(await admin.sign(bytes)), pqSignature: null };
  if (!(session?.umk instanceof Uint8Array)) throw new Error("unlock first");
  return { signatureHex: bytesToHex(await signWithIrk(session.umk, bytes)), pqSignature: null };
}

async function refusal(res) {
  await throwIfRateLimited(res);
  let body = {};
  try {
    body = await res.json();
  } catch {
    /* no body */
  }
  const e = new Error(RECOVERY_TOTP_ERRORS[body.code] ?? body.error ?? `HTTP ${res.status}`);
  e.code = body.code;
  return e;
}

/** A fresh secret to show once: `{ secret, otpauthUrl, qrPngBase64, pending, expiresAt }`. Nothing is stored yet. */
export async function beginRecoveryTotp(username, deps = {}) {
  const f = deps.fetch ?? fetch;
  const res = await f(`${deps.apex ?? controlApex()}/api/users/${encodeURIComponent(username)}/recovery-totp/begin`, { method: "POST" });
  if (!res.ok) throw await refusal(res);
  return res.json();
}

/** Turn the check on (`begin` + one current `code`) or off. Resolves to `{ ok, totpRequired }`. */
export async function setRecoveryTotp({ username, enabled, begin = null, code = "" }, deps = {}) {
  const f = deps.fetch ?? fetch;
  const session = deps.session ?? getSession();
  const change = {
    username: username.toLowerCase(),
    enabled,
    secretDigestHex: enabled ? await recoveryTotpSecretDigestHex(begin.secret) : "none",
    issuedAt: (deps.now ?? Date.now)(),
    nonceHex: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
  };
  const signed = await (deps.sign ?? signChange)(canonicalRecoveryTotpBytes(change), session);
  const body = {
    change,
    signature: signed.signatureHex,
    ...(signed.pqSignature ? { pqSignature: signed.pqSignature } : {}),
    ...(enabled ? { pending: begin.pending, code: String(code).replace(/\s+/g, "") } : {}),
  };
  const res = await f(`${deps.apex ?? controlApex()}/api/users/${encodeURIComponent(username)}/recovery-totp`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw await refusal(res);
  return res.json();
}

/**
 * The set-up sheet: the QR and the key, shown once, and one code. Resolves to the code, or null on cancel.
 * Built with DOM nodes and textContent (no markup from `.com`).
 */
export function askRecoveryTotpCode(begin) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    const card = document.createElement("div");
    card.className = "modal-card";
    card.setAttribute("role", "document");
    const h = document.createElement("h3");
    h.className = "modal-title";
    h.textContent = RECOVERY_TOTP_COPY.title;
    const p = document.createElement("p");
    p.className = "modal-message";
    p.textContent = RECOVERY_TOTP_COPY.scan;
    card.append(h, p);
    if (begin.qrPngBase64) {
      const img = document.createElement("img");
      img.src = `data:image/png;base64,${begin.qrPngBase64}`;
      img.alt = "";
      img.className = "totp-qr";
      card.append(img);
    }
    const key = document.createElement("code");
    key.className = "totp-secret";
    key.textContent = String(begin.secret).replace(/(.{4})/g, "$1 ").trim();
    const label = document.createElement("label");
    label.textContent = RECOVERY_TOTP_COPY.codeLabel;
    const input = document.createElement("input");
    input.type = "text";
    input.inputMode = "numeric";
    input.autocomplete = "one-time-code";
    input.className = "modal-input";
    input.id = `recovery-totp-code-${Date.now()}`;
    label.htmlFor = input.id;
    const err = document.createElement("p");
    err.className = "modal-error err-text hidden";
    const row = document.createElement("div");
    row.className = "row-2 mt-3";
    const cancel = document.createElement("button");
    cancel.className = "secondary";
    cancel.textContent = tr("Cancel");
    const ok = document.createElement("button");
    ok.textContent = RECOVERY_TOTP_COPY.turnOn;
    row.append(cancel, ok);
    card.append(key, label, input, err, row);
    overlay.append(card);
    host.appendChild(overlay);
    document.body.classList.add("modal-open");
    queueMicrotask(() => input.focus({ preventScroll: true }));
    const close = (v) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      resolve(v);
    };
    ok.addEventListener("click", () => {
      const v = input.value.replace(/\s+/g, "");
      if (!/^[0-9]{6}$/.test(v)) {
        err.textContent = tr("Enter the 6-digit code from your authenticator app.");
        err.classList.remove("hidden");
        return;
      }
      close(v);
    });
    cancel.addEventListener("click", () => close(null));
  });
}
