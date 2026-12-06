// Each admin person's optional code check on their own recovery download (pq-suites.md §32.1 R2, Q01 P25). While it
// is on, downloading that person's recovery also needs a code from their authenticator app. `.com` keeps the
// authenticator secret; it only gates the download and never opens the recovery copy.
//
// Turning it on or off is the person's own `com.recovery-totp` credential command (permission `admin`, sensitive):
// `.com` sets the check of the signer's person, never another person's.

import { bytesToHex } from "../keystore.js";
import { controlApex } from "./apex.js";
import { getSession } from "./state.js";
import { signSessionCommand } from "./browserSession.js";
import { throwIfRateLimited } from "./rateLimited.js";
import { ensureHost, buildOverlay } from "./modal.js";
import { tr } from "./i18n.js";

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

/** SHA-256 (hex) of the secret's base32 text, upper case without spaces or padding. */
export async function recoveryTotpSecretDigestHex(secretBase32) {
  const text = String(secretBase32).replace(/[\s=]/g, "").toUpperCase();
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

/** The person this browser's credential belongs to, from the session's verified head. */
export function sessionPerson(session) {
  return session?.authState?.body?.credentials?.find((c) => c.id === session.credId)?.person ?? null;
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

const base = (session, apex) => `${apex ?? controlApex()}/api/accounts/${encodeURIComponent(session.accountId)}/recovery-totp`;

/** A fresh secret for this browser's person: `{ secret, otpauthUrl, qrPngBase64, pending, expiresAt }`. Nothing is stored. */
export async function beginRecoveryTotp(deps = {}) {
  const f = deps.fetch ?? fetch;
  const session = deps.session ?? getSession();
  const res = await f(`${base(session, deps.apex)}/begin`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ personId: sessionPerson(session) }),
  });
  if (!res.ok) throw await refusal(res);
  return res.json();
}

/** Turn this browser's person's check on (`begin` + one current `code`) or off. Resolves to `{ ok, totpRequired }`. */
export async function setRecoveryTotp({ enabled, begin = null, code = "" }, deps = {}) {
  const f = deps.fetch ?? fetch;
  const session = deps.session ?? getSession();
  const payload = enabled ? { enabled: true, secretDigest: await recoveryTotpSecretDigestHex(begin.secret) } : { enabled: false };
  const command = await (deps.signCommand ?? signSessionCommand)(session, { op: "com.recovery-totp", payload, ...(deps.apex ? { apex: deps.apex } : {}) });
  const res = await f(base(session, deps.apex), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command, ...(enabled ? { pending: begin.pending, code: String(code).replace(/\s+/g, "") } : {}) }),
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
