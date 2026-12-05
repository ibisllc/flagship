// Inline async modal helpers (#30).
//
// Replaces `window.prompt()` + `window.confirm()` at all webapp call
// sites. Native prompts/confirms are blocked in installed PWAs on
// most platforms (no system UI), break on iOS standalone, and can't
// be styled to match the brand. Worse, every prompt() steals focus
// from the main thread so a subsequent paste auto-fills the wrong
// surface.
//
// The helpers below build a single-instance overlay, return a Promise,
// and respect Escape / backdrop-click to cancel. They never touch the
// DOM if the user is mid-IME composition (composition events are
// passed through).
import { tr } from "./i18n.js";
import { ADDRESS_PREFIX } from "./chooseName.js";

const HOST_ID = "flagship-modal-host";

/** A <dialog> opened with showModal() is in the top layer and makes the rest of the page inert, so an overlay
 *  asked for from inside one goes into the topmost such dialog; otherwise it sat behind it and took no taps. */
function topModalDialog() {
  try {
    const open = document.querySelectorAll("dialog:modal");
    return open.length ? open[open.length - 1] : null;
  } catch {
    return null;
  }
}

export function ensureHost() {
  const modal = topModalDialog();
  if (modal) return modal;
  let host = document.getElementById(HOST_ID);
  if (host) return host;
  host = document.createElement("div");
  host.id = HOST_ID;
  document.body.appendChild(host);
  return host;
}

export function buildOverlay() {
  const overlay = document.createElement("div");
  overlay.className = "modal-overlay";
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  return overlay;
}

/**
 * Inline prompt — opens an overlay with a single-line input + Cancel /
 * OK buttons. Resolves to the trimmed value on confirm, `null` on
 * cancel. The optional validate(value) callback can return a string
 * to display inline (truthy = error, falsy = OK). The optional type
 * parameter controls the underlying <input> (e.g. "password").
 */
export function inlinePrompt({
  title,
  message,
  placeholder = "",
  initial = "",
  type = "text",
  okLabel = tr("OK"),
  cancelLabel = tr("Cancel"),
  validate = null,
} = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    const inputId = `modal-input-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <input id="${inputId}" type="${type === "password" ? "password" : "text"}"
               placeholder="${escapeHtml(placeholder)}" autocomplete="${type === "password" ? "new-password" : "off"}"
               value="${escapeHtml(initial)}" class="modal-input" />
        <p class="modal-error err-text hidden" data-modal-error></p>
        <div class="row-2 mt-3">
          <button class="secondary" data-modal-cancel>${escapeHtml(cancelLabel)}</button>
          <button data-modal-ok>${escapeHtml(okLabel)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");

    const input = overlay.querySelector("input");
    const errorEl = overlay.querySelector("[data-modal-error]");
    const okBtn = overlay.querySelector("[data-modal-ok]");
    const cancelBtn = overlay.querySelector("[data-modal-cancel]");
    queueMicrotask(() => input?.focus({ preventScroll: true }));

    const close = (value) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(value);
    };
    const submit = () => {
      const v = input.value.trim();
      if (validate) {
        const e = validate(v);
        if (e) {
          errorEl.textContent = e;
          errorEl.classList.remove("hidden");
          return;
        }
      }
      close(v);
    };
    const cancel = () => close(null);
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); cancel(); }
      if (ev.key === "Enter" && document.activeElement === input) { ev.preventDefault(); submit(); }
    };

    okBtn.addEventListener("click", submit);
    cancelBtn.addEventListener("click", cancel);
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) cancel();
    });
    document.addEventListener("keydown", onKey);
  });
}

/**
 * Inline confirm — opens an overlay with title/message + OK/Cancel.
 * Resolves to `true` on confirm, `false` on cancel. Useful for
 * destructive actions where the toast's auto-dismiss isn't suitable.
 */
export function inlineConfirm({
  title,
  message,
  okLabel = tr("Confirm"),
  cancelLabel = tr("Cancel"),
  danger = false,
} = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <div class="row-2 mt-3">
          <button class="secondary" data-modal-cancel>${escapeHtml(cancelLabel)}</button>
          <button class="${danger ? "danger" : ""}" data-modal-ok>${escapeHtml(okLabel)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");

    const okBtn = overlay.querySelector("[data-modal-ok]");
    const cancelBtn = overlay.querySelector("[data-modal-cancel]");
    queueMicrotask(() => okBtn?.focus({ preventScroll: true }));

    const close = (v) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(false); }
      if (ev.key === "Enter") { ev.preventDefault(); close(true); }
    };
    okBtn.addEventListener("click", () => close(true));
    cancelBtn.addEventListener("click", () => close(false));
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) close(false);
    });
    document.addEventListener("keydown", onKey);
  });
}

/**
 * Like {@link inlineConfirm} with one more button between Cancel and OK (for example "Back up first"
 * before a removal). Resolves to "ok", "extra" or null when cancelled or dismissed.
 */
export function inlineConfirmWithExtra({ title, message, okLabel = tr("Confirm"), cancelLabel = tr("Cancel"), extraLabel, danger = false } = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <div class="row-2 mt-3">
          <button class="secondary" data-modal-cancel>${escapeHtml(cancelLabel)}</button>
          <button class="secondary" data-modal-extra>${escapeHtml(extraLabel)}</button>
          <button class="${danger ? "danger" : ""}" data-modal-ok>${escapeHtml(okLabel)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");
    const close = (v) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    // Enter does not confirm a removal: it takes the safe way out.
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(null); }
    };
    overlay.querySelector("[data-modal-ok]").addEventListener("click", () => close("ok"));
    overlay.querySelector("[data-modal-extra]").addEventListener("click", () => close("extra"));
    overlay.querySelector("[data-modal-cancel]").addEventListener("click", () => close(null));
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) close(null);
    });
    document.addEventListener("keydown", onKey);
    queueMicrotask(() => overlay.querySelector("[data-modal-extra]")?.focus({ preventScroll: true }));
  });
}

/**
 * Inline choice: title/message and several named buttons. Resolves to the
 * chosen button's `id`, or `null` when dismissed (Escape, a tap outside), so
 * dismissing never counts as picking one. `choices` run left to right, e.g.
 * `[{ id: "save", label: "Save my account key first", secondary: true },
 *   { id: "go", label: "Remove anyway", danger: true }]`.
 */
export function inlineChoice({ title, message, choices = [] } = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <div class="row-2 mt-3">
          ${choices
            .map(
              (c) =>
                `<button class="${[c.secondary ? "secondary" : "", c.danger ? "danger" : ""].filter(Boolean).join(" ")}" data-modal-choice="${escapeHtml(c.id)}">${escapeHtml(c.label)}</button>`,
            )
            .join("")}
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");
    const close = (v) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(null); }
    };
    for (const b of overlay.querySelectorAll("[data-modal-choice]")) {
      b.addEventListener("click", () => close(b.getAttribute("data-modal-choice")));
    }
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) close(null);
    });
    document.addEventListener("keydown", onKey);
    queueMicrotask(() => overlay.querySelector("[data-modal-choice]")?.focus({ preventScroll: true }));
  });
}

/**
 * Inline checklist: title/message, one checkbox per item ({ id, label, checked }) and Cancel / OK. Resolves the ids
 * left ticked, or null on cancel. OK stays disabled while nothing is ticked.
 */
export function inlineChecklist({ title, message, items = [], okLabel = tr("Save"), cancelLabel = tr("Cancel") } = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <div class="mt-2">
          ${items.map((it, i) => `<label class="row mt-1"><input type="checkbox" data-modal-check="${escapeHtml(it.id)}" id="modal-check-${i}" ${it.checked ? "checked" : ""}/> <span>${escapeHtml(it.label)}</span></label>`).join("")}
        </div>
        <div class="row-2 mt-3">
          <button class="secondary" data-modal-cancel>${escapeHtml(cancelLabel)}</button>
          <button data-modal-ok>${escapeHtml(okLabel)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");
    const checked = () => [...overlay.querySelectorAll("[data-modal-check]")].filter((b) => b.checked).map((b) => b.getAttribute("data-modal-check"));
    const ok = overlay.querySelector("[data-modal-ok]");
    const sync = () => (ok.disabled = checked().length === 0);
    const close = (v) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(null); }
    };
    for (const b of overlay.querySelectorAll("[data-modal-check]")) b.addEventListener("change", sync);
    sync();
    ok.addEventListener("click", () => close(checked()));
    overlay.querySelector("[data-modal-cancel]").addEventListener("click", () => close(null));
    document.addEventListener("keydown", onKey);
  });
}

/**
 * Inline alert: title/message and one button. Resolves when dismissed.
 */
export function inlineAlert({ title, message, okLabel = tr("OK") } = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        ${title ? `<h3 class="modal-title">${escapeHtml(title)}</h3>` : ""}
        ${message ? `<p class="modal-message">${escapeHtml(message)}</p>` : ""}
        <div class="row-2 mt-3">
          <button data-modal-ok>${escapeHtml(okLabel)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");

    const okBtn = overlay.querySelector("[data-modal-ok]");
    queueMicrotask(() => okBtn?.focus({ preventScroll: true }));

    const close = () => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve();
    };
    const onKey = (ev) => {
      if (ev.key === "Escape" || ev.key === "Enter") { ev.preventDefault(); close(); }
    };
    okBtn.addEventListener("click", close);
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) close();
    });
    document.addEventListener("keydown", onKey);
  });
}

/**
 * Username suggestion step — shows ONE suggested handle with a regenerate
 * button (rate-limited: disabled with a live "Try again in Ns" countdown for
 * `retryAfterMs` after each suggestion), a "you can change it later" note, and
 * Use / Cancel. `fetchNext` is injected so the modal stays network-free; it
 * resolves to `{ name, retryAfterMs }` or `{ throttled: true, retryAfterMs }`,
 * or rejects (a RateLimitedError's sentence is shown and the button waits it
 * out). Resolves to the chosen name, or null on cancel.
 */
export function inlineSuggestUsername({ initialName, retryAfterMs = 0, fetchNext, allowChooseOwn = false } = {}) {
  return new Promise((resolve) => {
    const host = ensureHost();
    const overlay = buildOverlay();
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        <h3 class="modal-title">${tr("Your account name")}</h3>
        <p class="modal-suggest-address" dir="ltr"><span class="address-prefix" aria-hidden="true">${ADDRESS_PREFIX}</span><span class="visually-hidden" data-suggest-address></span><span class="modal-suggest-name" aria-hidden="true" data-suggest-name></span></p>
        <p class="note modal-suggest-hint">${tr("Your page address, if you turn it on.")}</p>
        <button class="linklike modal-suggest-regen" data-suggest-regen>${tr("↻ Try another")}</button>
        <p class="warn-text mt-2" data-suggest-error role="alert" hidden></p>
        ${allowChooseOwn ? `<button class="secondary full-width mt-2" data-suggest-own>${tr("Choose your own account name")}</button>` : ""}
        <div class="row-2 mt-3">
          <button class="secondary" data-modal-cancel>${tr("Cancel")}</button>
          <button data-modal-ok>${tr("Continue")}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");

    let current = initialName;
    let timer = null;
    const nameEl = overlay.querySelector("[data-suggest-name]");
    // Screen readers get one address, voi.ci/<name>; the gap on screen is spacing, not a space.
    const addressEl = overlay.querySelector("[data-suggest-address]");
    const regenBtn = overlay.querySelector("[data-suggest-regen]");
    const okBtn = overlay.querySelector("[data-modal-ok]");
    const cancelBtn = overlay.querySelector("[data-modal-cancel]");
    const errorEl = overlay.querySelector("[data-suggest-error]");

    const stopTimer = () => { if (timer) { clearInterval(timer); clearTimeout(timer); timer = null; } };
    const idle = () => { regenBtn.disabled = false; regenBtn.textContent = tr("↻ Try another"); };
    const armCooldown = (ms) => {
      stopTimer();
      let remain = Math.ceil((Number(ms) || 0) / 1000);
      if (remain <= 0) return idle();
      regenBtn.disabled = true;
      const tick = () => {
        if (remain <= 0) { stopTimer(); return idle(); }
        regenBtn.textContent = tr("Try again in {0}s", remain);
        remain -= 1;
      };
      tick();
      timer = setInterval(tick, 1000);
    };

    const close = (v) => {
      stopTimer();
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(null); }
    };

    regenBtn.addEventListener("click", async () => {
      if (regenBtn.disabled) return;
      regenBtn.disabled = true;
      regenBtn.textContent = "…";
      let res;
      try { res = await fetchNext(); }
      catch (e) {
        if (!e?.rateLimited) return armCooldown(2000);
        errorEl.textContent = e.message;
        errorEl.hidden = false;
        stopTimer();
        regenBtn.textContent = tr("↻ Try another");
        timer = setTimeout(() => { timer = null; errorEl.hidden = true; idle(); }, (Number(e.retryAfterSec) || 60) * 1000);
        return;
      }
      errorEl.hidden = true;
      if (res && res.name && !res.throttled) {
        current = res.name;
        nameEl.textContent = current;
        addressEl.textContent = ADDRESS_PREFIX + current;
      }
      armCooldown(res ? res.retryAfterMs : 2000);
    });
    okBtn.addEventListener("click", () => close(current));
    // "Choose your own account name" (views/choose-name.js): the suggestion still opens the account.
    overlay.querySelector("[data-suggest-own]")?.addEventListener("click", () => close({ suggested: current, chooseOwn: true }));
    cancelBtn.addEventListener("click", () => close(null));
    overlay.addEventListener("click", (ev) => { if (ev.target === overlay) close(null); });
    document.addEventListener("keydown", onKey);

    nameEl.textContent = current;
    addressEl.textContent = ADDRESS_PREFIX + current;
    armCooldown(retryAfterMs);
  });
}

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
