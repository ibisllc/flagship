// The marketplace (docs/marketplace.md): browse through the server's /api/screens/marketplace-browse, install with
// the owner's signed order (lib/installService.js), report a listing to .com. Each listing shows its scan grade.

import { $, registerView, show } from "../lib/router.js";
import { screensFetch, ScreensError, getPodBaseUrl } from "../lib/api.js";
import { comFetch } from "../lib/comFetch.js";
import { installFromMarketplace } from "../lib/installService.js";
import { llmKeyEnvVarFor } from "../lib/marketplaceLlmKey.js";
import { toast } from "../lib/toast.js";
import { escapeHtml, skeletonCards } from "../lib/util.js";

import { tr } from "../lib/i18n.js";
registerView("view-marketplace");

/**
 * Render the A/B/C/F scan-grade as a pill with a tooltip explaining
 * what the grade means. Listings that haven't been scanned yet (the
 * field is `null` until the scanner service catches up) render an
 * "ungraded" pill.
 */
export function scanGradePill(grade) {
  const g = typeof grade === "string" ? grade.toUpperCase() : null;
  const map = {
    A: { cls: "ok", tip: "passed every scanner check — no CVEs, no SUID surprises, deterministic build" },
    B: { cls: "ok", tip: "passed scanner checks with minor advisories — safe to install" },
    C: { cls: "warn", tip: "scanner found medium-severity issues — review the report before installing" },
    D: { cls: "warn", tip: "scanner found high-severity issues — install at your own risk" },
    F: { cls: "err", tip: "scanner found critical issues — install discouraged" },
  };
  if (g && map[g]) {
    const { cls, tip } = map[g];
    return `<span class="pill ${cls}" title="${escapeHtml(tip)}">${tr("scan {0}", escapeHtml(g))}</span>`;
  }
  return `<span class="pill" title="${tr("not yet scanned — Flagship's scanner service is queueing this listing")}">${tr("ungraded")}</span>`;
}

export async function renderMarketplace() {
  const root = $("marketplace-content");
  // The marketplace is meant to be browsable before you own a server —
  // it's a catalog, not something served by your pod. Until a central
  // catalog exists, show a friendly placeholder instead of a
  // "not paired to a server yet" error when there's no pod.
  if (!getPodBaseUrl()) {
    root.innerHTML = `<div class="card placeholder">${tr("The marketplace is coming soon.")}</div>`;
    return;
  }
  root.innerHTML = skeletonCards(4);
  try {
    const body = await screensFetch("/api/screens/marketplace-browse");
    if (!body.listings?.length) {
      root.innerHTML = `<div class="card placeholder">${tr("no listings yet")}</div>`;
      return;
    }
    root.innerHTML = body.listings.map((l) => {
      const safeKey = `${escapeHtml(l.creator)}/${escapeHtml(l.slug)}`;
      const installedBadge = l.alreadyInstalled
        ? `<span class="pill ok">${tr("installed")}</span>`
        : "";
      const llmBadge = l.requiresLlmKey
        ? `<span class="pill">${tr("needs LLM key")}</span>`
        : "";
      const gradeBadge = scanGradePill(l.scan_grade ?? l.scanGrade ?? null);
      return `
        <div class="card" data-key="${safeKey}">
          <div class="row row-top">
            <div>
              <div class="weight-600">${escapeHtml(l.title)} ${installedBadge} ${gradeBadge} ${llmBadge}</div>
              <div class="muted-sm">${escapeHtml(l.summary)}</div>
              <div class="value text-xs">${escapeHtml(l.creator)}/${escapeHtml(l.slug)}</div>
              <div class="faint-sm">${tr("{0} installs", l.installCount)}</div>
            </div>
            <div class="row">
              ${l.alreadyInstalled
                ? `<button class="secondary" disabled>${tr("installed")}</button>`
                : `<button data-action="install" data-creator="${escapeHtml(l.creator)}" data-slug="${escapeHtml(l.slug)}">${tr("install")}</button>`}
              <button class="ghost" data-action="report" data-creator="${escapeHtml(l.creator)}" data-slug="${escapeHtml(l.slug)}">${tr("Report")}</button>
            </div>
          </div>
        </div>
      `;
    }).join("");
    const byKey = new Map(
      body.listings.map((l) => [`${l.creator}/${l.slug}`, l]),
    );
    root.querySelectorAll('[data-action="install"]').forEach((b) => {
      b.addEventListener("click", () => {
        const creator = b.getAttribute("data-creator");
        const slug = b.getAttribute("data-slug");
        runInstall(byKey.get(`${creator}/${slug}`) ?? { creator, slug }, b);
      });
    });
    root.querySelectorAll('[data-action="report"]').forEach((b) => {
      b.addEventListener("click", () => {
        runReport(b.getAttribute("data-creator"), b.getAttribute("data-slug")).catch((e) => toast(String(e.message ?? e), "err"));
      });
    });
  } catch (e) {
    if (e instanceof ScreensError) {
      root.innerHTML = `<div class="card"><p class="err-text">${escapeHtml(e.message)}</p></div>`;
    } else {
      throw e;
    }
  }
}

/**
 * The install confirm for a listing, from `.com`'s install gate (`installGate`; else derived from `scan_grade`):
 *   - block   → no install: the server refuses a failed scan, so the app only explains it (okLabel null);
 *   - caution → allowed, and the confirm says it was never scanned;
 *   - allow   → the plain confirm.
 * Pure so it can be unit-tested without a DOM.
 */
export function installConfirmParams(listing) {
  const l = listing ?? {};
  const creator = l.creator;
  const slug = l.slug;
  const raw = l.scan_grade ?? l.scanGrade ?? null;
  const grade = typeof raw === "string" ? raw.toUpperCase() : null;
  const gate = l.installGate ?? (grade === "F" ? "block" : grade ? "allow" : "caution");
  const builtNote = tr("Your server checks the app's code against the listing and builds it from source.");
  if (gate === "block") {
    return {
      grade,
      blocked: true,
      danger: true,
      title: tr("{0}/{1} can't be installed", creator, slug),
      message: tr("Flagship's security scan failed this app, so servers refuse to install it."),
      okLabel: null,
    };
  }
  return {
    grade,
    blocked: false,
    danger: false,
    title: tr("Install {0}/{1}?", creator, slug),
    message: gate === "caution" ? tr("This app has not been security-scanned yet. {0}", builtNote) : builtNote,
    okLabel: tr("Install"),
  };
}

async function runInstall(listing, btn) {
  const { creator, slug } = listing;
  const { inlineConfirm, inlineAlert } = await import("../lib/modal.js");
  const gate = installConfirmParams(listing);
  if (gate.blocked) {
    await inlineAlert({ title: gate.title, message: gate.message });
    return;
  }
  const ok = await inlineConfirm({ title: gate.title, message: gate.message, okLabel: gate.okLabel, danger: gate.danger });
  if (!ok) return;
  btn.disabled = true;
  btn.textContent = tr("installing…");
  try {
    const res = await installFromMarketplace(listing);
    toast(tr("Installed {0}", slug));
    // An app that needs an LLM key would otherwise install broken with no visible next step: send the owner straight
    // to "Configure environment" with the expected env-var name prefilled. The value stays on the server.
    if (listing.requiresLlmKey) {
      const envVar = llmKeyEnvVarFor(listing);
      const serverFqdn = (getPodBaseUrl() ?? "").replace(/^https?:\/\//, "").replace(/\/+$/, "");
      const serviceId = res?.serviceId ?? `${creator}--${slug}`;
      const [owner, ...rest] = serviceId.split("--");
      const { enterServiceEnv } = await import("./service-env.js");
      await enterServiceEnv(serviceId, owner, rest.join("--") || slug, serverFqdn, envVar);
      return;
    }
    await renderMarketplace();
  } catch (e) {
    toast(e.message, "err");
    btn.disabled = false;
    btn.textContent = tr("install");
  }
}

/** The reasons `.com` takes (packages/control-plane/src/marketplace.ts MARKETPLACE_REPORT_REASONS). */
export const REPORT_REASONS = ["malware", "scam", "illegal", "abuse", "copyright", "other"];

export function reportReasonLabel(reason) {
  return {
    malware: tr("It is malware or steals data"),
    scam: tr("It is a scam"),
    illegal: tr("It is illegal"),
    abuse: tr("It is abusive or hateful"),
    copyright: tr("It infringes my rights"),
    other: tr("Something else"),
  }[reason];
}

async function runReport(creator, slug) {
  const { inlineChoice } = await import("../lib/modal.js");
  const reason = await inlineChoice({
    title: tr("Report {0}/{1}", creator, slug),
    message: tr("Flagship reviews every report. The creator is not told who reported it."),
    choices: REPORT_REASONS.map((r) => ({ id: r, label: reportReasonLabel(r), secondary: true })),
  });
  if (!reason) return;
  const r = await comFetch(`/api/marketplace/${encodeURIComponent(creator)}/${encodeURIComponent(slug)}/report`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ reason }),
  });
  if (!r.ok) throw new Error(tr("Couldn't send the report. Try again later."));
  toast(tr("Thanks. Flagship will look at this app."));
}

export function initMarketplaceView() {
  $("marketplace-back")?.addEventListener("click", () => show("view-home"));
  $("marketplace-refresh")?.addEventListener("click", () => {
    renderMarketplace().catch((e) => toast(String(e), "err"));
  });
}

export async function enterMarketplace() {
  show("view-marketplace");
  await renderMarketplace();
}
