// Settings → Plan (docs/payments-privacy-and-rails.md §6 and "As built"): the account's plan and time left, its data
// usage this month (read from `.com` with the account read token, so it shows with no server paired), the prepaid
// balance shown as round dollars, the plan choice, auto-pay, the random start, the monthly overage cap and the shop
// (cards through Stripe Checkout, §11; Monero comes later; the phone apps sell through their stores). Only an admin
// device of the account changes anything, buys or spends; every other device reads.

import { $, registerView, show } from "../lib/router.js";
import { screensFetch } from "../lib/api.js";
import { fetchSeparateListsSummary, separateListsWarning } from "../lib/listScope.js";
import { toast } from "../lib/toast.js";
import { escapeHtml, skeletonCards } from "../lib/util.js";
import { confirmFreshUnlock } from "../lib/freshUnlock.js";
import { canSignAdminOrders } from "../lib/addServerGate.js";
import { dateLocale, tr, trn } from "../lib/i18n.js";
import {
  addTestVouchers,
  buyWithStripe,
  consumeShopReturn,
  finishShopOrders,
  flushVoucherInbox,
  loadAllowance,
  loadPaymentsConfig,
  loadPlanState,
  loadWallet,
  acceptPriceChange,
  pendingPriceChange,
  pendingShopOrders,
  PlanError,
  relayPrivacyLine,
  relayStateOf,
  saveSettings,
  redeemVouchers,
  spendForVault,
  spendTick,
  updateWallet,
} from "../lib/plan.js";
import { addVouchers, isPaidPlan, monthsOfPlan, vaultUnitsPerMonth } from "../lib/vouchers.js";
import { claimIncludedSpace, VaultError, vaultErrorText, vaultKeys, vaultStatus } from "../lib/vault.js";
import { getSession } from "../lib/state.js";
import { heldRights, loadRightsPolicy, rightsStatusOf } from "../lib/featureRights.js";
import { ACCOUNT_RIGHTS_ORDER, reductionNotice, reductionNoticeHtml, rightLine, rightsStateText } from "../lib/rightsText.js";
import { hasSessionRoots, vaultSeed } from "../lib/sessionRoots.js";

registerView("view-plan");

const DAY_MS = 86_400_000;
const MB = 1024 * 1024;
const GB = MB * 1024;

export const planName = (plan) => (plan === "pro" ? tr("Pro") : plan === "pro-max" ? tr("Pro Max") : tr("Free"));
const usd = (n) => `$${n}`;

/** The sentence for a refusal code from `.com` or this module. */
export function planErrorText(code) {
  switch (code) {
    case "locked":
      return tr("Unlock this device first.");
    case "wallet-unreadable":
      return tr("This device can't open the account's balance.");
    case "wallet-conflict":
      return tr("Another device changed the balance at the same time. Try again.");
    case "issue-off":
    case "no-key":
      return tr("Test vouchers aren't available here.");
    case "rate-limited":
      return tr("Too many tries. Try again in a few minutes.");
    case "rail-off":
      return tr("Card payments aren't available right now.");
    case "payment-unpaid":
      return tr("The payment hasn't gone through yet. Your vouchers will appear once it does.");
    case "payment-refunded":
      return tr("That payment was refunded or disputed, so it added nothing.");
    case "payment-used":
    case "payment-invalid":
    case "wrong-count":
      return tr("That payment couldn't be added to this balance.");
    case "rail-unreachable":
      return tr("The payment service didn't answer. Your purchase is kept; try again in a moment.");
    case "voucher-key-exhausted":
      return tr("Flagship paused spending these vouchers for a safety check. They stay in your balance; try again later.");
    case "quote-changed":
      return tr("The price changed. Nothing was spent; check the new price on the Plan.");
    case "over-spending-cap":
      return tr("That would pay for more time than you chose. Nothing was spent.");
    case "conversion-needs-account":
      return tr("Switching plans needs a device of this account. Nothing was spent.");
    case "op-mismatch":
    case "spend-busy":
      return tr("Another payment was going through at the same time. Nothing more was spent; try again.");
    case "rights-policy-unavailable":
    case "rights-issuer-unavailable":
    case "rights-unknown":
      return tr("Can't check your plan right now");
    case "rights-update":
      return tr("Update the app to see your plan.");
    default:
      return tr("Something went wrong. Try again.");
  }
}

/** "Paid until 3 Dec (12 days left)", or the Free line. */
export function timeLeftText(state, now) {
  const st = state.rightsStatus;
  if (st && st.status !== "known") return rightsStateText(st);
  if (st?.inGrace) return tr("Plan kept until {0}", shortDate(st.graceUntil));
  if (!isPaidPlan(state.plan) || !state.paidUntil) return tr("Free: past the plan's data, everything is slowed, never cut.");
  const date = new Date(state.paidUntil).toLocaleDateString(dateLocale(), { day: "numeric", month: "short", year: "numeric" });
  if (state.paidUntil <= now) return tr("Renewing: paid until {0}", date);
  const days = Math.max(1, Math.floor((state.paidUntil - now) / DAY_MS));
  return trn(days, "Paid until {1} ({0} day left)", "Paid until {1} ({0} days left)", date);
}

/** "$30", with "about 3 months of Pro" when a plan is chosen. */
export function balanceText(cfg, wallet) {
  const n = wallet.vouchers.length;
  if (n === 0) return { amount: usd(0), detail: tr("No prepaid balance") };
  const plan = isPaidPlan(wallet.settings.plan) ? wallet.settings.plan : "pro";
  const months = monthsOfPlan(cfg, plan, n);
  const detail = months >= 1 ? trn(months, "About {0} month of {1}", "About {0} months of {1}", planName(plan)) : tr("Less than a month of {0}", planName(plan));
  return { amount: usd(n * cfg.unitUsd), detail };
}

/** A data amount in the locale's words: whole MB under 1 GB, else GB to one decimal (binary units). */
export function dataAmountText(bytes) {
  const b = Math.max(0, Number(bytes) || 0);
  const gb = b >= GB;
  const n = gb ? Math.floor((b / GB) * 10) / 10 : Math.floor(b / MB);
  return new Intl.NumberFormat(dateLocale(), { style: "unit", unit: gb ? "gigabyte" : "megabyte", unitDisplay: "short", maximumFractionDigits: gb ? 1 : 0 }).format(n);
}

/** The Data usage card: the account's bytes this month from `.com` (0 MB when nothing was sent). */
export function dataUsageHtml(allowance) {
  const ok = allowance && typeof allowance.usedBytes === "number" && typeof allowance.quotaBytes === "number";
  if (!ok) {
    return `<h2 class="mt-4">${escapeHtml(tr("Data usage"))}</h2>
    <div class="card" data-testid="plan-usage-unavailable"><p class="caption">${escapeHtml(tr("Data usage can't be read right now. Try again later."))}</p></div>`;
  }
  const pct = allowance.quotaBytes > 0 ? Math.min(100, Math.round((allowance.usedBytes / allowance.quotaBytes) * 100)) : 0;
  return `<h2 class="mt-4">${escapeHtml(tr("Data usage"))}</h2>
    <div class="card" data-testid="plan-usage">
      <div class="row"><span class="label" id="plan-usage-line">${escapeHtml(tr("{0} of {1} used this month", dataAmountText(allowance.usedBytes), dataAmountText(allowance.quotaBytes)))}</span></div>
      <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
      <p class="caption">${escapeHtml(tr("All data your account sent through Flagship's relays this month."))}</p>
    </div>`;
}

/** The overage cap choices: off, then one block at a time up to the most a month allows (at most ten choices). */
export function overageCapOptions(cfg) {
  const step = cfg.overage.blockUnits;
  const out = [{ units: 0, label: tr("Off: slow down past the plan") }];
  for (let u = step; u <= cfg.overage.maxCapUnits && out.length < 11; u += step) {
    out.push({ units: u, label: tr("Up to {0} a month ({1} GB more)", usd(u * cfg.unitUsd), (u / step) * cfg.overage.blockGb) });
  }
  return out;
}

/** The section's HTML for a model; pure so tests can read it. */
export function planViewHtml(m) {
  const { config: cfg, wallet, planState, admin, testIssue, now } = m;
  const rails = m.rails ?? { stripe: false, apple: false, google: false };
  const waiting = m.pendingOrders ?? 0;
  const s = wallet.settings;
  const dis = admin ? "" : " disabled";
  const bal = balanceText(cfg, wallet);
  const choice = (plan, label, price) =>
    `<label class="fs-row" data-testid="plan-choice-${plan}"><input type="radio" name="plan-choice" value="${plan}"${(s.plan ?? "free") === plan ? " checked" : ""}${dis} /> <span class="fs-row-body"><span class="fs-row-title">${escapeHtml(label)}</span><span class="caption">${escapeHtml(price)}</span></span></label>`;
  const caps = overageCapOptions(cfg);
  const capUnits = caps.some((c) => c.units === s.overageCapUnits) ? s.overageCapUnits : caps[0].units;
  return `
    <div class="card" data-testid="plan-current">
      <div class="row"><span class="label">${escapeHtml(tr("Plan"))}</span><span class="value" id="plan-current-name">${escapeHtml(planState.rightsStatus && planState.rightsStatus.status !== "known" ? "—" : planName(planState.plan))}</span></div>
      <p class="caption" id="plan-time-left">${escapeHtml(timeLeftText(planState, now))}</p>
      ${planRightsHtml(planState.rightsStatus, cfg)}
    </div>
    ${planState.rightsStatus?.status === "known" ? reductionNoticeHtml(planState.rightsStatus.pendingChange, { vaultBlockGb: cfg.vault?.blockGb ?? 50 }) : ""}
    ${priceChangeHtml(m.priceChange, cfg, admin)}
    ${m.allowance !== undefined ? dataUsageHtml(m.allowance) : ""}
    <div class="card mt-3" data-testid="plan-balance">
      <div class="row"><span class="label">${escapeHtml(tr("Prepaid balance"))}</span><span class="value" id="plan-balance-amount">${escapeHtml(bal.amount)}</span></div>
      <p class="caption" id="plan-balance-detail">${escapeHtml(bal.detail)}</p>
      <p class="caption">${escapeHtml(tr("Your balance stays on your devices. Flagship sees when time is added to your plan, never what paid for it."))}</p>
      ${(() => {
        const line = relayPrivacyLine(m.ohttp, m.relay ?? { failures: 0, retryAt: 0, wentDirect: false }, now);
        return `<p class="caption" id="plan-relay-line" data-relay="${line.id}">${escapeHtml(line.text)}</p>`;
      })()}
    </div>
    ${admin ? "" : `<div class="card mt-3 warn" data-testid="plan-read-only"><p class="note">${escapeHtml(tr("Only an admin device of this account can change the plan or spend the balance."))}</p></div>`}
    <h2 class="mt-4">${escapeHtml(tr("Choose a plan"))}</h2>
    <div class="card" id="plan-choices">
      ${choice("free", tr("Free"), policyCardText(m.rightsPolicy, "free", cfg) || tr("Free"))}
      ${choice("pro", tr("Pro"), [tr("{0} a month", usd(cfg.plans.pro.unitsPerMonth * cfg.unitUsd)), policyCardText(m.rightsPolicy, "pro", cfg)].filter(Boolean).join(" · "))}
      ${choice("pro-max", tr("Pro Max"), [tr("{0} a month", usd(cfg.plans["pro-max"].unitsPerMonth * cfg.unitUsd)), policyCardText(m.rightsPolicy, "pro-max", cfg)].filter(Boolean).join(" · "))}
    </div>
    <div class="card mt-3">
      <label class="caption"><input type="checkbox" role="switch" id="plan-autopay"${s.autoPay ? " checked" : ""}${dis} /> ${escapeHtml(tr("Pay automatically from the balance"))}</label>
      <label class="caption"><input type="checkbox" role="switch" id="plan-delay-start"${s.delayStart ? " checked" : ""}${dis} /> ${escapeHtml(tr("Start at a random time in the next {0} hours", cfg.activationDelayMaxHours))}</label>
      <p class="caption">${escapeHtml(tr("Starting at once shows that a purchase and an upgrade happened close together. A random start hides that."))}</p>
    </div>
    <h2 class="mt-4">${escapeHtml(tr("More data"))}</h2>
    <div class="card">
      <label class="caption" for="plan-overage-cap">${escapeHtml(tr("When the month's data runs low, buy more from the balance, up to:"))}</label>
      <select id="plan-overage-cap"${dis}>
        ${caps.map((c) => `<option value="${c.units}"${c.units === capUnits ? " selected" : ""}>${escapeHtml(c.label)}</option>`).join("")}
      </select>
    </div>
    <h2 class="mt-4">${escapeHtml(tr("Add to your balance"))}</h2>
    <div class="card" data-testid="plan-shop">
      ${
        rails.stripe
          ? `<p class="caption">${escapeHtml(tr("Pay by card with Stripe. Stripe sees your card; Flagship sees that vouchers were bought, never which account they go to."))}</p>
      <div class="row-2">
        ${cfg.packs.map((p) => `<button class="secondary" id="plan-buy-${p}" data-buy="${p}" data-testid="plan-pack-${p}"${dis}>${escapeHtml(tr("Buy {0}", usd(p * cfg.unitUsd)))}</button>`).join("")}
      </div>
      <p class="caption">${escapeHtml(tr("Vouchers don't expire and aren't refunded."))}</p>`
          : `<p class="note">${escapeHtml(tr("Card payments aren't available right now."))}</p>`
      }
      ${waiting > 0 ? `<p class="caption" data-testid="plan-shop-waiting">${escapeHtml(tr("Waiting for a payment to go through."))}</p>` : ""}
      <div class="row"><span class="label">${escapeHtml(tr("Monero"))}</span><span class="pill">${escapeHtml(tr("Coming soon"))}</span></div>
      <div class="row"><span class="label">${escapeHtml(tr("In the iPhone and Android apps"))}</span><span class="pill">${escapeHtml(rails.apple || rails.google ? tr("Available") : tr("Coming soon"))}</span></div>
    </div>
    ${admin ? `<div class="card mt-3" data-testid="plan-import"><button class="secondary" id="plan-import-files">${escapeHtml(tr("Import voucher files"))}</button><p class="caption">${escapeHtml(tr("A voucher file from your employer or a friend adds its vouchers to your balance."))}</p></div>` : ""}
    ${vaultSectionHtml(m)}
    ${testIssue && admin ? `<div class="card mt-3" data-testid="plan-test"><button class="secondary" id="plan-add-test">${escapeHtml(tr("Add 30 test vouchers"))}</button><p class="caption">${escapeHtml(tr("Test server only: free vouchers for trying the plans."))}</p></div>` : ""}
  `;
}

/** The rights of the account's signed document, one line each (known capabilities only). */
export function planRightsHtml(st, cfg) {
  if (st?.status !== "known") return "";
  const opts = { vaultBlockGb: cfg?.vault?.blockGb ?? 50 };
  const lines = ACCOUNT_RIGHTS_ORDER.filter((id) => Object.prototype.hasOwnProperty.call(st.rights, id)).map((id) => rightLine(id, st.rights[id], opts));
  return lines.length ? `<div data-testid="plan-rights">${lines.map((l) => `<p class="caption">${escapeHtml(l)}</p>`).join("")}</div>` : "";
}

/** A plan card's rights from the public policy (never hard-coded): data, live sync, cluster backup, custom domains. */
export function policyCardText(policy, plan, cfg) {
  const r = policy?.plans?.[plan];
  if (!r) return "";
  const opts = { vaultBlockGb: cfg?.vault?.blockGb ?? 50 };
  return ["egress.monthly-bytes", "sync.apps", "cluster-backup.servers", "custom-domains.count"]
    .filter((id) => Object.prototype.hasOwnProperty.call(r, id))
    .map((id) => rightLine(id, r[id], opts))
    .join(" · ");
}

/** The new price a refused spend named, in the shop's words. */
export function newPriceText(change, cfg) {
  if (change.for === "overage") return tr("{0} for {1} GB", usd((change.blockUnits ?? cfg.overage.blockUnits) * cfg.unitUsd), change.blockGb ?? cfg.overage.blockGb);
  const units = Math.round((cfg.monthDays * DAY_MS) / Math.max(1, change.unitMs ?? 1));
  return tr("{0} a month", usd(units * cfg.unitUsd));
}

/** "The price changed: … Pay this instead?" with the button that accepts it (admin devices). */
export function priceChangeHtml(change, cfg, admin) {
  if (!change) return "";
  return `<div class="card mt-3 warn" data-testid="plan-price-changed">
      <p class="note">${escapeHtml(tr("The price changed: {0}. Pay this instead?", newPriceText(change, cfg)))}</p>
      ${admin ? `<button class="secondary" id="plan-accept-price">${escapeHtml(tr("Pay the new price"))}</button>` : ""}
    </div>`;
}

/** Block counts the vault offers at once, and the months one purchase may cover. */
export const VAULT_BLOCK_CHOICES = [1, 2, 4, 10, 20, 40];
export const VAULT_MONTH_CHOICES = [1, 3, 6, 12];

/** Vouchers for `blocks` vault blocks over `months` (the protocol's monthly price, times the months). */
export const vaultPriceUnits = (cfg, blocks, months) => vaultUnitsPerMonth(cfg, blocks) * months;

/** The sentence for a refused vault purchase or claim. */
export function vaultSpendText(code) {
  if (code === "not-enough-vouchers") return tr("Your prepaid balance is too small for that.");
  if (code === "plan-paid-ahead") return tr("That would pay too far ahead. Add space nearer the end of what you have.");
  if (code === "vault-blocks") return tr("That is more space than one vault can hold.");
  if (code === "vault-not-found") return tr("Turn the vault on in a server's backup settings first.");
  if (code === "relay-waiting") return tr("The private relay isn't answering. Nothing was spent; try again later.");
  if ((typeof code === "string" && code.startsWith("vault-")) || code === "no-included-space" || code === "already-issued") return vaultErrorText({ code });
  return planErrorText(code);
}

const shortDate = (t) => new Date(t).toLocaleDateString(dateLocale(), { day: "numeric", month: "short", year: "numeric" });

/** The vault's status lines from `.com`'s view (control-plane vault.ts vaultView). */
export function vaultStatusLines(cfg, v, now) {
  const lines = [tr("{0} of {1} used", dataAmountText(v.usedBytes), dataAmountText(v.capacityBytes))];
  if (v.state === "read-only") {
    lines.push(tr("Not paid: nothing new goes in. You can restore until {0}; every copy is deleted on {1}.", shortDate(v.restoreUntil), shortDate(v.deleteAt)));
    return lines;
  }
  if (v.state === "held") {
    lines.push(tr("Not paid: pay for space to restore again. Every copy is deleted on {0}.", shortDate(v.deleteAt)));
    return lines;
  }
  if (v.paidBlocks > 0 && v.paidUntil > now) lines.push(tr("{0} GB paid until {1}", v.paidBlocks * cfg.vault.blockGb, shortDate(v.paidUntil)));
  if (v.includedBlocks > 0 && v.includedUntil > now) lines.push(tr("{0} GB included with your plan until {1}", v.includedBlocks * cfg.vault.blockGb, shortDate(v.includedUntil)));
  if (v.capacityBytes === 0) lines.push(tr("No space yet: add space below."));
  return lines;
}

/** The Flagship Vault section of the Plan page; empty while `.com` has the vault off. */
export function vaultSectionHtml(m) {
  if (!m.vault) return "";
  const cfg = m.config;
  const dis = m.admin ? "" : " disabled";
  const head = `<h2 class="mt-4">${escapeHtml(tr("Flagship Vault"))}</h2>`;
  if (m.vaultError === "vault-not-found" || (!m.vaultView && !m.vaultError)) {
    return `${head}<div class="card" data-testid="plan-vault-none"><p class="caption">${escapeHtml(tr("Turn the vault on in a server's backup settings first."))}</p></div>`;
  }
  if (m.vaultError) {
    const text = m.vaultError === "locked" ? planErrorText("locked") : tr("The vault can't be read right now. Try again later.");
    return `${head}<div class="card" data-testid="plan-vault-unavailable"><p class="caption">${escapeHtml(text)}</p></div>`;
  }
  const v = m.vaultView;
  const now = m.now;
  const blocks = m.vaultBlocks ?? (v.paidBlocks > 0 ? v.paidBlocks : 1);
  const months = m.vaultMonths ?? 1;
  const units = vaultPriceUnits(cfg, blocks, months);
  const plan = isPaidPlan(m.planState?.plan) ? m.planState.plan : null;
  const included = plan ? cfg.vault.includedBlocks[plan] ?? 0 : 0;
  const claimed = v.includedUntil > now;
  const status = vaultStatusLines(cfg, v, now)
    .map((l, i) => `<p class="${i === 0 ? "label" : "caption"}" data-testid="plan-vault-line">${escapeHtml(l)}</p>`)
    .join("");
  const includedHtml =
    included > 0
      ? `<div class="card mt-3" data-testid="plan-vault-included">
      ${
        claimed
          ? `<p class="caption">${escapeHtml(tr("This month's included space is in place."))}</p>`
          : `<button class="secondary" id="plan-vault-claim"${dis}>${escapeHtml(tr("Add this month's included {0} GB", included * cfg.vault.blockGb))}</button>
      <p class="caption">${escapeHtml(tr("{0} comes with {1} GB of vault space a month. Flagship can't tell which vault it goes to.", planName(plan), included * cfg.vault.blockGb))}</p>`
      }
    </div>`
      : "";
  return `${head}
    <div class="card" data-testid="plan-vault-status">${status}</div>
    ${includedHtml}
    <div class="card mt-3" data-testid="plan-vault-buy">
      <label class="caption" for="plan-vault-blocks">${escapeHtml(tr("Vault space"))}</label>
      <select id="plan-vault-blocks"${dis}>
        ${VAULT_BLOCK_CHOICES.map((b) => `<option value="${b}"${b === blocks ? " selected" : ""}>${escapeHtml(tr("{0} GB", b * cfg.vault.blockGb))}</option>`).join("")}
      </select>
      <label class="caption" for="plan-vault-months">${escapeHtml(tr("For"))}</label>
      <select id="plan-vault-months"${dis}>
        ${VAULT_MONTH_CHOICES.map((n) => `<option value="${n}"${n === months ? " selected" : ""}>${escapeHtml(trn(n, "{0} month", "{0} months"))}</option>`).join("")}
      </select>
      <p class="caption" id="plan-vault-price">${escapeHtml(tr("{0} from your prepaid balance", usd(units * cfg.unitUsd)))}</p>
      <button class="secondary" id="plan-vault-pay"${dis}>${escapeHtml(tr("Add vault space"))}</button>
      <p class="caption">${escapeHtml(tr("Paid through the private relay, naming only the vault, never your account."))}</p>
    </div>`;
}

let model = null;

async function loadModel() {
  const pc = await loadPaymentsConfig();
  const [planState, cur, allowance, rightsPolicy] = await Promise.all([
    loadPlanState().catch((e) => ({ plan: null, paidUntil: 0, rights: e?.rights ?? null })),
    loadWallet(pc.config),
    loadAllowance(),
    loadRightsPolicy(),
  ]);
  planState.rightsStatus = rightsStatusOf(planState.rights ?? null);
  const vault = pc.vault ? await loadVault() : {};
  return {
    ...pc,
    ...vault,
    planState,
    cur,
    allowance,
    wallet: cur.wallet,
    admin: canSignAdminOrders(),
    now: Date.now(),
    pendingOrders: pendingShopOrders().length,
    relay: relayStateOf(),
    rightsPolicy,
    priceChange: pendingPriceChange(),
  };
}

/** The vault's view from `.com` (signed with the vault's owner key, from this device's UMK). */
async function loadVault() {
  const umk = hasSessionRoots() ? await vaultSeed().catch(() => null) : null;
  if (!(umk instanceof Uint8Array)) return { vaultView: null, vaultError: "locked" };
  try {
    return { vaultView: await vaultStatus({ umk }), vaultError: null };
  } catch (e) {
    return { vaultView: null, vaultError: e instanceof VaultError ? e.code : "failed" };
  }
}

function paint() {
  const root = $("plan-content");
  if (!root || !model) return;
  root.innerHTML = planViewHtml(model);
  if (!model.admin) return;
  root.querySelectorAll('input[name="plan-choice"]').forEach((el) => el.addEventListener("change", () => choosePlan(el.value)));
  $("plan-autopay")?.addEventListener("change", (e) => change({ autoPay: e.target.checked }));
  $("plan-delay-start")?.addEventListener("change", (e) => change({ delayStart: e.target.checked }));
  $("plan-overage-cap")?.addEventListener("change", (e) => change({ overageCapUnits: Number(e.target.value) }));
  $("plan-add-test")?.addEventListener("click", () => addTest());
  $("plan-accept-price")?.addEventListener("click", () => acceptNewPrice());
  $("plan-import-files")?.addEventListener("click", () => importFiles());
  root.querySelectorAll("[data-buy]").forEach((el) => el.addEventListener("click", () => buy(Number(el.dataset.buy))));
  const pick = () => {
    model.vaultBlocks = Number($("plan-vault-blocks")?.value) || 1;
    model.vaultMonths = Number($("plan-vault-months")?.value) || 1;
    const price = $("plan-vault-price");
    if (price) price.textContent = tr("{0} from your prepaid balance", usd(vaultPriceUnits(model.config, model.vaultBlocks, model.vaultMonths) * model.config.unitUsd));
  };
  $("plan-vault-blocks")?.addEventListener("change", pick);
  $("plan-vault-months")?.addEventListener("change", pick);
  $("plan-vault-pay")?.addEventListener("click", () => buyVault());
  $("plan-vault-claim")?.addEventListener("click", () => claimVault());
}

/** Pay for vault blocks from the wallet (a fresh unlock first, as a plan start). */
async function buyVault() {
  const umk = hasSessionRoots() ? await vaultSeed().catch(() => null) : null;
  if (!(umk instanceof Uint8Array)) return toast(planErrorText("locked"), "err");
  const blocks = model.vaultBlocks ?? (model.vaultView?.paidBlocks > 0 ? model.vaultView.paidBlocks : 1);
  const months = model.vaultMonths ?? 1;
  const units = vaultPriceUnits(model.config, blocks, months);
  const ok = await confirmFreshUnlock({ title: tr("Add vault space?"), message: tr("This spends {0} from your prepaid balance.", usd(units * model.config.unitUsd)) });
  if (!ok.ok) return;
  try {
    const { vaultId } = await vaultKeys(umk);
    const r = await spendForVault(model.config, { vault: vaultId, blocks, units }, { ohttp: model.ohttp });
    if (r.refused) toast(vaultSpendText(r.refused), "err");
    else toast(tr("Vault space added."), "ok");
  } catch (e) {
    toast(vaultSpendText(e?.code ?? "failed"), "err");
  }
  await renderPlan();
}

/** This month's included space: blind tokens from `.com`, redeemed for the vault with no account named. */
async function claimVault() {
  const session = getSession();
  const seed = hasSessionRoots(session) ? await vaultSeed(session).catch(() => null) : null;
  if (!seed) return toast(planErrorText("locked"), "err");
  const plan = model.planState?.plan;
  const blocks = isPaidPlan(plan) ? model.config.vault.includedBlocks[plan] ?? 0 : 0;
  try {
    await claimIncludedSpace({
      umk: seed,
      username: session.username,
      blocks,
      includedKeys: model.vault.includedKeys,
      redeem: (b) => redeemVouchers(session.username, b.for, b.vouchers, { vaultSpend: { vault: b.vault }, ohttp: model.ohttp, spendKind: "overage" }),
    });
    toast(tr("This month's included vault space is added."), "ok");
  } catch (e) {
    toast(vaultSpendText(e?.code ?? "failed"), "err");
  }
  await renderPlan();
}

async function buy(units) {
  try {
    const { url } = await buyWithStripe(units, { paymentsConfig: model });
    globalThis.location.assign(url);
  } catch (e) {
    toast(planErrorText(e instanceof PlanError ? e.code : "failed"), "err");
  }
}

/** Pays out orders this browser bought, then says how it went if we just came back from Stripe. */
async function finishOrders() {
  const back = consumeShopReturn();
  let res = { added: 0, refused: [] };
  try {
    res = await finishShopOrders();
  } catch (e) {
    if (back) toast(planErrorText(e instanceof PlanError ? e.code : "failed"), "err");
    return { back, added: 0 };
  }
  if (res.added > 0) toast(tr("Added {0} to your balance.", usd(res.added)), "ok");
  for (const code of res.refused) toast(planErrorText(code), "err");
  if (back === "cancel") toast(tr("Payment cancelled. Nothing was charged."));
  else if (back === "stripe" && res.added === 0 && res.refused.length === 0) toast(planErrorText("payment-unpaid"));
  return { back, added: res.added };
}

async function run(work) {
  try {
    await work();
  } catch (e) {
    toast(planErrorText(e instanceof PlanError ? e.code : "failed"), "err");
  }
  await renderPlan();
}

async function change(patch, { interactive = false } = {}) {
  await run(async () => {
    model.cur = await saveSettings(model.config, patch, { current: model.cur });
    // A plan the owner just chose (and is waiting for) may go directly if the private relay is down.
    await spendTick({ paymentsConfig: model, current: model.cur, interactive });
  });
}

async function choosePlan(value) {
  const plan = value === "pro" || value === "pro-max" ? value : null;
  // A paid plan chosen without the random start spends at once: the browser's stand-in for Face ID.
  if (plan && !model.wallet.settings.delayStart) {
    const ok = await confirmFreshUnlock({ title: tr("Start {0}?", planName(plan)), message: tr("This spends from your prepaid balance.") });
    if (!ok.ok) return paint();
  }
  await change({ plan }, { interactive: !!plan && !model.wallet.settings.delayStart });
}

/** Voucher files (the Business staff perk, docs/plans-and-backup-offer.md §6) into this account's wallet. */
async function importFiles() {
  const files = await new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json,application/json";
    input.multiple = true;
    input.addEventListener("change", async () => {
      const out = [];
      for (const f of input.files ?? []) out.push({ name: f.name, text: await f.text() });
      resolve(out);
    });
    input.click();
  });
  if (files.length === 0) return;
  const { readVoucherFiles } = await import("../lib/orgPlan.js");
  const { vouchers, bad } = readVoucherFiles(files);
  if (bad.length > 0 || vouchers.length === 0) {
    toast(tr("That isn't a Flagship voucher file."), "err");
    return;
  }
  await run(async () => {
    model.cur = await updateWallet(model.config, (w) => addVouchers(w, vouchers), { current: model.cur });
    toast(tr("Added {0} to your balance.", usd(vouchers.length * model.config.unitUsd)), "ok");
  });
}

/** The owner accepts a raised price: it becomes the agreed one and the plan's spending goes on at once. */
async function acceptNewPrice() {
  const ok = await confirmFreshUnlock({ title: tr("Pay the new price?"), message: tr("This spends from your prepaid balance.") });
  if (!ok.ok) return;
  acceptPriceChange();
  await run(async () => {
    await spendTick({ paymentsConfig: model, current: model.cur, interactive: true });
  });
}

async function addTest() {
  await run(async () => {
    await addTestVouchers(30, { paymentsConfig: model });
    toast(tr("Added 30 test vouchers."), "ok");
  });
}

export async function renderPlan() {
  const root = $("plan-content");
  if (!root) return;
  if (!model) root.innerHTML = skeletonCards(2);
  try {
    model = await loadModel();
    paint();
  } catch (e) {
    root.innerHTML = `<div class="card"><p class="err-text">${escapeHtml(planErrorText(e instanceof PlanError ? e.code : "failed"))}</p></div>`;
  }
}

/** The card before Pro ends while apps keep a separate access list on each server; empty when there is none. */
export function listsWarningHtml(warning) {
  return warning ? `<div class="card warn mb-2" id="plan-separate-lists-warning" data-testid="plan-separate-lists-warning"><p class="note">${escapeHtml(warning)}</p></div>` : "";
}

/** Only a reachable server can say whether apps keep separate lists; with none paired the warning just stays away. */
async function renderListsWarning() {
  const root = $("plan-lists-warning");
  if (!root) return;
  root.innerHTML = listsWarningHtml(separateListsWarning(await fetchSeparateListsSummary({ fetchJson: (path) => screensFetch(path) })));
}

/** The automatic spend on start and whenever the Plan section opens; quiet on any failure. */
export async function planTick() {
  let back = null;
  try {
    if (pendingShopOrders().length > 0 || sessionStorage.getItem("flagship.shop.return")) back = (await finishOrders()).back;
  } catch {
    /* tried again on the next tick */
  }
  if (back && !document.getElementById("view-plan")?.classList.contains("hidden")) back = null;
  try {
    await flushVoucherInbox();
  } catch {
    /* offline still: the inbox waits for the next tick */
  }
  try {
    await spendTick();
  } catch {
    /* the next tick tries again; the grace period covers a missed day */
  }
  try {
    await refreshRightsAndNotice();
  } catch {
    /* the plan line waits for the next tick */
  }
  if (back) await enterPlan(false);
}

const noticeKey = (u, rev) => `flagship.rights.noticeSeen.${u}.${rev}`;

/**
 * The account's signed rights read at start (so every feature screen has its plan line), and a pending reduction told
 * once as an in-app notice (the Plan section keeps showing it until it applies).
 */
export async function refreshRightsAndNotice(deps = {}) {
  const u = String(getSession()?.username ?? "").toLowerCase();
  if (!u) return null;
  let loaded;
  try {
    loaded = (await loadPlanState(deps)).rights;
  } catch (e) {
    loaded = e?.rights ?? heldRights("account", u);
  }
  const st = rightsStatusOf(loaded ?? null);
  const pending = st.status === "known" ? st.pendingChange : null;
  if (!pending) return null;
  const store = deps.store ?? globalThis.localStorage;
  try {
    if (store?.getItem(noticeKey(u, pending.revision))) return null;
    store?.setItem(noticeKey(u, pending.revision), "1");
  } catch {
    return null;
  }
  const n = reductionNotice(pending);
  toast(tr("{0}. Settings → Plan says what changes.", n.title));
  return n;
}

let lastTick = 0;

/** planTick at most once an hour per tab: Home calls it on every visit (the "on app start" tick). */
export function planTickSoon(now = Date.now()) {
  // A purchase waiting to be paid out (or just back from Stripe) doesn't wait for the hourly tick.
  if (now - lastTick < 3_600_000 && pendingShopOrders().length === 0 && !hasShopReturn()) return;
  lastTick = now;
  void planTick();
}

export function initPlanView() {
  $("plan-back")?.addEventListener("click", () => show("view-settings"));
}

function hasShopReturn() {
  try {
    return !!sessionStorage.getItem("flagship.shop.return");
  } catch {
    return false;
  }
}

export async function enterPlan(tick = true) {
  show("view-plan");
  model = null;
  const lists = $("plan-lists-warning");
  if (lists) lists.innerHTML = "";
  void renderListsWarning();
  if (tick) await planTick();
  await renderPlan();
}
