// The custom-domain wizard's DNS step (docs/app-sync-and-failover.md §6 and §6a): the exact records a domain needs,
// computed by the protocol's own dnsPlan (vendor/flagship-dns), shown to copy into any DNS host.
//
//   www.<domain>  CNAME  <label>.<user>.<apex>   the app's main name, held by whichever server serves the app
//   <domain>      A/AAAA the relay's addresses   (or the registrar forwards it to https://www.<domain>)
//
// After the order, `.com` looks the domain's DNS host up by Domain Connect and, when the host takes Flagship's
// template, hands back a signed link: the host signs the owner in and applies the records itself. No DNS credential
// is ever asked for or kept here.

import { dnsPlan, normalizeCustomDomain, CAA_LETSENCRYPT } from "../vendor/flagship-dns/dns.js";
import { escapeHtml } from "./util.js";
import { tr } from "./i18n.js";

export { CAA_LETSENCRYPT };

export const APEX_MODES = ["relay", "forward"];

export const REGISTRARS = [
  { name: "Njalla", url: "https://njal.la/" }, // i18n: keep
  { name: "Porkbun", url: "https://porkbun.com/" }, // i18n: keep
  { name: "Namecheap", url: "https://www.namecheap.com/" }, // i18n: keep
  { name: "Gandi", url: "https://www.gandi.net/" }, // i18n: keep
  { name: "Cloudflare", url: "https://www.cloudflare.com/products/registrar/" }, // i18n: keep
];

/** The app's main name `<label>.<user>.<apex>`: the name a custom domain points at, whichever server serves it. */
export function appMainName(label, username, apex) {
  const parts = [label, username, apex].map((p) => String(p ?? "").trim().toLowerCase());
  return parts.every((p) => p.length > 0) ? parts.join(".") : "";
}

/** What the owner typed, as the bare domain: no scheme, path or `www.`. */
export function bareDomainInput(input) {
  return String(input ?? "")
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, "")
    .replace(/[/?#].*$/, "")
    .replace(/\.$/, "")
    .replace(/^www\./, "");
}

/** The relay's published addresses from `.com`'s `GET /api/services/endpoints`. */
export function relayAddressesFrom(body) {
  const ipv4 = typeof body?.passthroughIPv4 === "string" && body.passthroughIPv4 ? [body.passthroughIPv4] : [];
  const ipv6 = typeof body?.passthroughIPv6 === "string" && body.passthroughIPv6 ? [body.passthroughIPv6] : [];
  return { ipv4, ipv6 };
}

export async function fetchRelayAddresses({ comBase, fetch: f = fetch }) {
  try {
    const r = await f(`${comBase}/api/services/endpoints`, { cache: "no-store" });
    if (!r.ok) return { ipv4: [], ipv6: [] };
    return relayAddressesFrom(await r.json());
  } catch {
    return { ipv4: [], ipv6: [] };
  }
}

const PROBLEMS = {
  "domain-invalid": () => tr("That isn't a domain name. Type it like mydomain.com."),
  "domain-starts-with-www": () => tr("Type the domain without www, like mydomain.com."),
  "domain-public-suffix": () => tr("That's a public suffix, not a domain of your own. Type the whole domain, like mydomain.co.uk."),
  "domain-own-zone": () => tr("That's one of Flagship's own domains. Use a domain you own."),
  "target-invalid": () => tr("This app has no address to point the domain at yet. Try again in a moment."),
  "relay-address-invalid": () => tr("Flagship's addresses couldn't be read. Choose forwarding at your registrar, or try again later."),
  "relay-addresses-missing": () => tr("Flagship's addresses couldn't be read. Choose forwarding at your registrar, or try again later."),
};

export function planProblemMessage(problem) {
  return (PROBLEMS[problem] ?? PROBLEMS["domain-invalid"])();
}

/**
 * The records for `input` (bare or `www.` domain), or why there are none. Resolves `{ok, plan, orderFqdn}`, where
 * `orderFqdn` is the name the custom-domain order binds (`www.<domain>`), or `{ok: false, message}`.
 */
export function planCustomDomain({ input, appTarget, apexMode, relay }) {
  const bare = bareDomainInput(input);
  if (!bare) return { ok: false, message: "" };
  const checked = normalizeCustomDomain(bare);
  if (!checked.ok) return { ok: false, message: planProblemMessage(checked.problem) };
  const r = dnsPlan({ domain: checked.domain, appTarget, relayAddresses: relay ?? { ipv4: [], ipv6: [] }, apexMode });
  if (!r.ok) return { ok: false, message: planProblemMessage(r.problem) };
  return { ok: true, plan: r.plan, orderFqdn: r.plan.www };
}

/** A record's name as DNS hosts ask for it: `@` for the domain itself, else the part before it. */
export function relativeName(name, domain) {
  if (name === domain) return "@";
  return name.endsWith(`.${domain}`) ? name.slice(0, -(domain.length + 1)) : name;
}

/** Every record as a zone-file line, for "Copy all". */
export function recordsText(plan) {
  return plan.records.map((r) => `${r.name}. ${r.type} ${r.type === "CNAME" ? `${r.content}.` : r.content}`).join("\n");
}

export function recordsHtml(plan) {
  const rows = plan.records
    .map(
      (r) => `<div class="dns-record" data-dns-record="${escapeHtml(`${r.type} ${r.name}`)}">
        <span class="dns-type mono">${escapeHtml(r.type)}</span>
        <span class="dns-name mono" title="${escapeHtml(r.name)}">${escapeHtml(relativeName(r.name, plan.domain))}</span>
        <span class="dns-value mono">${escapeHtml(r.content)}</span>
        <button type="button" class="ghost small" data-copy="${escapeHtml(r.content)}" aria-label="${escapeHtml(tr("Copy {0}", r.content))}">${tr("Copy")}</button>
      </div>`,
    )
    .join("");
  const apexLine =
    plan.apexMode === "forward"
      ? tr("At your registrar, forward {0} to {1}.", plan.domain, `https://${plan.www}`)
      : tr("Visitors to {0} are sent on to {1}.", plan.domain, plan.www);
  return `
    <div class="dns-records" data-dns-records>
      <div class="dns-record dns-head label-tiny"><span>${tr("Type")}</span><span>${tr("Name")}</span><span>${tr("Value")}</span><span></span></div>
      ${rows}
    </div>
    <p class="faint-sm mt-2">${escapeHtml(tr("@ means {0} itself. Some DNS hosts want the full name instead.", plan.domain))}</p>
    <p class="faint-sm mt-1">${escapeHtml(apexLine)}</p>
    <p class="faint-sm mt-1">${escapeHtml(tr("If {0} has CAA records, also add CAA {1} at {0}.", plan.domain, CAA_LETSENCRYPT))}</p>
    <button type="button" class="ghost small mt-2" data-copy="${escapeHtml(recordsText(plan))}">${tr("Copy all records")}</button>`;
}

/**
 * Ask `.com` for the Domain Connect link of the domain just ordered for the app. Resolves `{provider, applyUrl}`, or
 * null whenever there is none (404 `no-domain-connect` or `template-not-supported`, 503 `not-configured`, any
 * failure): the records already shown are then the way.
 */
export async function fetchDomainConnect({ comBase, username, serviceId, apex, fetch: f = fetch }) {
  try {
    const r = await f(`${comBase}/api/users/${encodeURIComponent(username)}/apps/${encodeURIComponent(serviceId)}/custom-domain/domain-connect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ apex: apex === "relay" ? "relay" : "forward" }),
      cache: "no-store",
    });
    if (!r.ok) return null;
    const body = await r.json();
    const provider = typeof body?.provider === "string" ? body.provider.trim() : "";
    const applyUrl = typeof body?.applyUrl === "string" ? body.applyUrl : "";
    if (!provider || !/^https:\/\/[^\s]+$/.test(applyUrl)) return null;
    return { provider, applyUrl };
  } catch {
    return null;
  }
}

/** The one-click button for a DNS host that takes Flagship's Domain Connect template. */
export function domainConnectHtml(dc) {
  if (!dc) return "";
  return `<button type="button" class="full-width mt-3" id="sd-cd-dc" data-cd-dc-url="${escapeHtml(dc.applyUrl)}">${escapeHtml(tr("Set it up at {0}", dc.provider))}</button>`;
}

export function apexModeHtml(mode, { relayAvailable = true } = {}) {
  const opt = (value, label, disabled = false) => `<label class="inline-check">
      <input type="radio" name="sd-cd-apex" value="${value}" data-cd-apex${mode === value ? " checked" : ""}${disabled ? " disabled" : ""} />
      <span>${escapeHtml(label)}</span>
    </label>`;
  return `<div class="mt-2" role="radiogroup" aria-label="${escapeHtml(tr("The domain without www"))}">
      <div class="label-tiny">${tr("The domain without www")}</div>
      ${opt("relay", tr("Point it at Flagship (A and AAAA records)"), !relayAvailable)}
      ${opt("forward", tr("My registrar forwards it to the www address"))}
    </div>`;
}

export function buyDomainHtml() {
  const links = REGISTRARS.map((r) => `<a href="${escapeHtml(r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.name)}</a>`).join(" · ");
  return `<div class="mt-3" data-buy-domain>
      <div class="label-tiny">${tr("Buy a domain")}</div>
      <p class="faint-sm mt-1">${tr("No domain yet? Buy one from a registrar, then come back here. Flagship doesn't sell domains.")}</p>
      <p class="faint-sm mt-1">${links}</p>
    </div>`;
}
