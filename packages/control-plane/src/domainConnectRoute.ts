/**
 * `POST /api/users/<u>/apps/<serviceId>/custom-domain/domain-connect` (domainConnect.ts): for the domain this account
 * already ordered for this app, find the domain's DNS host by Domain Connect and return the signed apply link the
 * owner opens. The body picks the bare domain's handling: `{ apex: "relay" | "forward" }` ("forward": only the www
 * record; the owner forwards the bare domain at their registrar).
 *
 * Answers: 200 `{ provider, applyUrl }`; 404 `no-order` (no domain ordered for the app), `no-domain-connect` (the DNS
 * host doesn't speak it), `template-not-supported` (the host speaks it but hasn't taken Flagship's template yet);
 * 503 `not-configured` (no signing key). The apps then show the records to add by hand, as for any DNS host.
 */
import { bareDomainOf, appMainName } from "./customDomainVerifier.js";
import { DC_KEY_HOST, dcApplyUrl, dcTemplateUrl, parseDcSettings, parseDcTxt, type DcSettings } from "./domainConnect.js";
import type { UserServiceAliasStorage } from "@flagship/storage";

export interface DomainConnectRouteDeps {
  customDomainOrders: { get(username: string, serviceId: string): Promise<{ fqdn: string } | null | undefined> };
  aliases: Pick<UserServiceAliasStorage, "get">;
  servicesApex: string;
  relay: { ipv4?: string; ipv6?: string };
  /** RS256 with the key whose public half is published at `_dck1.domainconnect.flagshipserver.com`; null when unset. */
  signRs256: ((data: Uint8Array) => Promise<Uint8Array>) | null;
  /** TXT values at a name (DNS over HTTPS). */
  txt(name: string): Promise<string[]>;
  fetch(url: string): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;
  isPublicSuffix(domain: string): boolean;
}

type Out = { status: number; body: unknown };
const no = (status: number, code: string, error: string): Out => ({ status, body: { code, error } });

/** Walk up from the domain to the first name with a `_domainconnect` record, never past a public suffix. */
async function discover(d: DomainConnectRouteDeps, domain: string): Promise<{ zone: string; host: string; settings: DcSettings } | null> {
  const labels = domain.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const zone = labels.slice(i).join(".");
    if (d.isPublicSuffix(zone)) return null;
    const api = parseDcTxt(await d.txt(`_domainconnect.${zone}`).catch(() => []));
    if (!api) continue;
    const r = await d.fetch(`https://${api}/v2/${encodeURIComponent(zone)}/settings`).catch(() => null);
    const settings = r && r.ok ? parseDcSettings(await r.json().catch(() => null)) : null;
    if (!settings) return null;
    return { zone, host: labels.slice(0, i).join("."), settings };
  }
  return null;
}

export async function handleDomainConnect(d: DomainConnectRouteDeps, username: string, serviceId: string, body: unknown): Promise<Out> {
  const u = username.toLowerCase();
  const apex = (body as { apex?: unknown } | null)?.apex === "relay" ? "relay" : "forward";
  const order = await d.customDomainOrders.get(u, serviceId);
  const bare = order ? bareDomainOf(order.fqdn) : null;
  if (!order || !bare) return no(404, "no-order", "Order the custom domain for this app first.");
  if (!d.signRs256) return no(503, "not-configured", "Domain Connect isn't set up on this service yet.");
  const found = await discover(d, bare);
  if (!found) return no(404, "no-domain-connect", "This domain's DNS host doesn't offer one-click setup: add the records by hand.");
  const t = await d.fetch(dcTemplateUrl(found.settings)).catch(() => null);
  if (!t || !t.ok) return no(404, "template-not-supported", `${found.settings.providerDisplayName ?? found.settings.providerName} doesn't offer one-click setup for Flagship yet: add the records by hand.`);
  const relayOk = apex === "relay" && (d.relay.ipv4 || d.relay.ipv6);
  const applyUrl = await dcApplyUrl(
    found.settings,
    {
      zone: found.zone,
      host: found.host,
      groups: relayOk ? ["www", "apex"] : ["www"],
      target: await appMainName(d.aliases, u, serviceId, d.servicesApex),
      ...(relayOk && d.relay.ipv4 ? { ip4: d.relay.ipv4 } : {}),
      ...(relayOk && d.relay.ipv6 ? { ip6: d.relay.ipv6 } : {}),
    },
    d.signRs256,
  );
  return { status: 200, body: { provider: found.settings.providerDisplayName ?? found.settings.providerName, applyUrl, keyHost: DC_KEY_HOST } };
}
