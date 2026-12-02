/**
 * Domain Connect (docs/app-sync-and-failover.md §6a; the open standard at github.com/Domain-Connect/spec): the owner's
 * DNS host applies Flagship's fixed template to their domain after signing them in itself. No DNS token exists
 * anywhere; Flagship never reaches the owner's DNS account.
 *
 * `.com` finds the host from the public `_domainconnect.<domain>` TXT record and its settings document, checks that the
 * host carries Flagship's template, and signs the synchronous apply link (RS256 over the query, key published at
 * `<key>.<DOMAIN_CONNECT_KEY_DOMAIN>`). It signs only for the domain the account already ordered for that app, pointing
 * at that app's own name, so a signed link can't be used to aim someone's domain at another app.
 */

export const DC_PROVIDER_ID = "flagshipserver.com";
export const DC_SERVICE_ID = "app-domain";
/** The TXT records holding the public key live under `<key>.<this>`. */
export const DC_KEY_DOMAIN = "domainconnect.flagshipserver.com";
export const DC_KEY_HOST = "_dck1";

export interface DcSettings {
  providerId: string;
  providerName: string;
  providerDisplayName?: string;
  urlSyncUX: string;
  urlAPI: string;
}

const HOSTNAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** The `_domainconnect` TXT value: a host name (the spec allows a path after it only for urlAPI; we take the host). */
export function parseDcTxt(values: readonly string[]): string | null {
  for (const raw of values) {
    const v = raw.replace(/^"|"$/g, "").trim().toLowerCase().replace(/\/+$/, "");
    if (HOSTNAME.test(v.split("/")[0]!)) return v;
  }
  return null;
}

const httpsUrl = (v: unknown): v is string => {
  if (typeof v !== "string") return false;
  try {
    const u = new URL(v);
    return u.protocol === "https:" && HOSTNAME.test(u.hostname) && !u.search && !u.hash;
  } catch {
    return false;
  }
};

export function parseDcSettings(v: unknown): DcSettings | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  if (typeof r.providerId !== "string" || !/^[A-Za-z0-9._-]{1,100}$/.test(r.providerId)) return null;
  if (typeof r.providerName !== "string" || r.providerName.length === 0 || r.providerName.length > 100) return null;
  if (!httpsUrl(r.urlSyncUX) || !httpsUrl(r.urlAPI)) return null;
  return {
    providerId: r.providerId,
    providerName: r.providerName,
    ...(typeof r.providerDisplayName === "string" && r.providerDisplayName.length <= 100 ? { providerDisplayName: r.providerDisplayName } : {}),
    urlSyncUX: (r.urlSyncUX as string).replace(/\/+$/, ""),
    urlAPI: (r.urlAPI as string).replace(/\/+$/, ""),
  };
}

export interface DcApplyInput {
  /** The zone the DNS host manages (the domain the `_domainconnect` record was found at). */
  zone: string;
  /** The name under the zone the records go below ("" for the zone itself). */
  host: string;
  /** Which template groups: "www" (the www CNAME), "apex" (A/AAAA to the relay). */
  groups: Array<"www" | "apex">;
  /** The app's own name, `<label>.<user>.<apex>`. */
  target: string;
  ip4?: string;
  ip6?: string;
}

/** The query in the order it is signed and sent (everything but `key` and `sig`). */
export function dcApplyQuery(i: DcApplyInput): string {
  const p: Array<[string, string]> = [["domain", i.zone]];
  if (i.host) p.push(["host", i.host]);
  p.push(["groupId", i.groups.join(",")], ["target", i.target]);
  if (i.ip4) p.push(["ip4", i.ip4]);
  if (i.ip6) p.push(["ip6", i.ip6]);
  return p.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
}

/** The synchronous apply link: the query signed with RS256, then `key` and `sig` (sig last, as Cloudflare requires). */
export async function dcApplyUrl(settings: DcSettings, i: DcApplyInput, signRs256: (data: Uint8Array) => Promise<Uint8Array>): Promise<string> {
  const query = dcApplyQuery(i);
  const sig = await signRs256(new TextEncoder().encode(query));
  const sigB64 = btoa(String.fromCharCode(...sig));
  return `${settings.urlSyncUX}/v2/domainTemplates/providers/${encodeURIComponent(DC_PROVIDER_ID)}/services/${encodeURIComponent(DC_SERVICE_ID)}/apply?${query}&key=${encodeURIComponent(DC_KEY_HOST)}&sig=${encodeURIComponent(sigB64)}`;
}

/** Where to ask whether the host carries Flagship's template (200 = yes). */
export function dcTemplateUrl(settings: DcSettings): string {
  return `${settings.urlAPI}/v2/domainTemplates/providers/${encodeURIComponent(DC_PROVIDER_ID)}/services/${encodeURIComponent(DC_SERVICE_ID)}`;
}

/** The public key as the spec's TXT records under `<DC_KEY_HOST>.<DC_KEY_DOMAIN>`: `p=<n>,a=RS256,d=<base64 piece>`. */
export function dcKeyTxtRecords(spkiDerBase64: string, pieceLen = 200): string[] {
  const pieces: string[] = [];
  for (let i = 0; i < spkiDerBase64.length; i += pieceLen) pieces.push(spkiDerBase64.slice(i, i + pieceLen));
  return pieces.map((d, n) => `p=${n + 1},a=RS256,d=${d}`);
}
