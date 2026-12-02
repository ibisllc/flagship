/**
 * The DNS records a custom domain needs, and how they differ from what the DNS host holds
 * (docs/app-sync-and-failover.md §6 and §6a). Pure functions, the same in every client: no model, no network.
 *
 *   dnsPlan  the exact records: `www.<domain>` CNAME the app's main name; for the bare domain either nothing (the
 *            registrar forwards it to `https://www.<domain>`) or the relay's A and AAAA; and `CAA 0 issue
 *            "letsencrypt.org"` when the caller says the domain has no CAA.
 *   dnsDiff  `create`, `update` and `conflict` lines against the records the DNS host reports. It never deletes. A
 *            conflict names the record in the way; apply nothing while there is one.
 */
import { isOwnZone } from "./ownZones.js";

export type DnsRecordType = "A" | "AAAA" | "CNAME" | "CAA" | (string & {});

/**
 * One record. `name` is a full lowercase name without the trailing dot. `id` is the DNS host's, when it has one;
 * `proxied` is true when the host answers with its own proxy instead (TLS would then end at the host, not the box).
 */
export interface DnsRecord {
  type: DnsRecordType;
  name: string;
  content: string;
  id?: string;
  proxied?: boolean;
}

export type ApexMode = "forward" | "relay";

export interface DnsPlanInput {
  domain: string;
  /** The app's main name, `<label>.<user>.<apex>`. */
  appTarget: string;
  relayAddresses: { ipv4: readonly string[]; ipv6: readonly string[] };
  apexMode: ApexMode;
  /** True only when the caller checked that the domain has no CAA record. */
  domainHasNoCaa?: boolean;
}

export type DnsPlanProblem =
  | "domain-invalid"
  | "domain-starts-with-www"
  | "domain-public-suffix"
  | "domain-own-zone"
  | "target-invalid"
  | "relay-address-invalid"
  | "relay-addresses-missing";

export interface DnsPlan {
  /** The domain in ASCII (punycode for an IDN). */
  domain: string;
  www: string;
  apexMode: ApexMode;
  records: DnsRecord[];
}

export type DnsPlanResult = { ok: true; plan: DnsPlan } | { ok: false; problem: DnsPlanProblem };

export const CAA_LETSENCRYPT = '0 issue "letsencrypt.org"';

/**
 * Public suffixes that take registrations below them (a small, fixed part of the Public Suffix List: the common
 * country second levels and hosting suffixes). A single label is always refused; this catches `co.uk`-style input.
 */
export const MULTI_LABEL_PUBLIC_SUFFIXES: readonly string[] = [
  "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "gr.jp", "ad.jp", "ed.jp", "lg.jp",
  "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
  "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk",
  "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw",
  "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
  "com.my", "net.my", "org.my", "edu.my", "gov.my",
  "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in",
  "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
  "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
  "co.th", "in.th", "ac.th", "go.th", "or.th",
  "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
  "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
  "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "eco.br", "app.br", "dev.br",
  "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
  "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
  "com.co", "net.co", "org.co", "gov.co", "edu.co",
  "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
  "com.ve", "net.ve", "org.ve", "gob.ve",
  "cl.cl",
  "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za",
  "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
  "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
  "com.gh", "org.gh", "gov.gh", "edu.gh",
  "co.ug", "or.ug", "ac.ug", "go.ug",
  "co.tz", "or.tz", "ac.tz", "go.tz",
  "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
  "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma",
  "com.cm", "net.cm", "co.cm", "gov.cm",
  "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr", "info.tr",
  "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
  "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
  "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
  "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua",
  "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru",
  "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl", "waw.pl", "biz.pl", "info.pl",
  "co.at", "or.at", "ac.at", "gv.at",
  "com.es", "nom.es", "org.es", "gob.es", "edu.es",
  "com.pt", "org.pt", "gov.pt", "edu.pt",
  "co.it", "gov.it", "edu.it",
  "com.gr", "net.gr", "org.gr", "gov.gr", "edu.gr",
  "com.cy", "net.cy", "org.cy", "gov.cy",
  "co.hu", "org.hu", "info.hu",
  "com.ro", "org.ro", "info.ro", "nom.ro",
  "co.rs", "org.rs", "edu.rs", "in.rs",
  "com.hr", "from.hr", "iz.hr",
  "co.no", "priv.no",
  "co.uz", "com.uz",
  "com.kz", "org.kz",
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "herokuapp.com",
  "fly.dev", "appspot.com", "blogspot.com", "cloudfront.net", "azurewebsites.net", "web.app", "firebaseapp.com",
  "duckdns.org", "no-ip.org", "dyndns.org", "ngrok.io", "ngrok.app", "onrender.com", "glitch.me",
];

const PUBLIC_SUFFIX_SET = new Set(MULTI_LABEL_PUBLIC_SUFFIXES);
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** The name in ASCII (punycode for an IDN), lowercase, no trailing dot; null when it isn't a hostname. */
export function asciiHostname(input: string): string | null {
  const raw = input.trim().replace(/\.$/, "");
  if (raw.length === 0 || /[\s/:@?#\\[\]*%]/.test(raw)) return null;
  let host: string;
  try {
    host = new URL(`http://${raw}/`).hostname;
  } catch {
    return null;
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (host.length === 0 || host.length > 253) return null;
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL_RE.test(l))) return null;
  if (/^[0-9]+$/.test(labels[labels.length - 1]!)) return null;
  return host;
}

/** True when `domain` (ASCII) is itself a public suffix, so it can't be one person's domain. */
export function isPublicSuffix(domain: string): boolean {
  const d = domain.toLowerCase().replace(/\.$/, "");
  return !d.includes(".") || PUBLIC_SUFFIX_SET.has(d);
}

/** The domain the user typed, checked: ASCII form, or why it can't be used. */
export function normalizeCustomDomain(input: string): { ok: true; domain: string } | { ok: false; problem: DnsPlanProblem } {
  const d = asciiHostname(input);
  if (!d) return { ok: false, problem: "domain-invalid" };
  if (d.startsWith("www.")) return { ok: false, problem: "domain-starts-with-www" };
  if (isPublicSuffix(d)) return { ok: false, problem: "domain-public-suffix" };
  if (isOwnZone(d)) return { ok: false, problem: "domain-own-zone" };
  return { ok: true, domain: d };
}

const IPV4_RE = /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;

/** An IPv4 address as written in a record, or null. */
export function canonicalIpv4(a: string): string | null {
  const s = a.trim();
  return IPV4_RE.test(s) ? s : null;
}

/** An IPv6 address in its compressed lowercase form (RFC 5952, as the URL parser writes it), or null. */
export function canonicalIpv6(a: string): string | null {
  const s = a.trim();
  if (!s.includes(":") || /[^0-9a-fA-F:.]/.test(s)) return null;
  try {
    const h = new URL(`http://[${s}]/`).hostname;
    return h.slice(1, -1);
  } catch {
    return null;
  }
}

function dedupe(xs: string[]): string[] {
  return [...new Set(xs)];
}

export function dnsPlan(input: DnsPlanInput): DnsPlanResult {
  const n = normalizeCustomDomain(input.domain);
  if (!n.ok) return n;
  const domain = n.domain;
  const target = asciiHostname(input.appTarget);
  if (!target || target === domain || target.endsWith("." + domain)) return { ok: false, problem: "target-invalid" };
  const www = `www.${domain}`;
  const records: DnsRecord[] = [{ type: "CNAME", name: www, content: target }];
  if (input.apexMode === "relay") {
    const v4 = input.relayAddresses.ipv4.map(canonicalIpv4);
    const v6 = input.relayAddresses.ipv6.map(canonicalIpv6);
    if (v4.some((a) => a === null) || v6.some((a) => a === null)) return { ok: false, problem: "relay-address-invalid" };
    if (v4.length + v6.length === 0) return { ok: false, problem: "relay-addresses-missing" };
    for (const a of dedupe(v4 as string[])) records.push({ type: "A", name: domain, content: a });
    for (const a of dedupe(v6 as string[])) records.push({ type: "AAAA", name: domain, content: a });
  } else if (input.apexMode !== "forward") {
    return { ok: false, problem: "domain-invalid" };
  }
  if (input.domainHasNoCaa === true) records.push({ type: "CAA", name: domain, content: CAA_LETSENCRYPT });
  return { ok: true, plan: { domain, www, apexMode: input.apexMode, records } };
}

export interface DnsUpdate {
  from: DnsRecord;
  to: DnsRecord;
}

export interface DnsConflict {
  record: DnsRecord;
  reason: DnsConflictReason;
}

export type DnsConflictReason =
  | "www-has-other-record"
  | "www-cname-elsewhere"
  | "apex-address-not-relay"
  | "apex-has-cname"
  | "caa-present";

export interface DnsDiff {
  create: DnsRecord[];
  update: DnsUpdate[];
  conflict: DnsConflict[];
}

function normName(n: string): string {
  return n.trim().toLowerCase().replace(/\.$/, "");
}

function normContent(type: string, c: string): string {
  const s = c.trim();
  if (type === "CNAME") return s.toLowerCase().replace(/\.$/, "");
  if (type === "AAAA") return canonicalIpv6(s) ?? s.toLowerCase();
  if (type === "CAA") return s.replace(/\s+/g, " ").toLowerCase();
  return s;
}

/** The zone a Flagship name lives in: the name without its first label. */
function zoneOf(name: string): string {
  const i = name.indexOf(".");
  return i === -1 ? name : name.slice(i + 1);
}

/**
 * Compare the plan with the records the DNS host reports. A `www` CNAME that points into the same account zone as the
 * plan's target (the old `<user>.<apex>` stub, or the app's name before a rename) is ours and becomes an update, as
 * does one of our records the host proxies; any
 * other record at `www`, an apex address that isn't the relay's (relay mode), an apex CNAME (relay mode) or a CAA the
 * plan didn't expect is a conflict. Records at other names are never touched.
 */
export function dnsDiff(plan: DnsPlan, existing: readonly DnsRecord[]): DnsDiff {
  const out: DnsDiff = { create: [], update: [], conflict: [] };
  const domain = normName(plan.domain);
  const www = normName(plan.www);
  const ex = existing.map((r) => ({ ...r, type: r.type.toUpperCase(), name: normName(r.name) }));
  const atWww = ex.filter((r) => r.name === www);
  const atApex = ex.filter((r) => r.name === domain);
  const wanted = (type: string, name: string) => plan.records.filter((r) => r.type === type && r.name === name);

  for (const want of wanted("CNAME", www)) {
    const target = normContent("CNAME", want.content);
    const zone = zoneOf(target);
    let satisfied = false;
    for (const r of atWww) {
      if (r.type !== "CNAME") {
        out.conflict.push({ record: r, reason: "www-has-other-record" });
        continue;
      }
      const cur = normContent("CNAME", r.content);
      if (cur === target && r.proxied !== true) satisfied = true;
      else if (cur === target || cur === zone || cur.endsWith("." + zone)) {
        out.update.push({ from: r, to: { ...want, ...(r.id !== undefined ? { id: r.id } : {}) } });
        satisfied = true;
      } else out.conflict.push({ record: r, reason: "www-cname-elsewhere" });
    }
    if (!satisfied) out.create.push(want);
  }

  if (plan.apexMode === "relay") {
    for (const r of atApex) if (r.type === "CNAME") out.conflict.push({ record: r, reason: "apex-has-cname" });
    for (const type of ["A", "AAAA"] as const) {
      const want = wanted(type, domain);
      const relay = new Set(want.map((r) => normContent(type, r.content)));
      const have = new Set<string>();
      for (const r of atApex.filter((x) => x.type === type)) {
        const c = normContent(type, r.content);
        if (relay.has(c) && r.proxied === true) {
          out.update.push({ from: r, to: { type, name: domain, content: c, ...(r.id !== undefined ? { id: r.id } : {}) } });
          have.add(c);
        } else if (relay.has(c)) have.add(c);
        else out.conflict.push({ record: r, reason: "apex-address-not-relay" });
      }
      for (const r of want) if (!have.has(normContent(type, r.content))) out.create.push(r);
    }
  }

  for (const want of wanted("CAA", domain)) {
    const caa = atApex.filter((r) => r.type === "CAA");
    if (caa.some((r) => normContent("CAA", r.content) === normContent("CAA", want.content))) continue;
    if (caa.length > 0) for (const r of caa) out.conflict.push({ record: r, reason: "caa-present" });
    else out.create.push(want);
  }
  return out;
}
