/**
 * Custom domains on the box (docs/app-sync-and-failover.md §6). `.com` routes a verified `www.<domain>` (and its bare
 * `<domain>`) to the app's main name `<label>.<user>.<apex>`, so the relay hands those connections to whichever server
 * holds that slot: the app's primary. This module, on every server:
 *
 *   - reads each installed app's custom domain from `.com` (only a confirmed one counts);
 *   - tracks who holds each app's main name from the relay's DOMAIN_GRANTED broadcasts;
 *   - on the holder, issues and renews the certificates for `www.<domain>` and `<domain>` (one each, TLS-ALPN-01
 *     through the relay's passthrough: the bare name validates only when its A/AAAA point at the relay, so it has
 *     its own back-off and never holds up `www`);
 *   - maps both names to the app for the TLS server: `www.<domain>` serves the app, the bare `<domain>` answers a 308
 *     to `https://www.<domain><path>`.
 *
 * A standby gets the certificate from the primary through exportCustomDomainCert / importCustomDomainCert
 * (acme/customDomainCert.ts) once the sync channel carries it; until then a promoted standby issues its own.
 */
import type { AcmeIssuer } from "./acme.js";
import { LetsEncryptIssuer, type AlpnChallengeServer, type LeEnvironment } from "./acme/letsEncryptIssuer.js";
import { customCertStoreKey, ensureLeadCustomDomainCert, type CustomCertPersistence } from "./acme/customDomainCert.js";
import type { CertManager } from "./certManager.js";
import type { HttpResponse } from "./runtime.js";

export interface CustomDomainApp {
  serviceId: string;
  /** The app's URL label on this account (alias applied). */
  label: string;
}

export interface CustomDomainEntry {
  serviceId: string;
  label: string;
  www: string;
  /** The bare domain of a `www.` order; null when the order is some other name. */
  bare: string | null;
  /** The app's main name, `<label>.<user>.<apex>`. */
  mainName: string;
}

export interface CustomCertLoader {
  load(key: string): Promise<{ certPem: string; privateKeyPem: string; notAfter: number } | null>;
}

export interface CustomDomainServingOptions {
  /** This box's own name, `<server>.<user>.<apex>`. */
  serverFqdn: string;
  apps: () => CustomDomainApp[];
  /** `.com`'s answer for one app (`GET /api/users/<u>/apps/<serviceId>/custom-domain`). */
  readDomain: (serviceId: string) => Promise<{ fqdn: string | null; confirmed?: boolean } | null>;
  /** Null: this box serves custom certs it already holds but cannot issue (TLS outside this process). */
  issuer: AcmeIssuer | null;
  certManager: CertManager;
  persistence: (CustomCertPersistence & CustomCertLoader) | null;
  /** Renew once a cert has less than this left. Default 30 days. */
  renewalWindowMs?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  now?: () => number;
  log?: (m: string) => void;
}

const DAY = 86_400_000;

/** The bare domain routed with a `www.` order (as `.com` derives it); null otherwise. */
export function bareOfWww(fqdn: string): string | null {
  const f = fqdn.toLowerCase();
  if (!f.startsWith("www.")) return null;
  const bare = f.slice(4);
  return bare.includes(".") && !bare.startsWith("www.") ? bare : null;
}

/** The 308 a bare custom domain answers: the same path on `https://www.<domain>`. */
export function bareDomainRedirect(www: string, path: string): HttpResponse {
  const p = path.startsWith("/") ? path : `/${path}`;
  return {
    status: 308,
    headers: { location: `https://${www}${p}`, "content-type": "text/plain; charset=utf-8", "cache-control": "max-age=3600" },
    body: "",
  };
}

/**
 * Let's Encrypt over TLS-ALPN-01 for custom domains, built on the first issuance (most boxes never have one): the box
 * presents the challenge on its own TLS server, which the relay reaches through the domain's redirection.
 */
export function lazyCustomDomainIssuer(o: {
  email: string;
  environment: LeEnvironment;
  alpn: AlpnChallengeServer;
  accountKey: () => Promise<string>;
  directoryUrl?: string;
}): AcmeIssuer {
  let le: Promise<LetsEncryptIssuer> | null = null;
  return {
    async issue(names) {
      le ??= o.accountKey().then(
        (accountKeyPem) =>
          new LetsEncryptIssuer({
            email: o.email,
            environment: o.environment,
            accountKeyPem,
            alpn: o.alpn,
            ...(o.directoryUrl ? { directoryUrl: o.directoryUrl } : {}),
          }),
      );
      const issuer = await le.catch((e: unknown) => {
        le = null;
        throw e;
      });
      return issuer.issue(names);
    },
  };
}

export class CustomDomainServing {
  private entries: CustomDomainEntry[] = [];
  private readonly known = new Set<string>();
  private readonly holders = new Map<string, string>();
  private readonly retry = new Map<string, { failures: number; at: number }>();
  private readonly rehydrated = new Set<string>();
  private readonly zone: string;
  private running: Promise<void> | null = null;
  private readonly log: (m: string) => void;

  constructor(private readonly o: CustomDomainServingOptions) {
    const own = o.serverFqdn.toLowerCase();
    this.zone = own.slice(own.indexOf(".") + 1);
    this.log = o.log ?? ((m) => console.log(`[custom-domains] ${m}`));
  }

  private now(): number {
    return (this.o.now ?? Date.now)();
  }

  /** The relay's broadcast: `fqdn` is now held by `ownerServerId`. */
  onDomainGranted(e: { fqdn: string; ownerServerId: string }): void {
    const name = e.fqdn.toLowerCase();
    const before = this.holders.get(name);
    this.holders.set(name, e.ownerServerId.toLowerCase());
    if (before !== e.ownerServerId.toLowerCase() && this.entries.some((x) => x.mainName === name)) void this.tick();
  }

  /** Whether this box holds the app's main name now (it is the app's primary for the relay). */
  holdsMainName(label: string): boolean {
    return this.holders.get(`${label.toLowerCase()}.${this.zone}`) === this.o.serverFqdn.toLowerCase();
  }

  domains(): readonly CustomDomainEntry[] {
    return this.entries;
  }

  /** The app a custom name serves: `www.<domain>` (or any other ordered name). Not the bare domain (it redirects). */
  appForSni(sni: string): string | undefined {
    const s = sni.toLowerCase();
    return this.entries.find((e) => e.www === s)?.serviceId;
  }

  /** A name that is, or was since start, one of this box's custom domains: it never reaches the daemon's own surface. */
  isCustomName(sni: string): boolean {
    return this.known.has(sni.toLowerCase());
  }

  /** For a bare custom domain, the `www` name to redirect to; null for any other name. */
  bareRedirectTarget(sni: string): string | null {
    const s = sni.toLowerCase();
    return this.entries.find((e) => e.bare === s)?.www ?? null;
  }

  /** Read every installed app's custom domain from `.com`. A failed read keeps what the box had for that app. */
  async refresh(): Promise<void> {
    const next: CustomDomainEntry[] = [];
    for (const app of this.o.apps()) {
      const prev = this.entries.find((e) => e.serviceId === app.serviceId);
      let r: Awaited<ReturnType<CustomDomainServingOptions["readDomain"]>>;
      try {
        r = await this.o.readDomain(app.serviceId);
      } catch {
        if (prev) next.push({ ...prev, label: app.label.toLowerCase(), mainName: `${app.label.toLowerCase()}.${this.zone}` });
        continue;
      }
      if (!r || !r.fqdn || r.confirmed !== true) continue;
      const www = r.fqdn.toLowerCase();
      const label = app.label.toLowerCase();
      next.push({ serviceId: app.serviceId, label, www, bare: bareOfWww(www), mainName: `${label}.${this.zone}` });
    }
    this.entries = next;
    for (const e of next) {
      this.known.add(e.www);
      if (e.bare) this.known.add(e.bare);
    }
    await this.rehydrate();
  }

  /** Serve certs this box saved before a restart (also on a standby that got them from the primary). */
  private async rehydrate(): Promise<void> {
    if (!this.o.persistence) return;
    for (const e of this.entries) {
      for (const name of [e.www, ...(e.bare ? [e.bare] : [])]) {
        if (this.rehydrated.has(name) || this.o.certManager.customNotAfter(name) > this.now()) continue;
        this.rehydrated.add(name);
        const c = await this.o.persistence.load(customCertStoreKey(name)).catch(() => null);
        if (c && c.notAfter > this.now()) {
          this.o.certManager.installCustom(name, { certPem: c.certPem, privateKeyPem: c.privateKeyPem }, c.notAfter);
        }
      }
    }
  }

  /** On the holder of an app's main name, issue what is missing or due. Never throws. */
  tick(): Promise<void> {
    if (this.running) return this.running;
    const round = this.round().finally(() => {
      if (this.running === round) this.running = null;
    });
    this.running = round;
    return round;
  }

  private async round(): Promise<void> {
    if (!this.o.issuer) return;
    for (const e of this.entries) {
      if (!this.holdsMainName(e.label)) continue;
      for (const name of [e.www, ...(e.bare ? [e.bare] : [])]) await this.ensure(name);
    }
  }

  private async ensure(name: string): Promise<void> {
    const now = this.now();
    const r = this.retry.get(name);
    if (r && r.at > now) return;
    try {
      const out = await ensureLeadCustomDomainCert({
        role: "lead",
        fqdn: name,
        username: this.zone.split(".")[0] ?? "",
        issuer: this.o.issuer!,
        certManager: this.o.certManager,
        certStore: this.o.persistence,
        renewalWindowMs: this.o.renewalWindowMs ?? 30 * DAY,
        now: () => this.now(),
      });
      this.retry.delete(name);
      if (out.issued) this.log(`certificate in for ${name}`);
    } catch (err) {
      const failures = (r?.failures ?? 0) + 1;
      const base = this.o.backoffBaseMs ?? 60 * 60_000;
      const max = this.o.backoffMaxMs ?? DAY;
      this.retry.set(name, { failures, at: now + Math.min(max, base * 2 ** (failures - 1)) });
      this.log(`no certificate for ${name} yet (${(err as Error).message}); trying again later`);
    }
  }

  /**
   * Read `.com` every `refreshMs` (custom domains rarely change; one public read per installed app) and issue what is
   * due every `tickMs` (local only). The first read waits `firstDelayMs` so the apps are loaded; a DOMAIN_GRANTED for
   * a main name issues at once.
   */
  start(o: { refreshMs?: number; tickMs?: number; firstDelayMs?: number } = {}): () => void {
    const timers: NodeJS.Timeout[] = [];
    const refresh = () => void this.refresh().then(() => this.tick(), () => undefined);
    const first = setTimeout(refresh, o.firstDelayMs ?? 20_000);
    first.unref?.();
    const every = (ms: number, fn: () => void) => {
      const t = setInterval(fn, ms);
      t.unref?.();
      timers.push(t);
    };
    every(o.refreshMs ?? 60 * 60_000, refresh);
    every(o.tickMs ?? 10 * 60_000, () => void this.tick());
    return () => {
      clearTimeout(first);
      for (const t of timers) clearInterval(t);
    };
  }
}
