/**
 * "Set it up for me" for a custom domain on Cloudflare, for clients that can't call Cloudflare themselves (a browser:
 * Cloudflare's API answers no CORS preflight). The owner's own server makes the calls with the token the owner pastes,
 * for this request only: never stored, never logged, never sent to Flagship's services (docs/app-sync-and-failover.md
 * §6a). Owner sessions only.
 *
 *   POST /api/screens/custom-domain/cloudflare  { step: "preview", input, token }  → { zone, diff, diffSha256 }
 *   POST /api/screens/custom-domain/cloudflare  { step: "apply", input, token, diffSha256 } → { created, updated }
 *
 * The server rebuilds the plan from `input` (dnsPlan), the target must be one of this account's own names, and apply
 * reads Cloudflare again and goes ahead only when the diff is the one the owner was shown.
 */
import { createHash } from "node:crypto";
import {
  CloudflareDnsError,
  cloudflareApplyDiff,
  cloudflareDiffPlan,
  dnsPlan,
  type DnsDiff,
  type DnsPlanInput,
  type FetchLike,
} from "@flagship/protocol";
import type { HttpRequest, HttpResponse } from "./runtime.js";

export const CUSTOM_DOMAIN_CLOUDFLARE_PATH = "/api/screens/custom-domain/cloudflare";
const TOKEN_RE = /^[A-Za-z0-9_-]{20,200}$/;
const J = { "content-type": "application/json", "cache-control": "no-store" } as const;
const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });

/** A stable digest of what a diff would change, so apply can insist on the diff the owner saw. */
export function diffSha256(d: DnsDiff): string {
  const line = (r: { type: string; name: string; content: string }) => `${r.type} ${r.name} ${r.content}`;
  const text = [
    ...d.create.map((r) => `create ${line(r)}`),
    ...d.update.map((u) => `update ${u.from.id ?? ""} ${line(u.from)} -> ${line(u.to)}`),
    ...d.conflict.map((c) => `conflict ${c.reason} ${line(c.record)}`),
  ]
    .sort()
    .join("\n");
  return createHash("sha256").update(text).digest("hex");
}

export interface CustomDomainDnsDeps {
  /** The account's own name zone, `<user>.<apex>`: a target must sit under it. */
  accountZone: string;
  fetch?: FetchLike;
}

export function buildCustomDomainDnsHttp(deps: CustomDomainDnsDeps) {
  const f: FetchLike =
    deps.fetch ??
    (async (url, init) => {
      const r = await fetch(url, { method: init.method, headers: init.headers, ...(init.body !== undefined ? { body: init.body } : {}), signal: AbortSignal.timeout(20_000) });
      return { ok: r.ok, status: r.status, json: () => r.json() };
    });
  const zone = deps.accountZone.toLowerCase();

  return {
    isPath: (path: string) => path === CUSTOM_DOMAIN_CLOUDFLARE_PATH,
    async handle(path: string, method: string, req: HttpRequest, ctx: { companion: boolean }): Promise<HttpResponse | null> {
      if (path !== CUSTOM_DOMAIN_CLOUDFLARE_PATH) return null;
      if (method !== "POST") return json(405, { error: "method not allowed" });
      if (ctx.companion) return json(403, { error: "companion sessions can't change DNS: open your owner app", code: "companion-write-not-allowed" });
      let body: { step?: unknown; input?: Partial<DnsPlanInput>; token?: unknown; diffSha256?: unknown };
      try {
        body = JSON.parse(req.body.toString("utf8"));
      } catch {
        return json(400, { error: "bad body" });
      }
      if (body.step !== "preview" && body.step !== "apply") return json(400, { error: "step must be preview or apply" });
      if (typeof body.token !== "string" || !TOKEN_RE.test(body.token)) return json(400, { error: "That doesn't look like a Cloudflare API token.", code: "token-shape" });
      const i = body.input ?? {};
      const target = typeof i.appTarget === "string" ? i.appTarget.toLowerCase() : "";
      if (!target.endsWith(`.${zone}`)) return json(403, { error: "the target must be one of this account's own names", code: "target-not-own" });
      const planned = dnsPlan({
        domain: String(i.domain ?? ""),
        appTarget: target,
        relayAddresses: {
          ipv4: Array.isArray(i.relayAddresses?.ipv4) ? i.relayAddresses!.ipv4.map(String) : [],
          ipv6: Array.isArray(i.relayAddresses?.ipv6) ? i.relayAddresses!.ipv6.map(String) : [],
        },
        apexMode: i.apexMode === "relay" ? "relay" : "forward",
        ...(i.domainHasNoCaa === true ? { domainHasNoCaa: true } : {}),
      });
      if (!planned.ok) return json(400, { error: "the domain can't be set up", code: planned.problem });
      const o = { token: body.token, fetch: f };
      try {
        const { zone: z, diff } = await cloudflareDiffPlan(o, planned.plan);
        const digest = diffSha256(diff);
        if (body.step === "preview") return json(200, { zone: z.name, plan: planned.plan, diff, diffSha256: digest });
        if (body.diffSha256 !== digest) return json(409, { error: "The records changed since you looked: check them again.", code: "diff-changed", diff, diffSha256: digest });
        const done = await cloudflareApplyDiff(o, z.id, diff);
        return json(200, { zone: z.name, ...done });
      } catch (e) {
        if (e instanceof CloudflareDnsError) return json(e.code === "conflicts" ? 409 : 502, { error: e.message, code: `cloudflare-${e.code}` });
        return json(502, { error: "Cloudflare couldn't be reached from this server.", code: "cloudflare-unreachable" });
      }
    },
  };
}
