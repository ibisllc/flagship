# Runbook: `npm run url-watch`, where our hostnames point

The recovery surface stays on `recovery.flagshipserver.com`, in the same Cloudflare account and zone as
everything else (owner decision 2026-12-05, pq-suites.md §32.5). So anyone who gets Workers Routes write
or DNS edit on the `flagshipserver.com` zone could repoint the host that unwraps every owner's UMK. We
accept that risk, keep it small (per-Worker tokens, hardware-key 2FA: `recovery-subdomain.md` "Narrow
every Cloudflare token") and **watch for it**: this monitor checks, every hour, that every hostname we
serve still points where we expect.

## What it checks

Expected state lives in **`release/url-expectations.json`** (committed; a change is a reviewed commit on
`main`). The code is `scripts/url-watch-lib.ts` (pure, tested) and `scripts/url-watch.ts` (the CLI).

| Check | Source | Deviation when |
|---|---|---|
| Who answers each host | Cloudflare API: Worker routes per zone, Worker custom domains | a host is answered by another Worker (custom domain beats route; the most specific route wins), a route or custom domain is added, removed or moved to another script |
| Zone inventory | Cloudflare API: every DNS record in flagshipserver.com, flagship.services, voi.ci, fshp.tech, fshp.app | a record matches no rule (type, name, content, proxy state), or a required record is gone (the services wildcard, the fshp.tech / fshp.app apex records) |
| Dangling CNAMEs | every CNAME in the zones, and each host's public answer | the target does not resolve: whoever claims it at the provider (GitHub Pages, Heroku, a bucket, Fly, …) would serve our name (the classic takeover; the `web.` Surge record of 2026-10-10 was one) |
| Public DNS | DNS over HTTPS (1.1.1.1) | a proxied host resolves outside Cloudflare's ranges; `*.flagship.services` (a random label) is not exactly the relay's addresses; a host does not resolve |
| CAA | DNS over HTTPS | `flagship.services` allows anything but Let's Encrypt (`issue` and `issuewild`); the other zones are reported only |
| TLS | a handshake to each host | the certificate does not verify, its issuer is not an expected CA, or it ends within 14 days |
| HTTP | `GET /` without following redirects | the apex, webapp., remote., the mirrors answer an unexpected status |
| **Recovery release** | the live `/release-manifest.json`, `/release-signature.json` and every file the manifest lists | no signed release is committed; the live manifest is not the **latest** one committed in `release/recovery/` (an older signed release, or one nobody signed); the served signature does not verify under `RECOVERY_RELEASE_PIN` (both halves, `scripts/recovery-release.ts` `verifyRecoveryRelease`); a live file's bytes differ from the manifest; the page's CSP lacks one of the expected directives |
| Audit log | Cloudflare account audit log since the last run (default 70 minutes) | any Worker route or custom-domain change; a DNS change in flagshipserver.com, voi.ci or fshp.tech (challenge TXT records excepted); any deploy of `flagship-recovery`. Other changes (`.com` deploys, `.com`'s DNS writes in flagship.services and fshp.app) are counted, not alerted |

Gym names (`gym.`, `webapp.gym.`, `recovery.gym.`, …) are checked with `--gym`; the gym's DNS records are
part of the zone inventory either way.

`scripts/recovery-release.ts verify-live` stays: it compares the live host with a fresh local build (use
it right after a deploy). `url-watch` compares the live host with the latest committed signature, needs
no build and runs hourly.

## Running it

```sh
npm run url-watch                             # report; exit 1 on any deviation, 2 if it could not run
npm run url-watch -- --gym                    # also the gym's names
npm run url-watch -- --since-minutes 1440     # read a day of audit log
npm run url-watch -- --json                   # machine-readable
npm run ops -- urls                           # the summary inside npm run ops (also in plain `npm run ops`)
```

Without `CLOUDFLARE_URL_WATCH_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` it runs the public half only (DNS, CAA,
TLS, HTTP, recovery release) and says the Cloudflare half was skipped. The recovery signature check needs
`@flagship/protocol` built (`npx tsc -b packages/protocol`); without it that check is a deviation. It
prints no token, actor email or IP: audit entries are named by actor type only.

## Owner: set it up

1. **Read-only Cloudflare token** (My Profile → API Tokens → Create Custom Token), named
   `url-watch (read-only)`, with **only** read permissions:
   - Account → Account Settings → Read; Account → Audit Logs → Read (some dashboards list it as Account
     Analytics or Access: Audit Logs; choose the read one); Account → Workers Scripts → Read;
   - Zone → Zone → Read; Zone → DNS → Read; Zone → Workers Routes → Read; for the zones
     flagshipserver.com, flagship.services, voi.ci, fshp.tech, fshp.app;
   - optional: a TTL of a year (renew yearly).
   Never add an Edit permission to it: it sits in GitHub Actions. Check it by running locally once:
   `CLOUDFLARE_URL_WATCH_TOKEN=… CLOUDFLARE_ACCOUNT_ID=… npm run url-watch -- --gym --since-minutes 1440`.
2. **First dry run: tune the expectations.** The record rules were written from the code and the docs, not
   read from the zones (no token was available). The first run with the token will list `dns.unexpected`
   for any record nobody wrote down (mail, DKIM, verification TXT, leftovers). For each one: delete it if
   nobody needs it (a leftover record is exactly what a takeover uses), otherwise add a rule to
   `release/url-expectations.json` with a `why`, commit on `main`. Same for `route` / `custom-domain`
   findings. Run until it is green.
3. **A sending-only Resend key** for `mail.flagshipserver.com` (Resend → API Keys → Sending access, that
   domain only), separate from the `.com` Worker's key.
4. **GitHub repo secrets:** `CLOUDFLARE_URL_WATCH_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` (the D1 backup's secret
   of that name is the same account id), `RESEND_API_KEY` (step 3), `URL_WATCH_NOTIFY_TO` (security@…),
   `URL_WATCH_NOTIFY_FROM` (e.g. `URL watch <watch@mail.flagshipserver.com>`).
5. **Turn it on** after the first `flagship-recovery` deploy (until then the recovery checks fail by
   design: nothing is signed yet): repo variable `URL_WATCH_ENABLED` = `1`. Then run the workflow once by
   hand (Actions → URL watch → Run workflow) and check it is green.
6. GitHub disables scheduled workflows in a repo with no activity for 60 days; a push re-enables it.

## When it alerts

A notice to security@ names the host, the check and what changed (for example
`recovery.flagshipserver.com [custom-domain]: custom domain now served by flagship-com (expected
flagship-recovery)`); the failed run in Actions has the full report.

1. **Did one of us do it?** A deploy, a DNS edit, a new service. If yes and it is right, update
   `release/url-expectations.json` on `main` (reviewed) and rerun. Audit alerts clear on their own after
   the window passes.
2. **If nobody did it, treat it as a takeover in progress**, worst first:
   - **recovery.** repointed, or serving unsigned or older content: tell owners nothing yet, but stop the
     page being used. Put the custom domain back on `flagship-recovery` and redeploy the latest signed
     release with `scripts/deploy-recovery-static.sh` (it verifies before uploading), then
     `npx tsx scripts/recovery-release.ts verify-live`. Then find the identity in the audit log, revoke
     that token or member, rotate every Cloudflare token, and check the zone's DNS and routes by hand.
     Anyone who used the recovery page while it was repointed may have exposed their passphrase and UMK:
     plan a UMK rotation notice for them (pq-suites §33).
   - **a dangling CNAME:** delete the record now (claiming the target ourselves is second best).
   - **an unexpected record, route or custom domain on any host:** remove it, then audit as above.
   - **TLS/CAA:** an unexpected issuer on a proxied host can be Cloudflare changing its CA (update the list
     if the audit log is clean); an unexpected CAA value is a DNS edit: audit.
3. Record the incident in the security journal and, for a real takeover, follow the disclosure policy.
