# Direct access, short names and what each domain is for

Status: LOCKED IN for 0.4 (owner, 2026-11-08). Steps 1-2 of §6 are built (§7), step 3 and step 6 on
branch `0.4/direct-access-com` (§8); the screens (step 5) are not. Owner, 2026-11-14: per-service (direct) names
live on `fshp.app`, one name and one certificate per service; relayed names on `flagship.services` keep their own
granularity. Owner, 2026-11-14: a direct name is never served through the relay; its certificate is issued before
the direct path is live (§1, §8). Planned for 0.4
(`docs/release-0.4-list.md`, item "Direct access"). Every choice below is decided; the
owner may reopen any of them, and the price is set at launch.

## 1. The idea

Today every visitor and every app reaches a box through the Fly relay:
`<service>.<box>.<user>.flagship.services` resolves by the root wildcard to the relay,
the relay pipes the encrypted stream down the box's tunnel, and TLS ends on the box.
Relay traffic counts against the user's relay quota (both directions) and costs us
egress.

**Direct access:** when a box can be reached from the internet (a public IPv6 address,
or IPv4 with port 443 forwarded), the owner can give an app a **direct name** on a
separate domain. Its DNS record points at the box itself, the box holds the
certificate, and visitors connect straight to the box. Fly never carries that
traffic, so it is free of relay quota.

**Decided (owner, 2026-11-08):**
- Not a "dumb redirect": a short name that only 302s to the `flagship.services`
  address was rejected. The direct domain carries real DNS records to the device.
- Override the "no per-box records" rule of `docs/wildcard-dns.md` §6, but keep
  those records out of `flagship.services` (see §2).
- Turning direct access on is a sensitive setting: biometric, admin-root-signed
  order (the `authorizeSensitiveOrder` path).
- **The direct path is the owner's infrastructure, not ours (owner, 2026-11-08).**
  We publish exactly the records the owner signs and nothing else. No relay
  fallback for IPv4 visitors, no repointing to the relay when the box is down, no
  automatic health checks that change records. Someone who picks a direct name may
  want the guarantee that its traffic goes only through their own infrastructure,
  and we trust them to run it. Owners may set AAAA **and A** records, so a company
  can point names at its own addresses (this is aimed at corporate users building
  their infrastructure on Flagship). If a direct name doesn't answer, that is the
  owner's to fix; the relay names keep working regardless.
- **Owner, 2026-11-14 (clarification; the rule above stands).** A direct name is never served through the relay
  for visitors: no relay records for a `fshp.app` name, no relay routing of one, no fallback. Central help is
  acceptable only for the first setup, and only if it makes that setup easier without exposing anything new to us.
  The one piece that qualifies is the certificate: it is issued as soon as the owner's name order verifies, before
  the box's direct path (its public IPv6, the router's firewall) is live. DNS-01 in the `fshp.app` zone needs no
  inbound connection to the box, and `.com` already holds the name and its box in the registry, so nothing new is
  learnt. An earlier proposal the same day to broker direct names through the relay was dropped. The owner's
  relayed `flagship.services` link for the same app stays what it was: a different name, the share screen's other
  choice.

Two layers, built in this order:
1. **App-side direct path (no DNS).** Extend LAN-direct (`docs/lan-direct.md`) to
   public addresses: the box adds its public endpoint to a new version of its
   STK-signed hint, and the owner's apps verify, probe with a pinned TLS handshake,
   prefer it, and fall back to the relay. Owner devices and box-to-box app copies
   benefit; visitors don't. Needs no new domain.
2. **Direct names (DNS).** Visitors and browsers go direct through names on the
   direct domain. The rest of this document is about this layer.

## 2. What each domain is for

| Domain | Path | Holds | Proxied by Cloudflare? |
|---|---|---|---|
| `flagshipserver.com` | control plane | identity, `.com` API, website, webapp (`webapp.`/`remote.`), recovery, boot | yes (Worker) |
| `flagship.services` | **relay path** | every canonical name (`<box>.<user>`, `<svc>.<box>.<user>`, `<svc>.<user>`); a pure wildcard to the relay, zero per-box records | no (DNS only) |
| `fshp.app` | **direct path** | only direct names of opted-in apps, each with the A/AAAA records its owner signed (normally the box) | no (DNS only) |
| `voi.ci` | shortener + public pages | the user's voi.ci page (profile + Messages), short links | yes (Worker) |
| `fshp.tech` | website mirror | the competition mirror of the site; every subdomain redirects | yes (Worker) |

**Decided: a separate direct domain (rather than direct records in
`flagship.services`), because:**
- `flagship.services` keeps the property `wildcard-dns.md` fought for: one wildcard,
  no per-box records, no record churn, no NXDOMAIN windows mid-write. A record at
  `<box>.<user>` would hide every name below it from the wildcard.
- The URL says which path it takes: `fshp.app` goes straight to the device,
  `flagship.services` goes through the relay. Easy to explain, and quota accounting
  is simple.
- The home address appears only under names the owner opted into.
- Blast radius: if one direct name gets `fshp.app` blocklisted (phishing), the
  canonical names and the relay are untouched.
- Rejected alternative: moving the relay to a new domain and turning
  `flagship.services` into the direct domain. Every installed box, certificate,
  signed domain and share link names `flagship.services`.

**Consequences:**
- **Move the website mirror off `fshp.app`** (keep it on `fshp.tech` only). A
  blocklisting caused by user content would take the mirror with it, and the
  mirror's catch-all (`*.fshp.app` → same name under `flagship.services`, proxied)
  conflicts with DNS-only direct names. Today's mirror code lives in
  `apps/com/src/mirrorDomains.ts` and `apps/web/public/theme.js`; remove `fshp.app`
  from both, and delete its proxied `@`, `*`, `www` records once direct names exist.
  The bare `fshp.app` shows one short page explaining direct names (no catch-all,
  no mirror).
- Names the user doesn't register on `fshp.app` should answer nothing (NXDOMAIN),
  not redirect.
- Control traffic never uses direct names: the phone talks to its box by the
  canonical name it gets from the signed directory and pins that certificate. A
  direct name is for visitors. (A mutable name table at `.com` must never sit in the
  control path; pinning would turn tampering into an outage, but there's no reason
  to add the dependency.)
- The user-level voi.ci page keeps its own job: a box-independent public presence
  (up while the box is off, never reveals the box). A user-level name only ever
  leads to that page or to an app's name, never to a box address.

## 3. Names and pricing

**Decided:**
- **Free, derived name** for every opted-in app, following the existing
  `<slug>--<creator>` convention (`docs/service-addressing-double-dash.md`):
  `game--john-doe.fshp.app`. Not scarce, so nothing to squat, and every owner gets
  a quota-free path.
- **Paid, yearly vanity name**: `johngame.fshp.app`. Charging is justified because
  short names are scarce (a price stops hoarding; yearly renewal frees abandoned
  ones) and each name has a real running cost (DNS records, certificates, abuse
  handling). It fits an existing paid surface (reserved/custom
  names, `docs/monetization-free-tier-first.md`; branch `feat/custom-names`), so it
  is not a fifth paid item. Price $5–12/year, not $1: card fees take about a third of
  $1, and an in-app purchase on iOS costs another 15–30%. Sell on the web or bundle
  into Pro.
- Direct access itself is not priced: every direct byte saves us relay egress.
- Vanity names can't contain `--`, so they never collide with derived names.
- The earlier "Pro only?" debate on direct access: recommendation stays free (it
  is the cheaper path for us); the paid part is the scarce name.
- Gating code for the paid names lives on a branch off `feat/marketplace` (it needs
  the payment rail); the free mechanism can ship on `main`.

## 4. The Public Suffix List and certificates

**Do we need several PSL entries?** One entry per suffix under which users get
names. `fshp.app` alone would make every `x.fshp.app` its own registrable domain
(flat names, so no deeper entry needed; a tree like `x.d.fshp.app` would need
`d.fshp.app` instead). `flagship.services` is a second, separate entry (its
submission is described in `docs/psl-submission-flagship-services.md`). `fshp.tech`
needs none (only our own mirror). So two entries in total, eventually.

**But the PSL is not available to us yet.** The `flagship.services` submission was
closed in May 2026 (PR #2897): the maintainers want 2,000–3,000 real users first and
said the PSL is not for working around Let's Encrypt limits. A `fshp.app` submission
would meet the same answer. Plan for life without it:
- **Let's Encrypt limit.** Without a PSL entry, all of `fshp.app` shares one
  "certificates per registered domain" budget (50 new certificates a week). Renewals
  of an existing certificate don't count against it, so the steady state is fine;
  the limit caps how many *new* direct names can be issued per week. Options: ask
  Let's Encrypt for a rate-limit increase for `fshp.app` (they have a form for
  hosting providers), queue issuance and tell the user the expected wait, or ration
  vanity names. A shared wildcard `*.fshp.app` certificate is **not** an option: it
  would have to sit on every box, so any box could impersonate any name.
- **Cookies.** Without a PSL entry, `a.fshp.app` can set a cookie for `fshp.app`
  that the browser then sends to `b.fshp.app` (cookie tossing: session fixation or
  confusion between users' apps). The same exposure exists today on
  `flagship.services`. Document it in the app developer guide (use `__Host-`
  cookies, which can't carry a Domain attribute), and consider having the harness
  strip `Domain=` from apps' `Set-Cookie` on direct names.
- **PSL requirements when the time comes:** a `_psl` TXT record, and the domain
  registered at least two years ahead. Renew `fshp.app` well ahead of any
  submission. Removal from the PSL is slow; the suffix layout is fixed now: flat
  names directly under `fshp.app`, one entry `fshp.app`.
- **Issuance.** The box needs its own certificate for each direct name (derived and
  vanity). Either DNS-01 in the `fshp.app` zone through the issuance service
  (`apps/com/src/certificateIssuance.ts`), or TLS-ALPN-01 straight to the box now
  that it is reachable (Let's Encrypt validates over IPv6 when an AAAA record
  exists). DNS-01 also works before the box is reachable from outside.
  If DNS-01, the 0.4 item "take the zone-wide DNS token off `.com`" applies to this
  zone too: the token that writes `fshp.app` should allow only these records.
- **CT monitoring.** Extend the existing certificate-transparency scan to
  `fshp.app`: we control the zone, so we could mint a certificate for any name; the
  owner should be warned about any certificate the box didn't ask for.

## 5. Edge cases

**Reachability: the owner's job (see §1)**
- **Out of scope for us:** IPv4 for IPv6-only homes, CGNAT, port forwarding,
  router firewalls, a box that is down, a path that accepts TCP and then fails.
  None of these makes us change a record or route through the relay. All traffic
  on a direct name is off the relay, so it is all free of relay quota.
- **What we still give the owner:** a diagnostic, not a gate. The app can run an
  outside probe (from `.com` or the relay, with SNI = the name) and show
  "reachable" / "not reachable from outside", so a home user isn't left guessing.
  It never changes records.
- **Records the owner may set:** AAAA and A, one or several (a company may list
  several addresses). No CNAME in 0.4 (it would let a name follow a third party's
  DNS that we can't see; reconsider with corporate users). Private, loopback,
  link-local and other non-public addresses (RFC 1918, ULA, CGNAT, …) are refused:
  public DNS pointing at them is a DNS-rebinding vector against visitors' own
  networks. A corporate internal-only exception can be designed later.
- **Address changes:** the owner's choice of how to keep records current. By
  default, the box may update its own record with STK-signed updates inside the
  owner's grant (e.g. the approved /56 prefix), as a convenience for home users; a
  change outside the grant, or any record pointing somewhere other than the box,
  needs a new biometric order. TTL 60 s; some resolvers ignore TTLs, so expect
  stragglers on an old address.
- **App moves to another box:** the owner re-points the name (the app can offer
  it as part of the move); nothing re-points it automatically. Leader names
  (`<svc>.<user>`) stay relay-only. Exception (owner, 2026-12-04): an app in a
  live-sync cluster has its name follow the crown (§9).
- **Several apps on one box:** each name points at the box address; the box routes
  by SNI to the app and holds a certificate per name.
- **Names pointing at a non-Flagship host.** With owner-set A/AAAA records, a name
  can lead to any server, and that server can get its own Let's Encrypt
  certificate for the name (HTTP-01 / TLS-ALPN-01), so "TLS ends on a Flagship box"
  stops being guaranteed for that name. Decided: every direct name gets a CAA
  record bound to the box's ACME account (`accounturi`) **by default**, so only the
  owner's box can get a certificate for it. An owner pointing a name at another
  host turns that CAA off in the same biometric order (their choice, consistent
  with trusting them). It also limits abuse (below).

**Privacy and exposure**
- **The home IP becomes public, and stays public.** Passive-DNS services record
  every answer forever, so turning direct access off doesn't erase the history.
  The opt-in screen must say this plainly, along with: the box now accepts
  connections from the internet on 443; DDoS lands on the home connection; some
  residential ISPs forbid servers in their terms.
- The box applies the same caps as LAN-direct (256 connections, 5 s for the first
  bytes, 5 min idle), and app access gating (`docs/service-access-gating.md`) works
  unchanged because it runs on the box.

**Name lifecycle**
- Account rename: derived names change with the username; move or alias them the
  way `feat/custom-names` moves voi.ci names. Transfer-a-box and account deletion:
  release or re-home the names. Vanity renewal: a grace period before the name
  lapses, then a hold before anyone else can take it.
- Reserved words: the mirror's old labels (`www`, `webapp`, `remote`, `recovery`,
  `boot`), our own names, and the existing reserved / impersonation / trademark
  checks. ASCII only (no punycode lookalikes).
- Turning direct access off: delete the records, stop the listener, keep the
  certificate until it expires (harmless), and void outstanding hints.

**Abuse**
- A direct name is something we can remove (unlike content on the box), so the
  abuse process gains a lever: suspend the record. Update `abuse.html` to say so.
- One abusive name can get the whole `fshp.app` flagged by Safe Browsing. That's
  another reason to keep the mirror off it, and to react quickly to reports.
- Owner-set A/AAAA records let a name front any server, including a phishing host
  that never ran Flagship. Suspending the record still works, and the default
  per-name CAA (see "Reachability") stops such a host getting a certificate unless
  the owner turned it off.

**Operations**
- DNS record limits and cost: Cloudflare caps records per zone on lower plans, and
  its API is rate-limited, so at scale the zone needs a paid plan or another DNS
  provider. Batch updates.
- Quota accounting: the relay counts only relay traffic, so direct traffic falls
  out naturally.
- Payment: web checkout or Pro bundle (see §3); in-app sales on iOS lose 15–30%.

## 6. Work breakdown (sketch)

1. App-side direct path: hint v2 with public endpoints behind the owner's signed
   order; daemon public listener; client probe/prefer/fallback (iOS, Android).
2. Protocol: the direct-access order canonical, the box's signed address update,
   golden vectors (TS/Swift/Kotlin).
3. `.com`: direct-name registry (derived + vanity), the outside reachability prober,
   record publish/withdraw of the owner-signed records in the `fshp.app` zone, the
   optional outside-probe diagnostic, optional per-name CAA, certificate issuance for
   the names, CT watch, renewal and lapse.
4. (No relay work: the direct path never touches the relay.)
5. Clients: the opt-in screen (address, reachability, privacy warning, biometric
   confirm), name management, and the share UI choosing the direct or the relay
   link.
6. Remove `fshp.app` from the website mirror and delete its proxied records.
7. Tests: forged or unsigned orders refused; wrong-box address fails the probe;
   only owner-signed records are ever published; private addresses refused by
   default; withdrawal on decommission, transfer and deletion; rename moves names.

## 7. Built: steps 1-2 (branch `0.4/direct-access`)

**Protocol** (`packages/protocol/src/directAccess.ts`; Swift `FlagshipAPI/Client/DirectAccess.swift`,
Kotlin `core/DirectAccess.kt`; vectors `packages/protocol/test-vectors/direct-access`, regenerated by
`scripts/gen-direct-access-vectors.mjs`):

    flagship/direct-access/v1|<serverDomain>|<on|off>|<addresses>|<prefixes>|<port>|<issuedAt>
    flagship/direct-address/v1|<serverDomain>|<orderSha256>|<addresses>|<port>|<issuedAt>
    flagship/lan-hint/v2|<serverDomain>|<certSha256>|<lan>|<direct>|<orderSha256>|<issuedAt>|<expiresAt>

- The order is a sensitive order: the admin root (the IRK only on a box that pins none; hybrid under
  strict). `addresses` are exact public addresses (an IPv4 forwarded on the router, a fixed IPv6);
  `prefixes` (IPv6 /32 or longer, IPv4 /24 or longer) are where the box may report its own address
  without a new order. Lists are sorted, in RFC 5952 / dotted-quad canonical text; any other spelling
  is refused, as is every special-purpose address (private, ULA, loopback, link-local, CGNAT,
  documentation, 6to4, multicast …; the `addressPolicy.ts` rule). "off" carries no address.
- The address update is STK-signed, names the order by the SHA-256 of its canonical bytes, and is
  valid only if every address is allowed by that order (listed, or inside a prefix) on its port. A
  verifier keeps the newest `issuedAt`. The box re-signs only when its addresses or the order change.
- Hint v2 keeps v1's rules for `lan`; `direct` must sit inside the order it names. A device dials a
  direct endpoint only after verifying the order itself under the account's key; without that it uses
  the LAN part alone.

**Box** (`packages/server-daemon/src/directAccess.ts`): `GET/POST /api/screens/direct-access`
(view, order), `GET /api/screens/direct-access/address` (the signed update with the order, 204 when
off), `GET /api/screens/lan-hint/v2` (the hint with the order). The order is kept in
`<dataDir>/direct-access.json` (replay floor; a damaged file turns direct access off and refuses every
order signed before; a saved order that no longer verifies, after an admin-root rotation, turns it
off). The public listener is LAN-direct's forwarder (same caps, same SNI gate: the box's own zone)
bound to the interface addresses the order allows, on the order's port; it is restarted on every new
order and never marks a connection as LAN. The LAN listener no longer marks a public IPv4 source as
LAN either (the owner's port forward delivers internet visitors there), so rescue stays LAN-only.
`FLAGSHIP_DIRECT_ACCESS=0` keeps the box relay-only. Refusals are box i18n sentences with a `code`.

**Phones**: both apps fetch hint v2 first (v1 from an older box), verify the order under the admin
root this device holds (other devices: LAN part only), and put the direct endpoints after the LAN ones
in the same background probe (iOS 3 s for a public endpoint, Android 1.5 s connect + 3 s handshake;
a proven direct endpoint gets a 3 s connect cap). Failure is LAN-direct's: no request waits, any
failure goes back to the relay. `LiveScreensClient.directAccess()` / `setDirectAccess(_:)` are there
for the step-5 screen, which signs with `DirectAccess.sign` behind the biometric gate.

**What step 3 needs from it**: `.com` gets the owner's signed order (from the phone, or the box
forwards `{order, signatureHex}` from `/direct-access/address`) and verifies it under the account's
admin root (IRK only with none pinned) with `verifyDirectAccessOrder`, keeping the newest `issuedAt`
per server; it accepts the box's update with `checkDirectAddressUpdate` (STK from the registered
server, the order just verified) and publishes only the addresses in the newest accepted update, or,
before any update, only the order's exact `addresses`. Per-name records, CAA on/off and other
addresses than the box's need their own owner-signed name order (not built). The public listener's
SNI gate must also admit the box's direct names once they exist.

Not run yet on a real box or phone.

## 8. Built: step 3 on `.com`, and step 6 (branch `0.4/direct-access-com`)

**The name order** (`packages/protocol/src/directName.ts`, vectors `test-vectors/direct-name`, regenerated by
`scripts/gen-direct-name-vectors.mjs`; TS only so far):

    flagship/direct-name/v1|<name>|<serverDomain>|<on|off>|<addresses>|<caa>|<issuedAt>

Signed like the direct-access order (admin root or an admin-granted device; the IRK only on an account that pins
none). `name` is the full name, one label under `fshp.app`. Empty `addresses` follow the box: the newest accepted
`direct-address/v1` update inside the box's order, or before any update the order's exact addresses. A non-empty
list is exactly what is published (A/AAAA, any public host). `caa` is `pin` (default: `0 issue
"letsencrypt.org; accounturi=<issuance account>; validationmethods=dns-01"` and `0 issuewild ";"`) or `off` (no CAA
at the name). Labels: derived `<slug>--<creator>` only, and the creator must be the signing account; vanity names are
refused (`vanity-not-available`) until the paid-name rail lands; reserved labels (`www`, `webapp`, our own names, …)
and punycode are refused.

**`.com`** (`packages/control-plane/src/directAccess.ts`, `apps/com/src/directNames.ts`, D1 **0133**):

| Route | Auth | Does |
|---|---|---|
| `POST /api/accounts/<u>/direct-access` | the order's signature | keeps the newest order per box (the off order is the replay floor) |
| `POST /api/direct-access/address` | the box's STK + the held order | `{update, signatureHex, directAccess?}`, the shape the box serves at `/api/screens/direct-access/address`; a bundled newer order is taken first |
| `POST /api/accounts/<u>/direct-names` | the name order's signature | keeps the newest order per name; another account's name is `taken` |
| `GET /api/accounts/<u>/direct-access` | account read token | orders, box addresses, names with zone state, reason and last probe |
| `POST /api/accounts/<u>/direct-names/<label>/probe` | account read token | the outside diagnostic: HTTPS to the published name from the Worker, at most once a minute; changes nothing |

Each name is reconciled to exactly the records its orders allow, by (type, content); anything else at the name is
deleted. Every check is redone at reconcile time (account and box still stand, both orders and the box's update still
verify under today's keys), so a removed or transferred box, a rotated admin root or a suspension withdraws the
records; a deleted account's names are withdrawn and released. An accepted order or update publishes its account's
names at once; the cron job `direct-names` (hourly, 4 names a run) retries failures and rechecks every name daily.
Nothing ever points a name at the relay or changes a record because a box is down. The direct zone has its own
token (`CLOUDFLARE_DIRECT_DNS_API_TOKEN`, `CLOUDFLARE_DIRECT_ZONE_ID`); without it nothing is published.

**Certificates**: the issuance service has a `direct` class (`certificate-order/v1` with class `direct`, TS and Rust
canonical): the box sends `directName` with the order, the registry decides whether the box holds it (the newest
name order names this box, is on, and its last check verified), the CSR must name exactly `<label>.fshp.app`, and
the DNS-01 records go into the direct zone. One certificate per name; Let's Encrypt's per-domain budget is counted
for all of `fshp.app` (40 a week, our margin under LE's 50) until the rate-limit increase (journal F17) or a PSL
entry. A name turned off keeps its certificate until it expires.

**Issuance never waits for the direct path (owner, 2026-11-14).** The registry's check is the owner's signed name
order alone: direct access off on the box, no address reported yet (`direct-access-off`, `no-addresses`) and an
unknown CAA account don't hold a certificate back, and nothing is probed. The box orders the certificate as soon as it
verifies the name order (`directNames.ts`); `GET /api/accounts/<u>/direct-access` lists it per name as `certificate:
{notAfter}` (read from the issuance service's own `certificate_orders`), and the apps say "Certificate ready. Waiting
for the direct path." while the name has no record. When the box's address arrives, the records follow and the name
works at once.

**The relay never carries a direct name.** The relay routes only names under `flagship.services`; `fshp.app` (and
`fshp.tech`) are refused as custom domains (`isOwnZone`), so no redirection can map one to a box; and the box itself
refuses any relay stream whose SNI is under the direct apex (`boxStreamGate` `directApex`), so even a misrouting relay
gets nothing served.

**Step 6**: `fshp.app` is off the website mirror (`mirrorDomains.ts`, `theme.js`): its bare apex (and `www`) 308 to the
site; the Worker route for its subdomains is gone. Its old proxied `*` and `www` records still need deleting in
Cloudflare (owner).

**The box** (`packages/server-daemon/src/directNames.ts`, `acme/directCertificates.ts`):
- sends its signed address update with the order to `POST /api/direct-access/address` whenever its addresses or the
  order change (checked every 5 minutes and at once after a new order);
- reads its account's names (`GET /api/accounts/<u>/direct-access`, the box's own read token; `.com` now lists each
  name's signed order) and keeps only those whose owner-signed name order names this box, is on, isn't suspended and
  verifies on the box under the account's sensitive-order authority. `.com`'s list is a source, never the authority;
- admits exactly those names at the public listener's TLS gate (`lanSniAllowed` with `extraNames`), routes
  `<slug>--<creator>.fshp.app` to that app, and orders one `direct` certificate per name (`ServiceIssuer.issueDirect`),
  stored and reused across restarts, renewed in its last third, backing off per name on a refusal.
- with the TLS key in keyd (arch-v2), hands keyd its verified names (`tls.directNames`, once `.com`'s list has been
  read; keyd takes only `<slug>--<account>.fshp.app` of its own account, at most 16, and drops a gone name's keys),
  orders each certificate with a CSR from a key keyd made for that one name, and installs the chain into the name's
  `direct` slot. flagship-tlsd and flagship-ingress serve a direct slot for exactly its name (exact SNI, never a
  wildcard or another name); `tls.sign` is unchanged (TLS handshake input only). Wire-compatible TS and Rust keyd
  (shared differential cases and state files in `packages/keyd/tests/rustBackend.test.ts`).

**Still open for step 3**: No CT watch for `fshp.app`; no renewal/lapse for vanity names (none exist); no abuse route to suspend a
name (the storage call exists).

**Live (2026-11-17, live gym group `direct-access`, 16/16):** an UpCloud box with a public IPv6, the owner's order naming only
its /64, the box's update reaching `.com`, a real Let's Encrypt certificate for the name, AAAA + pinned CAA (no A) at the
zone's name servers, HTTPS from outside over IPv6 answered by the box, nothing served for the name through the relay, the
outside probe, withdrawal on name off and on direct access off (the box stops listening). The gym's direct apex is
`fshp.gym.flagship.services` (gym branch seam), never `fshp.app`. Found: a `??--` label (two-character slug) can never get a
certificate (R-LDH), now refused; the box now also hands `.com` the owner's off order. **A withdrawn or not-yet-published name
falls to any wildcard on the direct apex**: production's old proxied `*.fshp.app` must be deleted before launch (step 6).

## 9. Direct names in a cluster (0.5; owner, 2026-12-04)

Live sync and copies are allowed for an app with a direct name (the earlier "direct access forgoes sync" refusals are
gone). The rules, as built (docs/app-sync-and-failover.md §10 has the crown side):

- **The name follows the crown.** While the app is in a cluster (its crown renewed within a day), the name's records are
  the crowned server's own verified direct addresses (its direct-access order and newest address update), whatever
  server and addresses the name order lists; outside a cluster, §8's rules as before. The owner's name order still
  has to verify (it is the owner's consent to the name existing); the crown only chooses which of the account's own
  direct-capable servers it points at. Explicit addresses in a name order (a company's own hosts) are used only
  outside a cluster: a synced app is served only by its crowned server.
- **Direct-capable** = the server's direct-access order is on and gives addresses. With the crown on a server that
  isn't, the name has **no records** (`crown-not-direct`): the direct link stops working, it never falls back to the
  relay; the records come back when a direct-capable server holds the crown. CAA stays pinned to the issuance account
  as for any name.
- **Repointing:** `.com` marks the name pending in the crown request that moved the crown and writes the zone in that
  request's background; the hourly cron retries a failed write; the crowned server's address updates mark the name too.
  TTL 60 s.
- **Failover preference:** a claimant that isn't direct-capable is refused `direct-preferred` for up to 2 minutes after
  the crown went stale while a direct-capable sibling with the app is alive (a heartbeat within 11 minutes); it stands
  down 150 s so gossip elects the next server.
- **Certificates:** every direct-capable copy holds the name's certificate ahead of the crown (issuance:
  `mayHoldClusterDirectName`), so a new lead serves HTTPS at once. A name turned off keeps its certificates until they
  expire, as before.
- **A server that isn't the lead** answers the direct name (a stale resolver) and its server-specific name with the
  409 cluster page linking the canonical relay name; no redirect.
- **Gym:** gym boxes can be direct-capable (UpCloud gives a public IPv6 on request; the `direct-access` group proved one
  box serving a direct name). `shared-run` now provisions A2 (home2) with a public IPv6, and `sync-failover` turns
  direct access on for home2 only: with the crown on home the name has no records and home2 holds its certificate
  ahead of the crown; after the take-over the name's AAAA is home2's address and `.com`'s outside probe reaches it.
  The `.com` side of the rules is unit-tested in `packages/control-plane/tests/directCrown.test.ts` and
  `apps/com/test/directNames.test.ts`, the box's stand-down in the manager's `direct-preferred` tests.
