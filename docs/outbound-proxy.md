# Outbound proxy for a box

Status: phase 1 (the proxy) and phase 2 (OHTTP for the calls before the
daemon) built on `feat/outbound-proxy` (2026-10-14/15), except the initramfs
OHTTP client, which is design only. Brought into release 0.4 on
`0.4/outbound-proxy` (2026-11-17): Pro-gated by the CA-signed plan
attestation, the failure handling below, and OHTTP voucher spends in all
three apps; see "As built (0.4)" at the end. Not deployed, no box release
endorsed. A **Pro** feature (owner, 2026-10-15).

## Goal

Today a box reaches the internet directly, so every service it talks to sees
its home IP. The ones that matter most are Flagship's own: the `.services` hub
(the tunnel), `.com` (heartbeat, deposits, registration) and the boot worker
(`boot.flagshipserver.com`, disk unlock). The hub also knows which boxes
belong to which account from the tunnel name `<server>.<user>.flagship.services`,
so hub logs could join "account" to "home address".

The owner can now give a box an **outbound proxy**: an HTTP CONNECT or SOCKS5
server that the box sends its outbound connections through. Flagship, Let's
Encrypt, GitHub, npm, AI providers and app destinations then see the proxy's
address, not the box's.

## Verdict: feasible, in two steps

- **The daemon: yes, fully, now.** It runs Node with three kinds of clients:
  global `fetch` (undici), the `ws` WebSocket client, and `acme-client`
  (axios). All three accept a custom connector: undici a dispatcher, `ws` and
  axios an `http.Agent`. One small connector (CONNECT and SOCKS5, about 150
  lines, Node built-ins only) behind those three hooks covers every call the
  daemon makes. Children the daemon spawns (git and npm during updates) get a
  loopback HTTP proxy the daemon runs, so they need nothing but standard
  `HTTPS_PROXY` support, even when the upstream is SOCKS5 (npm has no SOCKS).
- **Before the daemon exists: through OHTTP, not the proxy** (owner,
  2026-10-15). The setup POSTs and the initramfs unlock can't use the proxy's
  credentials (the recipe may not carry them, and they never go on the
  unencrypted `/boot`), so a box with a proxy sends those few calls through a
  third-party Oblivious HTTP relay (RFC 9458) instead. See "OHTTP" below.

**Ship first:** SOCKS5 (with remote DNS, i.e. `socks5h`) and plain HTTP
CONNECT, both with optional username/password. SOCKS5 covers Tor (its SOCKS
port), SSH `-D` tunnels and most commercial proxies; HTTP CONNECT covers
corporate proxies and squid. Later: an HTTPS proxy (TLS to the proxy, hides
destinations from the local network) and a WireGuard full tunnel. WireGuard
would hide everything including DNS and the OS's own traffic in one move, but
it moves the box's whole network stack (and LAN-direct, Docker, the egress
fence's firewall rules) under a tunnel interface, needs kernel config at
install time and its own failure handling; it is a separate project.
**Checked again for 0.4 (2026-11-17): still not small.** It would need a
WireGuard config order and key custody, routing that keeps LAN-direct, the
data stores and the egress fence's nftables rules working beside a `wg0`
default route, a lane that still reaches `.com` when the tunnel is down, and a
recipe/initramfs story; so it stays a later project.

## The order

`flagship/box-proxy/v1` (`packages/protocol/src/boxProxy.ts`; vectors in
`packages/protocol/test-vectors/box-proxy/`, `scripts/gen-box-proxy-vectors.mjs`):

```
flagship/box-proxy/v1|<serverDomain>|<kind>|<host>|<port>|<auth 1|0>|<fallbackDirect 1|0>|<issuedAt ms>|<nonce>
```

- `kind`: `none`, `socks5` or `http`. `none` carries `host` "" and `port` 0 and
  no flags: it turns the proxy off.
- `host`: lowercase host name, IPv4, or IPv6 without brackets. The apps
  normalize typed input (`normalizeBoxProxyHost`) before signing. LAN
  addresses are allowed (a proxy on the home router is common).
- `auth`: the proxy needs a username and password. The credentials are never
  signed and never part of the order; they travel beside it (below).
- `fallbackDirect`: when the proxy can't be reached, the box may connect
  directly. Off by default.
- `nonce`: 32 random bytes, lowercase hex.
- Wire form: `{ proxy: {serverDomain, kind, host, port, auth, fallbackDirect, issuedAt, nonce}, signature }`.
- Signed by the **sensitive-order authority** (admin root when pinned, else the
  account IRK), like the server order and app access lists. The proxy decides
  who sees all of the box's connection metadata, and a bad one takes the box
  offline, so consent is a signature the box verifies, never a flag.

Credentials: `{ username, password }`, each 1–255 bytes (the SOCKS5 limit,
RFC 1929), no control characters, no `:` in the username (HTTP Basic). Checked
by `boxProxyCredentialsError` with the same vectors everywhere.

## Where the order comes from

1. **The recipe ("from inception").** In the create-a-server flow, under
   Advanced, the owner can set a proxy. The app signs the order for the new
   server's domain and puts it in the recipe as the unsigned sibling
   `outboundProxy` (the same pattern as `pairingOrder` and `debugGrant`: the
   signature is the order's own, so the signed install-blob bytes don't change
   and every builder just passes the sibling through to
   `/var/flagship/install-blob.json`). The box verifies it at first boot under
   the recipe's own authority (the IRK or admin root the install blob pins).
   No freshness window for this one: the recipe may be used hours later.
2. **The server page, later.** The owner edits the proxy on the server's page;
   the app asks for Face ID / Touch ID / fingerprint ("Confirm the proxy
   change"), signs, and POSTs to the box over the paired session:
   `POST /api/screens/outbound-proxy` `{proxy, signature, credentials?}`.
   The box checks: owner session (companions are read-only), signature under
   the sensitive-order authority, `serverDomain` is its own, `issuedAt` within
   10 minutes and newer than the order it holds, `auth` matches whether
   credentials were sent (or kept, see below). Then it **tests before it
   switches**: it opens a connection through the new proxy to the hub and
   completes a TLS handshake. If that fails it answers `422` with the reason
   and keeps the old setting, so an edit can never strand the box. On success
   it saves, answers `200`, and reconnects the tunnel and everything else
   through the new path.
   - `GET /api/screens/outbound-proxy` returns
     `{ proxy: <order fields> | null, hasCredentials, status }` where
     `status` is `{ state: "direct" | "ok" | "failing" | "fallback", since, lastError? }`.
     The password is never returned.
   - Keeping credentials across an edit: an order with `auth: true` and no
     `credentials` keeps the stored ones when host, port and kind are
     unchanged; otherwise it is refused (`400`, "Enter the proxy's username
     and password").
   - Server detail (`/api/screens/server-detail`) carries the same summary as
     `outboundProxy` so the page can show it without a second call; older
     boxes omit it and the apps hide the section.
   - The webapp signs with the unlocked session's key and shows no separate
     prompt (its signer takes no reason text, like the access-list save); the
     phones prompt. On an admin-root account, creating a server with a proxy
     prompts twice on the phones (the IRK for the recipe, the admin root for
     the proxy order).

**No `.com` deposit in phase 1, on purpose.** The server order uses a `.com`
lane because boxes must agree on it even when the owner's phone is far away.
A proxy change is for one box, and the cases where a deposit would help are
the ones where it can't: a box whose proxy is broken can't reach `.com`
either. When the box is reachable, the paired session reaches it (through the
hub or LAN-direct), and it is end-to-end TLS to the box, so the credentials
never touch Flagship. A deposit lane would need the credentials sealed to the
box key and buys nothing.

## Credentials are secrets; the recipe is secret-free

The recipe is meant to travel anywhere (a file to a helper or a hosting
operator, `.com`'s relay, a QR). So:

- The order (kind, host, port, flags) goes in the recipe. It isn't secret,
  though it does tell whoever holds the file that the owner uses that proxy.
- **Credentials go in the recipe only when the owner types them there**, as a
  second unsigned sibling `outboundProxyCredentials`, with the warning "The
  username and password are saved in the setup file. Only give the file to
  people you trust." This is the "embed secrets" exception the Advanced
  section already makes for `swkHex` / `pairingOrder`, scoped to what the
  owner typed.
- Why not deliver them after first boot, like the SWK? Because a proxy that
  needs a password can't be used until the password arrives, and the box can
  only fetch a deposit through the proxy: a chicken and egg. The choices for a
  password-protected proxy from inception are "password in the setup file" or
  "first contact goes direct". The app offers the first and says so; an owner
  who won't put the password in the file can use a proxy that needs none (Tor,
  a LAN proxy, an IP-allowlisted proxy) or add the password later on the
  server page (and accept that the box's setup happened directly).
- On the box: stored with the order in `<dataDir>/outbound-proxy.json`,
  mode 0600, written durably (`durableFile.ts`). The data partition is LUKS.
  Never logged, never in an error the AI or the apps can read (connection
  errors are reported as "the proxy refused the username or password", never
  with the values), never returned by any endpoint.

## What the box sends through the proxy (phase 1)

Everything leaving from the daemon, through one connector
(`packages/server-daemon/src/outboundProxy/`):

| Traffic | How it is routed |
|---|---|
| Tunnel to the hub (`tunnelClient.ts`, `ws`) | `agent` option on the WebSocket |
| Daemon-status heartbeat, deposits, every `.com` call, gossip to `broadcast--<user>.flagship.services`, endpoint discovery | global undici dispatcher (`setGlobalDispatcher`) |
| Box-to-box sibling sockets (`sibling/`) | `agent` option, LAN addresses go direct |
| ACME API calls to Let's Encrypt (`acme-client`) | `acme.axios.defaults.httpsAgent`, `proxy: false` |
| AI provider calls, inference shim, gVisor download, Debian package repair (`systemRepair.ts`), adapter index | global dispatcher (they use `fetch`) |
| git fetch and npm during updates (`updateConsumer.ts`, `updateReleases.ts`, `firstBootUpdate.ts`) | children inherit `HTTP(S)_PROXY=http://127.0.0.1:<bridge>`; the daemon's loopback bridge forwards through the proxy |
| Live apps' approved hosts (egress gateway, `egress/proxy.ts`) | the gateway dials the allowed host by name through the proxy |
| Health timer (`flagship-health.service`, `healthReporter.ts`, curl to `.com`) | `curl -K <dataDir>/outbound-proxy.curlrc`, a 0600 curl config the daemon writes on every switch; it names the upstream proxy itself because the timer keeps reporting while the daemon (and its bridge) is down |

The outbound AI relay already goes through the tunnel, so it inherits the
proxy for free.

**Direct on purpose:** loopback, RFC 1918 and unique-local addresses,
link-local, CGNAT (100.64/10) and `localhost`/`.local`/`.internal` names: the
data stores, a LAN Ollama, LAN-direct app copies between the owner's boxes
(`appCopy/lanFetch.ts` pins a LAN address with its own agent). Sending those to
a proxy would fail or leak the LAN layout to the proxy operator.

**Inbound is unaffected.** User content arrives over the tunnel the box
opened (now via the proxy), and ACME TLS-ALPN-01 validation arrives the same
way (Let's Encrypt → hub SNI passthrough → tunnel → box). Only the ACME API
calls (new order, finalize, download) are outbound, and they use the proxy.

**DNS.** SOCKS5 always sends names (remote resolution), so the box's resolver
learns nothing. HTTP CONNECT sends names too. The box still resolves the
proxy's own host name locally (use an IP to avoid even that), and the egress
gateway still resolves an app's allowed host locally to refuse private
addresses before it dials (that query goes to the box's resolver, not to
Flagship).

**Not yet through the proxy in phase 1** (phase 1b/2, each says why):

- Docker image pulls (data services' Postgres/Forgejo images, app base images,
  `docker build` of the browser image). dockerd is its own process; it needs a
  `docker.service.d` proxy drop-in pointing at the daemon's bridge plus a
  dockerd restart, and the data services pull at boot before the daemon (and
  its bridge) is up. Leaks the IP to Docker Hub / Codeberg, not to Flagship.
- The update guard (`updateGuard.ts`, a bash `ExecStartPre` that runs
  `npm ci` to repair an interrupted update while the daemon is down): no
  bridge exists then, so that rare repair goes to npm directly. Phase 1b: give
  it the curl config's proxy as `npm_config_proxy` (HTTP proxies only).
- The health report's `tunnel` field checks for an established connection to
  port 8443; behind a proxy that connection goes to the proxy's port, so it
  reads `false`. Cosmetic; fix with the proxy port in phase 1b.
- The container DNS filter (`egress/dnsFilter.ts`) forwards app DNS straight
  to the box's resolver; it never reaches Flagship.
- Anything the OS does on its own (unattended upgrades, NTP).

## How it affects setup (the first-boot path)

Every network call before the daemon runs, with where it happens and how it
would honour the proxy. Line numbers are in the TS generator
`packages/flagship-builder/src/userdata.ts` unless noted; the Mac, Windows and
Android builders run the same generator bundled as `preseed-engine.js`, so
one change covers every builder.

| Phase | Call | Reaches | Proxy |
|---|---|---|---|
| d-i installer ISO (`preseed.ts:214, 366–449, 173, 189, 191`) | busybox `wget` status beacons | `.com` `/api/order/<serial>/status` | busybox wget has no CONNECT or SOCKS: skip the beacons when a proxy is set |
| d-i (`preseed.ts:217–220`) | debootstrap + apt | Debian mirror | `mirror/http/proxy` (HTTP proxies only) |
| bootstrap 663–671 (skipped on the VM appliance) | NodeSource + apt | deb.nodesource.com, mirror | `Acquire::http(s)::Proxy` / `socks5h://` |
| bootstrap 725–736, 899, 912 | `report_phase` curl, network probe | `.com` | `curl -K <proxy curlrc>` |
| bootstrap 773–778 (skipped on the appliance) | git clone, npm install | github.com, npmjs | `HTTPS_PROXY` (npm: HTTP proxies only) |
| bootstrap 1717–1719 (skipped on the appliance) | `go build` of the unseal helper (fetches golang.org/x/crypto) | proxy.golang.org | `HTTPS_PROXY` |
| bootstrap 1611, 929 | `POST /api/server/register` | `.com` | `curl -K` |
| bootstrap 1664 | `POST /sealed-luks-key` | `.com` | `curl -K` |
| appliance specializer (`appliance.ts:42–142`) | status reports, then the bootstrap above | `.com` | same |
| cloud-init demo path (`control-plane/src/demoCloudConfig.ts`) | apt, NodeSource, git, npm, register | all of the above | cloud-init's `apt: http_proxy`; demo-only, not needed |
| daemon first boot | endpoint discovery, tunnel, heartbeat, ACME, pairing/SWK deposits, first-boot update (`firstBootUpdate.ts`: git fetch, npm ci) | `.com`, hub, LE, GitHub, npm | **phase 1** (above) |

The table's "Proxy" column was the phase-1b plan; the owner replaced it with
OHTTP (2026-10-15) for every call that reaches Flagship before the daemon:

- **Built:** the bootstrap's and the appliance specializer's `.com` calls
  (status reports, `POST /api/server/register`, `POST /sealed-luks-key`) go
  through `flagship_post` (`SETUP_POST_FN` in `userdata.ts`). For a recipe
  with `outboundProxy` it runs `install-helper.ts ohttp-post` (OHTTP through
  the relay, direct fallback marked); every other box keeps `curl`. Before
  Node is installed (the installer paths' earliest reports) a proxy box sends
  nothing rather than go direct. The register wrapper's network check
  becomes a DNS lookup instead of a GET to `.com`. d-i's busybox beacons and
  the bootstrap-failure log upload are left out of a proxy recipe's preseed.
  The default path (the VM appliance) has Node from the start, so every
  setup call goes through the relay.
- **Not through anything, by design:** the Debian mirror, NodeSource, GitHub,
  npm and Go (installer paths only; the appliance skips them). They are not
  Flagship and they are large; see "Large files never go through OHTTP".
- **The bootstrap uses the sibling without verifying it** (whoever writes the
  install media already controls the disk); the daemon verifies it before
  adopting the proxy.

**Behaviour now:** a box created with a proxy reaches `.com` only through
the relay during setup (or directly, marked, if the relay fails), then uses
the proxy for everything from the daemon's first call on.

### Disk unlock at boot (the initramfs)

The unlock runs in the initramfs, before the root filesystem exists
(`userdata.ts:1790–2190`, script `local-top/flagship-unlock`). It talks to the
boot worker `boot.flagshipserver.com` (not `.services`) with the initramfs's
copied-in `curl`: `GET /api/boot/lease/<domain>` (auto mode), `POST
/api/boot/request` and polling `GET /api/boot/response/…` (phone approval,
every 120 s, for up to a year). The hook (1728–1783) copies curl, its NSS
libraries and the CA bundle, and bakes `/boot` facts (boot host, unlock mode).

The earlier plan (bake the proxy, maybe its password, into `/boot`) is
dropped: **a proxy password never goes on `/boot`** (owner, 2026-10-15). The
initramfs uses OHTTP instead, which needs nothing secret: only the relay URL
and the gateway's public key configuration. The crypto is built; wiring it
into the initramfs script is design only (see below):

- **What's baked:** for a recipe with `outboundProxy`, the bootstrap writes
  `/boot/flagship-ohttp` (relay URL + hex key configuration, both public) next
  to `/boot/flagship-boot-host`, and the hook copies it into the initramfs.
  Boxes without a proxy get no file and unlock exactly as today.
- **The client (built):** the initramfs has curl, openssl and the Go
  `flagship-unseal` helper, but no Node, so the helper gained two modes:
  `flagship-unseal ohttp-seal --key-config-hex … --method … --url … [--header
  'name: value']… [--body-file …] --out-request … --out-context …` and
  `flagship-unseal ohttp-open --context … --response-file … --out-body …`
  (prints the inner status, like `curl -w %{http_code}`). The network stays in
  the initramfs's curl (`curl --data-binary @req -H 'content-type:
  message/ohttp-req' "$RELAY"`). `installer/unseal-helper/internal/ohttp`
  reproduces RFC 9458 Appendix A; `packages/control-plane/tests/ohttpGoInterop.test.ts`
  builds the binary and runs a signed boot-response poll through `.com`'s TS
  gateway. The three unlock calls (`GET /api/boot/lease/<d>`, `POST
  /api/boot/request`, `GET /api/boot/response/<d>/<nonce>`) keep their
  box-signed `Authorization: Flagship-Boot-v1` header inside the encrypted
  request; the gateway accepts exactly these paths on
  `boot.flagshipserver.com`.
- **Fallback, never a brick:** each call tries the relay (10 s timeout); on a
  timeout, network error, 402/403/5xx or an undecryptable answer it sends the
  same signed request directly with `x-flagship-relay-fallback: <reason>`, so
  unlock keeps working when the relay plan lapses. `.com` counts that, and
  /status/ shows the warning. The console `manual` passphrase escape is
  unchanged.
- **Polling cost:** the phone-approval poll runs every few seconds while it
  waits; through OHTTP each poll is one relay request. Lengthen the poll to
  ~5 s for proxy boxes (an approval rarely takes under a minute) so a boot
  costs ~10–40 relay requests; an auto-unlock boot costs one.
- **The Wi-Fi initramfs path** also uploads a bring-up log to `.com` with
  busybox wget on every boot (`userdata.ts`, `-wifi` late-log); a proxy
  recipe must leave it out (generation time, like the d-i beacons).
- The daemon rewrites `/boot/flagship-ohttp` (and runs `update-initramfs -u`)
  only if the relay or key ever changes for that box; key rotation keeps the
  old key valid on the gateway, so this is rare.

Why the script wiring is design only: it changes the initramfs unlock script
(and, for the appliance, needs a rebuilt base image carrying the new helper),
which reach a box only on a new burn, can't be exercised here (it needs a
Studio VM booting the real initramfs against a relay), and a mistake fails at
the one step with no daemon to report it. Until it ships,
**a proxy box's unlock request goes to `boot.flagshipserver.com` directly**,
once per boot; it is the largest remaining leak.

## OHTTP for the calls before the daemon (phase 2)

Owner decision, 2026-10-15: Oblivious HTTP (RFC 9458), **only for boxes with
a proxy set**, for the calls the proxy can't carry: the setup POSTs to `.com`
and the initramfs boot unlock. Once the daemon runs, the proxy carries
everything, heartbeats included. Boxes without a proxy keep talking directly
("if you don't set one, you're okay with us seeing your stuff").

How it works:

1. The box encrypts the request (method, URL, headers, body, as Binary HTTP)
   to `.com`'s gateway key (HPKE: X-Wing KEM, HKDF-SHA256, AES-128-GCM; post-quantum hybrid) and POSTs
   the ciphertext to a **third-party relay**.
2. The relay forwards it to `.com`'s gateway. The relay sees the box's address
   and ciphertext; `.com` sees the request and the relay's address.
3. The gateway decrypts it, runs it against `.com`'s own router (never an
   outbound fetch, so it isn't an open proxy) and encrypts the answer back.

Pieces:

- **Protocol** (`packages/protocol/src/ohttp.ts`, `ohttpClient.ts`): HPKE base
  mode, the key configuration and `application/ohttp-keys` formats, request
  and response encapsulation, Binary HTTP known-length messages; pure JS so
  the Worker, the daemon and scripts share it. Reproduces RFC 9458 Appendix A
  byte for byte (`packages/protocol/tests/ohttp.test.ts`). `sendPrivately`
  is the client with the fallback rule.
- **Gateway in the `.com` Worker** (`packages/control-plane/src/ohttpGateway.ts`,
  `apps/com/src/ohttpRoutes.ts`), no dependency on Cloudflare's paid gateway:
  - `GET https://flagshipserver.com/.well-known/ohttp-keys`: the published
    key configurations (`application/ohttp-keys`, RFC 9540).
  - `POST https://flagshipserver.com/api/ohttp/gateway` (`message/ohttp-req`
    → `message/ohttp-res`): the relay's target.
  - Accepts only: on `flagshipserver.com`, `POST /api/server/register`,
    `POST /api/server/<domain>/sealed-luks-key`, `POST
    /api/order/<serial>/status`, `GET /api/ohttp/probe`; on
    `boot.flagshipserver.com`, `GET /api/boot/lease/<domain>`, `POST
    /api/boot/request`, `GET /api/boot/response/<domain>/<nonce>`. Anything
    else gets a 403 inside the encrypted answer. Spoofable headers
    (`cf-*`, `x-forwarded-*`, `host`, our fallback marker) are dropped from
    the inner request. 64 KiB cap.
  - Keys: Worker secret `OHTTP_GATEWAY_KEYS` = `<keyId>:<64 hex X-Wing
    seed>[,…]` (0.5: the 32-byte seed; a pre-0.5 X25519 key must not be reused: mint a new seed under a new key id), current key first; old keys stay listed during a
    rotation so boxes holding the old configuration keep working.
- **Relay** (owner): a well-known third-party OHTTP relay, **not Cloudflare**
  (`.com` is on Cloudflare, so a Cloudflare relay would put both halves with
  one company). Planned: Oblivious Network, $15/month tier (~2.6M requests).
  Until a contract exists, the interim relay below. **Provider-neutral and
  swappable without a release:** `.com` serves the list at `GET
  /api/ohttp/config` (and as `ohttp` inside `GET /api/payments/config`):
  `{v: 1, keyConfigHex, relays: [{url, operator, interim}]}`, up to four,
  tried in order. Worker env: `OHTTP_RELAYS` (JSON array) or the single
  `OHTTP_RELAY_URL` with `OHTTP_RELAY_OPERATOR` (default "Flagship
  (interim)") and `OHTTP_RELAY_INTERIM` ("0" for a third party). Every client
  drops a relay that isn't https or sits on a forbidden host
  (`isForbiddenRelayHost`: the control apex and Cloudflare's own names;
  a relay whose DNS record is orange-clouded can't be seen from here, so keep
  it DNS-only). Boxes read the same list (the daemon caches it in
  `<dataDir>/ohttp-config.json`); before the daemon exists, setup uses the
  release's `DEFAULT_OHTTP_RELAY` or `FLAGSHIP_OHTTP_RELAY_URL` /
  `FLAGSHIP_OHTTP_KEY_CONFIG`. The daily probe tries every listed relay.
- **Fallback:** if the relay fails (timeout, unreachable, 402/403/5xx, a
  non-OHTTP or undecryptable answer), the client sends the same request
  directly with `x-flagship-relay-fallback: <reason>`. A lapsed plan costs
  privacy, never availability; unlock must keep working. An answer from the
  target itself (say a 409 from register) is the real answer and is never
  retried directly. Until the relay is provisioned, proxy boxes go direct
  marked `unconfigured`. A per-box strict mode (no fallback) is a later
  option; `sendPrivately` already takes `fallbackDirect: false`.
- **Which path each request took** (`relay_arrivals`, migration
  `0154_relay_health.sql`; it was 0099 on `feat/outbound-proxy`, renumbered in
  0.4 because the ledger had long passed 0099): `.com` counts arrivals per UTC
  day as `ohttp` (through the gateway) or `direct-fallback` (a direct request
  carrying the marker). No box, account or address is stored. A direct
  request marked `unconfigured` is not sent by the apps (no relay set up is
  not a relay failure).
- **/status/**: `/api/_status/probe` returns `privateRelay: {state, message,
  arrivals, lastProbe}`. The page shows **"Private relay down: servers are
  reaching Flagship directly"** when any direct fallback arrived today or
  yesterday, or the latest daily probe failed.
- **Daily probe**: the 00:00 UTC cron sends one OHTTP request through the
  relay to `GET /api/ohttp/probe` (no fallback), records the result
  (`relay_probes`) and, on failure, opens one GitHub issue ("Private relay
  down …", deduplicated while open), the same pager the CA lease uses.
- **Large files never go through OHTTP.** Code comes from GitHub, packages
  from npm and the registries, appliance images are downloaded by Studio on
  the owner's computer. OHTTP carries only small JSON setup and unlock calls
  (64 KiB cap); keep it that way.

Costs (Oblivious Network's $15 tier, ~2.6M requests/month): with these
decisions only setup and boot unlock use the relay, roughly **100–500
requests per proxy box per month** (setup ~15–30 once, ~1 per auto-unlock
boot, ~10–40 per phone-approved boot). Carrying the daemon's own calls
(heartbeats, pings) too would be ~10k–30k per box per month; not needed, the
proxy carries them.

Rate limiting: every OHTTP request reaches the Worker from the relay's
addresses, and the gateway drops any address header inside it, so the inner
request has no client address. The gateway marks each request it decrypts
(in memory, so no client can claim the mark), and the limiter's per-address
axis then keys it by what it names or who signed it (`clientKey` in
`apps/com/src/rateLimit.ts`): an order's status by its serial, server
registration by the signing IRK, and anything carrying neither in one shared
relay bucket rather than going unmetered. The boot host and the sealed LUKS
key deposit have no Worker limits, direct or relayed.

**Launch item (later):** when proxying and paid features launch, use OHTTP for
**every** box during setup (cheap: setup is a few dozen requests), not only
proxy boxes.

## Pro only, and the branch

The outbound proxy is a **Pro** feature (owner, 2026-10-15), which is also
why it doesn't launch now. Per AGENTS.md, Pro features branch off
`feat/marketplace` (the payment rail), like `feat/custom-domains`.

- **Rebased onto `feat/marketplace` (2026-10-15)**, once marketplace was
  brought up to `main`. The pre-rebase tip is kept as
  `backup/outbound-proxy-pre-rebase-2026-10-15`.
- **How Pro is enforced.** The plan is the account's effective tier
  (`effectiveTierOf`: `free`, `hobby` = Pro, `maker` = Pro Max; a lapsed
  subscription counts as Free).
  - **The box (0.4):** the CA-signed `flagship/plan-attestation/v1` the box
    already fetches and verifies for separate access lists (`PlanCheck`,
    `accessScope.ts`; voucher spends are what extend it). Only a verified
    `free` refuses a new or changed proxy (`403 pro-required`, "An outbound
    proxy is part of Pro. You can still turn this one off."), and the box
    first fetches a fresh attestation once, so a plan bought a minute ago
    counts. The summary reports `available: false` while it holds `free`.
    Turning a proxy off always works. A proxy already set stays on when a
    plan lapses: dropping it would expose the box's address without the owner
    asking. With no attestation (or an expired one) the box refuses nothing,
    because a new box needs its proxy to reach `.com` at all. The unsigned
    `tier` in the daemon-status reply is no longer read for this.
  - **The create flow (all three apps):** the order is signed into the
    recipe on the phone and never passes `.com`, so nothing server-side can
    stop it. The apps read the plan from `GET /api/users/:u/allowance` (account
    read token; in 0.4 the plan attestation, the same record the Plan
    screen reads) and show "An outbound proxy is part of Pro." with a link to
    the Pro page instead of the fields. An unknown plan (the read failed)
    shows the fields; the box's own check then applies to later changes.
  - **The server page (all three apps):** reads `available` from the box.
    `false` shows the Pro row; only "Turn off" remains, when a proxy is set.
  - **The OHTTP gateway doesn't check the plan** (it can't tell which box is
    asking, by design). Setup calls go through it only when the recipe
    carries a proxy, which the create flow allows only on Pro.
- **At launch of paid features:** OHTTP for every box during setup, free
  for everyone (see "Launch item" above), is not built.
- **Webapp shell version:** **v232** on `0.4/outbound-proxy` (release/0.4 is
  v231). Take the next free number if another 0.4 branch merges first.

## Failure UX: the proxy stops working

What the box does:

- It keeps retrying through the proxy (the tunnel supervisor's backoff), and
  tracks `status`: `ok` → `failing` after the first failed connection to the
  proxy (with `since` and a plain reason: "Can't reach the proxy",
  "The proxy refused the connection", "The proxy refused the username or
  password", "The proxy couldn't reach <host>").
- With `fallbackDirect`, a connection the proxy can't make is made directly,
  and the status becomes `fallback` ("Using a direct connection: the proxy
  isn't answering"); it returns to the proxy on the next connection once the
  proxy answers again.
- Without it, the box stays offline to Flagship until the proxy is back. It
  never quietly goes direct: that's the owner's privacy choice.

What the owner sees and does:

- The server page shows the proxy (kind, host:port, "needs a password"), the
  status line, and **Change** / **Turn off**, each confirmed with biometrics.
- A box that is offline because of its proxy can still be reached **on the
  same network**: LAN-direct listens on the box's LAN addresses and never uses
  the proxy, so the owner's phone on that Wi-Fi opens the server page and
  changes or turns off the proxy (signed order over the LAN session).
- From anywhere else, nothing could reach a box that can reach nothing; that
  was the cost of "never go direct". Since 0.4 the lane (see "Failure
  handling") lets the owner fix or clear the proxy from anywhere. The create flow and the edit sheet say so in
  one line under the fallback switch: "If this is off and the proxy stops
  working, the server goes offline until the proxy is back or you change it
  from the same network."
- Edits are tested before they apply (above), so a typo can't take the box
  offline.

## Threat model: what a proxy hides and what it doesn't

Hides:

- The box's IP from the hub, `.com`, Let's Encrypt, GitHub, npm, AI providers
  and app destinations (for the traffic in the phase 1 table).
- The hub logs' join of account and home address, retrospectively and going
  forward (the hub only ever sees the proxy's address).

Doesn't hide:

- **Which boxes belong to which account.** Hostnames are
  `<server>.<user>.flagship.services`, certificates are public in CT logs,
  and the hub routes by name. The proxy hides where a box is, not whose it is.
- **The proxy operator sees everything's metadata**: every destination host
  and port, timing and volume, and the box's real IP. TLS keeps content
  end to end (the hub tunnel, `.com`, ACME and app traffic are all TLS that
  terminates on the box or the destination), so a malicious proxy can read
  metadata and drop traffic, not read or change content. Choosing a proxy is
  choosing who learns your traffic pattern instead of Flagship.
- **Timing correlation.** Someone watching both the box's network and the
  hub can match connection timing. Tor resists this better than a single-hop
  proxy; nothing here defends against a global observer.
- **Remaining gaps**: every boot's unlock request until the initramfs OHTTP
  client ships, setup calls when the relay fails (marked and counted), Docker
  pulls (not Flagship), and the relay operator, who sees the box's address
  and the timing of its setup and unlock calls (not their content).
- **The box's LAN neighbours and the owner's ISP** still see that the box
  talks to the proxy (with SOCKS5/CONNECT the target host names also cross the
  local network in the clear, inside the CONNECT or SOCKS request; an HTTPS
  proxy, later, fixes that).
- **The phone.** Apps talk to the box through the hub; the phone's own IP
  reaching `.com` and the hub is untouched by a box setting.

Changes elsewhere:

- **LAN-direct**: unchanged (inbound on LAN addresses), and it becomes the
  recovery path for a box whose proxy is down. LAN-direct app copies between
  boxes stay direct (LAN addresses).
- **Egress fence**: unchanged policy; the gateway's upstream dial goes through
  the proxy by name after the same allow check and public-address check. An
  app never learns the proxy exists, can't reach it (apps have no route to
  the box's loopback bridge), and its approved hosts see the proxy's address.
- **AI privacy rule**: proxy settings and errors never enter a model's input;
  the AI's tool results carry only "the network is unavailable" style errors
  from the egress fence, as today.
- **The hub port.** The tunnel dials the hub on port 8443
  (`wss://flagship-services.fly.dev:8443/tunnel`). Many proxies (most
  corporate CONNECT proxies, some Tor exits) only allow 443. A box behind such
  a proxy can't open its tunnel. The test-before-apply catches this and says
  "Some proxies only allow port 443; Flagship's relay uses 8443". Kept on
  8443 for now (owner). **Recommended future work:** accept the tunnel on 443
  too, under a dedicated name such as `tunnel.flagship.services` that the
  hub's SNI router (which already peeks every :443 connection) sends to the
  tunnel hub; boxes behind 443-only proxies then use `wss://tunnel.flagship.services/tunnel`.

## Phase 1 (this branch) vs later

Phase 1, built:

- Protocol order, vectors, parity tests in TS, Swift, Kotlin and the webapp.
- Daemon: the connector (CONNECT, SOCKS5 with remote DNS and RFC 1929
  auth), the dispatcher/agents, the loopback bridge for child processes, the
  egress gateway's upstream dial, the store, first-boot adoption from the
  install blob, status tracking, and `GET`/`POST /api/screens/outbound-proxy`
  with test-before-apply.
- Recipe siblings passed through to `install-blob.json` (builders and engine).
- Apps: proxy fields in the create flow's Advanced section; the server page's
  Outbound proxy section with a biometric-confirmed edit.

Phase 2, built: OHTTP (protocol, client, `.com` gateway, arrival counting,
/status/ warning, daily probe and issue), the bootstrap's and specializer's
setup calls through it, silent d-i beacons for proxy recipes, the health
timer through the proxy.

Design only: wiring the (built) Go OHTTP client into the initramfs unlock
script and baking `/boot/flagship-ohttp` (above), the Wi-Fi initramfs log
upload left out for proxy recipes, Docker pulls via the bridge, the update
guard's `npm ci`, per-box strict mode, a second relay, OHTTP for every box's
setup at launch, the tunnel on 443.

Later: HTTPS proxies, WireGuard full tunnel, a Flagship-run Tor option
(`kind: tor` with an on-box tor daemon), per-destination rules.

## Owner decisions (recorded 2026-10-15)

1. **OHTTP** for proxy boxes' setup POSTs and boot unlock, through a
   non-Cloudflare third-party relay (Oblivious Network planned), with our own
   gateway in the Worker and a direct, counted fallback. Built except the
   initramfs script wiring (the Go client itself is built and tested).
2. **Pro only**; branches off `feat/marketplace`. Rebase deferred (above).
3. **Port 8443 only** for now; the 443 tunnel name is recommended future work.
4. **Password in the create flow** allowed, with the setup-file warning.
5. **"Connect directly if the proxy is down"** off by default.
6. **Never store a proxy password on `/boot`**; the initramfs uses OHTTP.
7. **Copy** on what a proxy doesn't hide stays as written above.

Still open: provisioning the relay (Oblivious Network account,
`OHTTP_RELAY_URL`, generating `OHTTP_GATEWAY_KEYS` and setting
`DEFAULT_OHTTP_RELAY` in a release); whether to add the second relay; when to
switch every box's setup to OHTTP.

## Failure handling (owner rule, 2026-11-17)

> If infrastructure we provide fails, everything must keep working. If a
> setting the owner chose fails, alert loudly.

### Our relay or gateway fails

Nothing breaks; the cost is privacy for the calls that must still go out,
never availability.

| Who | Relay or gateway down | Built in |
|---|---|---|
| Voucher spends, automatic trickle | wait and retry: 5 min, doubling, at most 6 h (`relayRetryAfterMs`). The plan is paid 3 to 10 days ahead and keeps its tier 72 h past its end, so an outage of days costs nothing. Once the plan would lapse within a day (end + grace − now < 24 h, `ohttpSpendMayGoDirect`), the spend goes direct, marked, rather than let it lapse. | all three apps (`lib/plan.js`, `VoucherWalletEngine.swift`, `PaymentsCenter.kt`) |
| Voucher spends, the plan the owner just chose (interactive) | direct, marked, at once: the owner is waiting | same |
| Overage blocks | wait; a missed block slows the account like Free, nothing breaks | same |
| No relay configured | direct, without the marker (not a failure) | same |
| The box's proxy lane (below) | direct to `.com`, marked | `outboundProxy/lane.ts` |
| Box setup calls before the daemon | direct, marked (unchanged: `sendPrivately`) | `install-helper.ts ohttp-post` |
| Boot unlock | never uses the relay today (the initramfs client is design only), so it can't depend on it; when it ships it keeps the same direct fallback | — |

Every rule is a pure function with shared vectors
(`packages/protocol/test-vectors/ohttp/spend-route.json`: the route, the
backoff, the lapse time, forbidden hosts, config parsing), passed by TS, the
webapp, Swift and Kotlin. The apps say it in neutral words on the Plan
screen ("The private relay isn't answering. Payments wait and try again; your
plan stays active meanwhile." / "The private relay wasn't answering, so the
last payment went straight to Flagship."), never as an error. Relay health
stays where it was: `relay_arrivals` counts marked direct arrivals, the daily
probe (now of every listed relay) pages through a GitHub issue, and /status/
says "Private relay down" when either fires. The relay list is a fallback
list: clients try each relay in order before any direct send.

### The owner's proxy fails

Unreachable, password refused, a SOCKS/CONNECT protocol error, or a proxy
that refuses the hub (`refused` for the tunnel hub counts; a refusal for some
other host is that destination's problem and changes nothing):

- **Loud.** The box's status carries a `code` (`unreachable | auth | refused
  | protocol`) beside the English `lastError`; the apps show their own
  sentence for the code. Each change into `failing` or `fallback` (and back)
  is an Activity entry (`server.proxy.failing`, `server.proxy.fallback`,
  `server.proxy.ok`) and a box-signed report to `.com` (`POST
  /api/server/<domain>/proxy-alert`), which keeps it in `box_proxy_lane`
  (migration **0155**), shows it as `proxyAlert` on `/pods` (Home's red line,
  even while the box itself can't be reached) and wakes the owner's devices
  once per change with a content-free push (category `outbound-proxy`).
- **`fallbackDirect` on:** the box goes direct, keeps its tunnel and every
  core function, and stays alerted (`fallback`) until the proxy works again.
- **`fallbackDirect` off:** the box keeps retrying the proxy and stays
  alerted. It must never be stuck where the owner can't fix it, so:
  - **LAN-direct** still answers on the box's LAN addresses (unchanged).
  - **The lane:** while `failing`, the box polls `GET
    /api/server/<domain>/proxy-order` every ~2 minutes, through the private
    relay over a direct connection (the relay sees the box's address, `.com`
    sees the relay's), or straight to `.com`, marked, if every relay fails
    too. Each lane call is signed with the box's STK over method, path, time
    and body (`flagship/box-proxy-lane/v1`, `boxProxyLane.ts`); the OHTTP
    gateway accepts exactly these lane paths. The apps leave the owner's
    signed `flagship/box-proxy/v1` order there (`POST` to the same path,
    checked by `.com` under the sensitive-order authority and again by the
    box) whenever the box itself can't be reached. **No credentials ever
    travel through `.com`:** turning the proxy off, a proxy without a
    password, or the same proxy with the stored password (a changed fallback
    switch) work through the lane; a new password needs the box reachable
    (same network) and the apps say so. The box tests a lane order against
    the hub before switching, like an edit.
  - What the lane reveals: `.com` learns that this box's proxy is failing
    and, while the relay is down, the box's address on its lane calls (the
    owner's "never go direct" yields to "never stranded" for these small,
    signed calls only; every other connection still waits for the proxy).
- **Recovery** clears the alert: the next successful connection through the
  proxy, a new setting, or turning it off reports `ok`.

### Tests for each failure mode

- Relay down, gateway down (relay answers 502), recovery when each returns:
  `packages/protocol/tests/ohttpVectors.test.ts`, `apps/web/tests/webappOhttp.test.ts`,
  `apps/web/tests/webappPlan.test.ts` (trickle waits, plan near lapse goes
  direct, interactive goes direct, back through the relay),
  `packages/server-daemon/tests/outboundProxyFailure.test.ts` (the lane's
  report and poll through a relay that is up, down, or whose gateway is down).
- Proxy down, proxy password refused, hub refused, fallback, recovery:
  `outboundProxyFailure.test.ts` against local SOCKS5 proxies; the lane
  delivering "turn off" to a box the proxy keeps offline, and refusing a lane
  order that needs a new password or isn't the owner's.
- `.com`: `packages/control-plane/tests/boxProxyLane.test.ts`,
  `apps/com/test/ohttpRoutes.test.ts`; storage `boxProxyLaneStorage.test.ts`.
- The interim relay: `infra/ohttp-relay/tests/relay.test.ts`.
- The phones: the Swift and Kotlin vector tests and the mock-gym scenarios
  listed in their commits.

## Interim relay

`infra/ohttp-relay/` (`relay.mjs`, no dependencies; `Dockerfile`, `fly.toml`
for a Fly app `flagship-ohttp-relay`). **Interim, operated by Flagship.** It
keeps addresses out of `.com`'s logs only because it runs on a different host
and provider than the gateway (Fly, not Cloudflare); it is **not** a
non-collusion guarantee, because one operator runs both halves. The apps say
so ("Payments go through a private relay that Flagship runs for now …").

- Forwards `POST` `message/ohttp-req` bodies (64 KiB cap) to one fixed
  `GATEWAY_URL` with only `content-type`: no client headers, no
  `X-Forwarded-For`, no cookies; returns the gateway's
  `message/ohttp-res` or 502/504. It can read neither request nor answer.
- CORS only for `ALLOWED_ORIGINS` (the webapp and remote origins).
- A per-address limit (`PER_IP_PER_MINUTE`, default 60) kept only in memory
  for a minute; nothing is logged but the start line.
- Not deployed by anything here. To run it: `flyctl launch --copy-config
  --no-deploy` in `infra/ohttp-relay`, `flyctl deploy`, then on `.com`:
  `OHTTP_RELAY_URL=https://flagship-ohttp-relay.fly.dev/` (operator and
  interim default to "Flagship (interim)") and the `OHTTP_GATEWAY_KEYS`
  secret. Never put its hostname behind Cloudflare's proxy.

## As built (0.4, 2026-11-17, branch `0.4/outbound-proxy`)

- **Port:** the whole `feat/outbound-proxy` feature was already on
  release/0.4 (the marketplace fold). New here: the Pro gate on the plan
  attestation; the relay config; the failure handling and the lane above;
  migrations renumbered (0154 relay health, 0155 the lane).
- **OHTTP clients:** TS (`ohttpClient.ts` `sendThroughRelays`,
  `ohttpPrivacy.ts`), the webapp (`lib/ohttp.js`, noble primitives), Swift
  (CryptoKit primitives, `FlagshipCore`) and Kotlin (BouncyCastle), each
  against `test-vectors/ohttp/vectors.json` (RFC 9458 Appendix A plus Flagship
  cases with fixed ephemeral keys and response nonces, and negatives) and
  `spend-route.json`. Voucher redeem and the wallet's trickle spends use them
  on all three apps; the Plan screen shows who runs the relay.
- **Webapp:** shell v232.
- **Not built:** OHTTP for every box's setup (only proxy recipes), the
  initramfs OHTTP client, a recipe that carries `.com`'s relay list into
  setup (setup uses the release's default relay), per-box strict mode,
  WireGuard (above).
- **Owner:** sign with a third-party relay (Oblivious Network planned; check
  browser CORS for the webapp origin) and set `OHTTP_RELAYS`, or run the
  interim relay; generate `OHTTP_GATEWAY_KEYS` (`<keyId>:<64 hex>`) and set it
  as a Worker secret; apply D1 0154 and 0155 before the `.com` deploy; an
  endorsed box release for the box side; store builds for the phones.

### The relay in use (2026-11-17)

- **Main relay: Oblivious Network**, `https://relay.oblivious.network/flagship`, forwarding to
  `https://flagshipserver.com/api/ohttp/gateway`. It was created on the trial; the owner decides on the $15/month plan
  (2.62M requests and 2.63 GiB a month).
- **Checks (2026-11-17):**
  - It is served by Fly (`server: Fly/…`, `via: 2 fly.io`), with no Cloudflare headers, so it is a different operator
    from the gateway's.
  - CORS answers `access-control-allow-origin: *` for POST with `Content-Type`.
  - Oblivious Network LLC (US) forwards only Content-Type and Content-Length. Its privacy policy keeps derived
    statistics (request volumes, IP threat scores) "as long as needed", with no fixed retention period.
- **The webapp's CSP** lists it in `connect-src` (`OHTTP_RELAY_ORIGINS` in `apps/com/src/securityHeaders.ts`). Any
  relay added to `OHTTP_RELAYS` must be added there too, or the browser refuses the call.
- **`.com` setting for the 0.4 deploy:**
  `OHTTP_RELAYS=[{"url":"https://relay.oblivious.network/flagship","operator":"Oblivious Network","interim":false}]`.
  Add the interim Oracle relay as the second entry once it runs, with its origin in `OHTTP_RELAY_ORIGINS`.

## Community relays (0.5, owner 2026-11-17)

> Volunteers run relays, and a request picks one at random. Registered and
> health-checked, with Sybil limits. The rule from "Failure handling" still
> applies: if our infrastructure fails, the system keeps working.

A community relay is an ordinary OHTTP relay (RFC 9458) that a volunteer runs
and that forwards only to `https://flagshipserver.com/api/ohttp/gateway`. It
sees a client's address and ciphertext; `.com` sees the request and the
relay's address. More operators means no single company (us included) holds
both halves for every request.

### Decisions

1. **Registration is signed by an operator key.** A volunteer makes an Ed25519
   key (the kit's `register.mjs keygen`) and posts `POST
   /api/ohttp/relays/register` `{url, operatorKey, contact, policy,
   issuedAt, sig}`, signed over
   `flagship/ohttp-relay-register/v1|<url>|<operatorKey>|<contact>|<policy>|<issuedAt>`.
   `policy` must be `flagship/ohttp-relay-policy/v1`, the published operator
   policy (`infra/ohttp-relay/POLICY.md`: no logs, forward only
   `content-type`, only to our gateway, never behind Cloudflare). The URL is an
   `https` origin plus path (no query, user or fragment), not on a forbidden
   host (`isForbiddenRelayHost`). `contact` is optional (at most 200
   characters, no `|`); it is shown to the owner only, never to clients. A new
   relay is `pending` until it passes checks. The relay id is the first 32 hex
   of SHA-256 of the URL. `GET /api/ohttp/relays/<id>` tells the volunteer its
   state and the last check's verdict (relays are public; no client data).
2. **Health checks run from `.com` only.** Clients never report on relays (a
   report would say who used which relay when). Each check, from the cron:
   - **Operator proof:** `GET <relay origin>/.well-known/flagship-ohttp-relay?c=<fresh challenge>`
     answers `{v, url, gateway, policy, at, sig}` signed by the registered
     operator key over
     `flagship/ohttp-relay-health/v1|<url>|<challenge>|<gateway>|<policy>|<at>`.
     It proves the key holder runs that URL and names our gateway and the policy.
   - **Forwarding proof:** one OHTTP request through the relay, sealed to our
     current gateway key, to `GET /api/ohttp/probe?n=<fresh nonce>`. The answer
     must decrypt and echo the nonce. The relay can neither read nor forge it.
   - **No leaked caller headers:** `.com` puts a canary header
     (`x-flagship-relay-canary`) on its outer request. The gateway tells the
     probe whether the relay passed it on, or added `forwarded`, an
     `x-real-ip` other than the relay's own address (Cloudflare sets
     `x-real-ip` to the connecting address on every request, overwriting the
     caller's) or a second `x-forwarded-for` entry. Any of these fails the
     check (`leaks-headers`).
   - **Where it runs:** A and AAAA through DNS-over-HTTPS, and the ASN through
     Team Cymru's DNS (`origin.asn.cymru.com`), refreshed daily. A relay on
     Cloudflare's network (AS13335, which catches an orange-clouded name the
     host check can't see) fails (`cloudflare`).
   A relay is **healthy** while its last check passed and is under 24 h old.
   Two failed checks in a row restart its healthy streak. A relay pending for
   14 days without a pass is dropped.
3. **Sybil limits.** The aim is that a cheap pile of relays from one
   operator or network gets little traffic.
   - At most **3 relays per operator key** (registration refused beyond that).
   - In the signed list, at most **2 per IP prefix** (/24 IPv4, /48 IPv6) and
     at most **3 per ASN** (the hosting provider). When a cap bites, the longer
     healthy streak wins.
   - At most **40 relays** listed in total, and at most 100 waiting for a
     first pass (new registrations are refused beyond that). Active relays
     due a check (12 h) are checked before pending ones, so a pile of new
     registrations can't starve the listed relays.
   - **New relays weigh little:** a relay is listed after 1 day healthy, at
     weight 1. It reaches weight 3 after 7 days and weight 10 after 30 days.
   - Registration has its own rate limit (`ohttp-relay-register`: 2 a minute
     and 5 a day per address); the per-key cap above bounds a key.
   - **The owner can pause or ban.** Pause is reversible. A ban on a relay, or
     on an operator key, covers every relay of that key and refuses its new
     registrations.
4. **The list is signed by `.com`'s online CA key** (`FLAGSHIP_CA_PRIV_HEX`,
   as the mesh relay directory). It is served as `community` inside `GET
   /api/ohttp/config` (old clients ignore it):
   `{v: 1, issuedAt, expiresAt, relays: [{url, operatorKey, weight}], caKey, sig}`,
   signed over
   `flagship/ohttp-relay-list/v1|<issuedAt>|<expiresAt>|<n>` followed by
   `|<url>|<operatorKey>|<weight>` for each relay in order. It is valid for
   48 h, and each cron run re-signs it. Clients verify `caKey` against the CA
   keys they already check against the maintainer chain (iOS
   `TrustChecker.authorizedCaKeys`, Android `TrustChecker.verifiedCaKeys`, the
   box's `caTrustChain`). If the CA keys can't be had, or the signature, time
   or shape is wrong, the client ignores the community list and nothing else
   changes.
5. **Selection: a sticky random pick per device, a week at a time (not per
   request).** The relay sees the client's address on every request anyway, so
   spreading one device's requests over many relays hides nothing from a relay.
   It does mean that, sooner or later, every device passes through any hostile
   or Sybil relay. A pick kept for a week (the Tor "guard" argument) leaves
   most devices never touching a given bad relay, and the weekly change bounds
   how long one relay sees one device. The pick is deterministic from a random
   32-byte seed kept on the device, never sent
   (`pickCommunityRelays(list, seed, now)`). Round `r` takes the first 6 bytes
   of
   `SHA-256("flagship/ohttp-relay-pick/v1|<seed hex>|<week>|<r>")`, big-endian,
   modulo the total weight, and walks the cumulative weights. That relay's
   operator is then removed and the next round runs. At most **2** community
   relays are tried, from different operators. Then come the listed relays
   (the contracted third party, then our interim one), and then direct with
   the existing rules (`ohttpSpendMayGoDirect`, the `x-flagship-relay-fallback`
   marker and counter). `week = floor(now / 7 days)`. Integer maths only, so
   every port picks the same relays (vectors `test-vectors/ohttp/community.json`).
6. **The webapp does not use community relays.** The shell CSP pins
   `connect-src` to the listed relay origins (`OHTTP_RELAY_ORIGINS`), and
   listing any volunteer origin would mean `connect-src https:`. A volunteer
   relay would also have to answer CORS. Phones and boxes use them. The webapp
   keeps the listed relays.
7. **What uses them:** whatever already goes over OHTTP once a list is in hand:
   voucher spends on iOS and Android, and the box's proxy lane. Box setup
   before the daemon has no list (it uses the release's default relay) and is
   unchanged.
8. **Our infrastructure failing changes nothing for the user.** No list, an
   expired list (the cron stopped), a bad signature, no CA keys, or every
   community relay down: the client goes on with the listed relays, then
   direct as today. A community relay's failure is just "try the next".
9. **Switch:** `OHTTP_COMMUNITY` on `.com` is `off` (no routes, no list),
   `register` (registration and checks run, no list is served) or `on`. It is
   `off` in `wrangler.toml` until the owner opens it.
10. **Admin and metrics carry no user data.** `POST /api/admin/ohttp-relays`
    (`x-admin-secret`; `npm run ohttp-relays`) takes `list`, `pause`, `resume`,
    `ban` (a relay or an operator key) and `unban`. `list` returns each
    relay's state, weight, checks passed and failed, last verdict, healthy
    since, prefix and ASN, plus totals per state and the list's issue time.
    Nothing about who used which relay exists to report.

### Pieces

- Protocol: `packages/protocol/src/ohttpCommunity.ts` (the signed bytes,
  verification, the pick), vectors `test-vectors/ohttp/community.json`, and
  the Swift (`OhttpCommunity.swift`) and Kotlin (`OhttpCommunity.kt`) twins.
- `.com`: `apps/com/src/ohttpCommunity.ts` (routes, cron job
  `ohttp-community`, admin), the pure policy in
  `packages/control-plane/src/ohttpCommunity.ts` (weights, caps), and D1
  **0172** (`ohttp_community_relays`, `ohttp_banned_operators`,
  `ohttp_community_list`).
- The kit: `infra/ohttp-relay/` in community mode (`OPERATOR_KEY_FILE`
  answers the health challenge), `register.mjs` (keygen, register, status),
  `COMMUNITY.md` and `POLICY.md`.

### As built (0.5, 2026-11-30, `release/0.5`)

- **Tests:** `packages/protocol/tests/ohttpCommunity.test.ts` (vectors, refusals, the pick, the fallback order),
  `apps/com/test/ohttpCommunity.test.ts` (register, caps, rate limit, checks incl. leaky, Cloudflare and down relays,
  the signed list, admin pause/ban/unban, Sybil selection), `infra/ohttp-relay/tests/community.test.ts` (the kit
  end to end through `.com`'s check), `packages/server-daemon/tests/outboundProxyFailure.test.ts` (the lane's
  pick first, then the listed relay; no trusted CA key, listed only), Swift `OhttpCommunityTests`, Kotlin
  `OhttpCommunityTest`.
- **Not built / left:**
  - The Plan screen still names the listed relay's operator. It has no line saying a volunteer relay carried a
    payment (new i18n strings on iOS and Android).
  - Org wallet spends on iOS (`LiveOrgPaymentsComClient` builds its own payments client without the CA keys) use
    only the listed relays.
  - No per-relay traffic counts, by design (the gateway sees only a relay's address).
  - The checks run from `.com` only: five relays a run, one run every two hours (odd hours at :40, cron job
    `ohttp-community`). With 40 relays, each one is checked about every 16 hours. A relay that dies stays listed until its next check, and clients just move on to
    the next relay.
  - Box setup before the daemon and the initramfs have no list (unchanged).
  - No live run against a real volunteer relay, DNS or Team Cymru yet; nothing on a device.
- **Owner:** apply D1 **0172** before the `.com` deploy. Set `OHTTP_COMMUNITY = "register"` to let volunteers
  in, then `"on"` once a few relays pass. Store builds carry the phone side and an endorsed box release the lane.
