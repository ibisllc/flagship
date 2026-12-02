# Live app sync and failover (0.5)

Owner decisions of 2026-12-01: an app can keep a **hot standby** of its data on the account's other servers, by
Postgres streaming replication (it must survive schema changes and an AI builder's rough operations), with the files
folder mirrored; the app's main Flagship name moves to a standby when the main server goes down. Custom domains fail
over through the relay (a CNAME to the app's main Flagship name); `x.fshp.app` names stay fixed to one server and app
and are never re-pointed. A bare domain redirects to `www`. Plans: live sync for 1 app on Pro, unlimited from Pro Max;
custom-domain failover for the domains the plan includes. Buying a domain links out to a registrar; reselling is later
(after legal review). Owner, 2026-12-01: consider selling domains at a healthy markup for privacy-minded users. The
model that fits is a **proxy registration** (as Njalla does): Flagship is the registrant of record, the customer holds a
contractual right to use the domain and pays in anonymous vouchers, so no customer identity is ever collected. It needs
a registrar reseller account, terms (what happens on non-payment, transfer-out, abuse and UDRP), and a lawyer's review
before it is built; not in 0.5.

## 1. What exists and what is new

- **Exists:** an app's main name `<app>.<user>.<apex>` is held by one server at a time: gossip elects the app's
  leader (first live server in the owner's server order that runs the app, `cloudGossip.ts`), the leader claims the
  relay slot and the others release it (`gossip/routeClaimer.ts`); when the holder's tunnel drops, the relay hands the
  slot to a waiting candidate at once, and gossip re-elects within about two minutes. App copies (`appCopy/`) are
  one-time snapshots. Each app's Postgres can live in its own instance (`dataLayer/dedicated.ts`).
- **New:** a per-app sync order; on the main server the app's database in a dedicated instance that streams its
  write-ahead log to a standby instance on each other server; the files folder mirrored; a fenced promotion when the
  main name moves; custom domains routed to the main name, with their certificate on every server; apex redirect;
  DNS set up from the user's device.

## 2. Roles and fencing

- **Primary:** the server that holds the app's relay slot (the relay is the single arbiter, so two servers can never
  both serve the name). Only the primary runs the app container and accepts writes.
- **Standby:** every other server named in the sync order. It runs a read-only hot standby Postgres (`standby.signal`)
  fed by streaming replication, mirrors the files folder, and keeps the app container stopped.
- **Term:** a counter in `<dataDir>/data/app-sync/<appKey>/state.json`. A standby that becomes the app's leader and
  wins the slot promotes (`pg_promote()`), raises the term to (highest term it has seen + 1), and starts the app.
- **Fencing:** a server that sees a peer at a higher term (status probe, or the peer refusing its stream) is no longer
  primary: it stops the app, drops its slot claim, moves its old data aside (`pre-demote-<term>`, kept 7 days, so a
  write made in the last seconds before the switch can still be recovered by hand) and re-clones as a standby. The old
  primary never rejoins as primary with diverged data.
- **What a takeover loses:** what the standby had not yet received, normally under a second of writes; the status
  shows the lag.

## 3. The order

`flagship/app-sync/v1|<serviceId>|<on|off>|<servers, comma list, primary first>|<issuedAt>` (the server names carry the
account, so it isn't repeated), signed by the sensitive-order key like the app-copy order (admin root when held, else
the owner IRK; classical today, the hybrid form with the other server orders under strict), sent by the owner's device to each named
server (`POST /api/screens/app-sync/order`). The first server is the preferred primary; the live primary is always the
slot holder. `off` stops replication and keeps every copy as an independent snapshot (as app copies are today).

**AI builders:** a manifest may say `"data": { "sync": "standby" }`. The box then shows the owner a request ("This app
asks to keep a live copy on your other servers") the owner approves with the order; an AI never signs one. The system
prompt chapter tells the builder what sync means (single writer, the primary; standbys read-only and stopped).

**Plan:** the primary checks the CA-signed plan attestation (`PlanCheck`): Pro (`hobby`) 1 synced app, Pro Max
(`maker`) and Business unlimited, Free none. A plan that lapses stops new syncs; running ones keep replicating for the
plan's 30-day grace, then stop (copies stay as snapshots). An unknown plan never stops a running sync.

## 4. Replication

- **Instance:** turning sync on moves the app's database into a dedicated instance on the primary
  (`pg_dump`/`pg_restore`, app paused for the copy) if it is not one already. Settings added for sync:
  `wal_level=replica`, `max_wal_senders=4`, `max_replication_slots=4`, `hot_standby=on`, `wal_keep_size=64MB`,
  `max_slot_wal_keep_size` = a quarter of the instance's disk (a standby offline longer than that re-clones), and a
  replication role per standby (`flagship_repl_<standbyKey>`, SCRAM password made by the primary).
- **Transport:** the standby opens `wss://<primary server>/api/app-sync/stream/<appKey>`, signed with its server key
  (checked against `.com`'s server directory, as app copies are) and MACed under the account's CGK (same account). The
  primary bridges the socket to its instance's replication port; the standby bridges a local loopback port to the
  socket and points `primary_conninfo` at it. The socket rides the relay, LAN-direct or a direct address like every
  box-to-box call, so it works behind home routers.
- **First copy and re-clone:** `pg_basebackup -R -X stream -S <slot>` through the same tunnel into a fresh quota image;
  the standby starts once it completes.
- **Schema changes and rough operations:** physical replication replays the log byte for byte, so every DDL, `DROP`,
  `TRUNCATE`, extension and bulk load reaches the standby; both sides run the same pinned image, so extension binaries
  match. A mirror copies mistakes too: backups and the Vault are the protection against a bad change, and the app says
  so.
- **Health:** the primary reads `pg_stat_replication` (sent, flushed, replayed LSN, replay lag); the standby
  `pg_last_wal_replay_lsn()` and receipt time. A slot past its cap is dropped and the standby re-clones.

## 5. Files folder

The primary serves a manifest of its files folder (`path`, size, SHA-256, mtime; computed incrementally) at
`GET /api/app-sync/files/<appKey>/manifest`, and blobs at `.../blob?path=`; same signature and MAC as the stream. A
standby polls every 30 seconds, fetches what changed, deletes what was removed, and writes atomically into its own
files volume. Files lag the database by up to that interval.

## 6. Custom domains

- **Routing:** `.com`'s redirection for a verified custom domain targets the app's main name `<label>.<user>.<apex>`
  (the relay slot), not the account's first server, so the domain follows the primary.
- **DNS the user sets:** `www.<domain>` CNAME `<label>.<user>.<apex>`; the bare domain either the registrar's URL
  forwarding to `https://www.<domain>`, or A/AAAA to the relay's published addresses (`GET /api/services/endpoints`),
  where the primary answers with a redirect to `www`.
- **Certificates:** the primary issues for `www.<domain>` and `<domain>` (TLS-ALPN-01 through the relay passthrough)
  and hands the certificate to each standby over the sync channel, so a promoted standby serves at once.
- **Setting the records:** the app can create them itself with a DNS API token the user pastes on their device
  (Cloudflare first; the token stays on the device and goes only to the DNS host's API, never to `.com`), or shows the
  exact records to copy. "Buy a domain" links out to registrars.

## 6a. DNS setup is plain code (owner, 2026-12-01: "boring auditable code, not an LLM thinking through things")

No model is ever involved in deciding or writing a DNS record. Three small pieces, each a pure function with
shared vectors, the same in TS, the webapp, Swift and Kotlin:

1. **The plan:** `dnsPlan({ domain, appTarget, relayAddresses, apexMode })` returns the exact records, nothing else:
   `www CNAME <appTarget>`; for the bare domain either nothing (registrar forwarding chosen) or the relay's A and
   AAAA; and `CAA 0 issue "letsencrypt.org"` when the domain has no CAA. Inputs are validated (a public suffix list
   check refuses `co.uk`-style suffixes; a domain that is our own zone is refused, as today). Same inputs, same output.
2. **The diff:** `dnsDiff(plan, existing)` compares the plan with the records the DNS host reports and returns
   `create`, `update` and `conflict` lines. It never deletes a record it didn't create, and a conflict (say an
   existing `A` on `www`, or an MX it would shadow) stops the run with the record named.
3. **The adapter:** one per DNS host API, a thin, fixed mapping of `create`/`update` to that API's calls
   (Cloudflare first, its documented v4 DNS records endpoints; others later). No retries that change meaning, no
   guessing: on any unexpected answer it stops and shows the host's own error.

The app shows the diff as a plain list ("Add: www CNAME notes.alice.flagship.services") and applies it only when the
user taps Apply; without a token it shows the same list to copy by hand. Afterwards it reads the records back and the
existing verifier checks them. The user's token stays on their device and is sent only to the DNS host. Vectors
(`test-vectors/dns-plan`) cover apex modes, existing conflicts, IDN domains (punycode) and refused inputs.

## 7. Status and surfaces

`GET /api/screens/app-sync/status/<serviceId>`: role, term, standbys with lag and last contact, files sync time,
plan gate. The app page shows "Live copy on: home (main), cabin (standby, 0.3 s behind)", the toggle with the server
list, and the plan line. Activity records promotions and demotions; a push tells the owner when a standby took over.

## 8. Work and order

1. Protocol: the order and its vectors (TS, Swift, Kotlin, webapp).
2. Box: dedicated-instance settings, the stream tunnel, base backup, promotion and fencing, files mirror, status,
   plan gate, manifest request. Tests against real Postgres in containers.
3. `.com` and box: custom-domain routing to the main name, certificate issuance and hand-off, apex redirect.
4. Clients: the sync toggle and status, the custom-domain wizard with DNS automation, all strings in 7 languages.
5. Gym group `sync-failover` (two boxes, kill the primary, check the standby serves the same data and the domain).
6. Docs: plans table, release notes, AGENTS.md.

## 9. As built (2026-12-01, `chromebook/sync-0.5`)

Not deployed, not run on a real box. Box: `packages/server-daemon/src/appSync/` — `wire.ts` (the hello, keyd purpose
`flagship/app-sync-hello/v1`), `tunnel.ts` (the WebSocket that carries a Postgres connection; the standby's listener
binds a fixed port on the apps network's gateway, so `primary_conninfo` survives restarts), `manager.ts` (roles and
terms), `postgresOps.ts` (primary settings, one role and slot per standby, a managed `pg_hba` block, clone, promote
under this server's own database and role names, demote with the data kept as `pre-demote-<term>`),
`filesMirror.ts` (manifest, archive of what changed, removals, each in a one-off helper container), `service.ts`
(routes, admission, the plan gate, wiring). The protocol order is `packages/protocol/src/appSync.ts` with vectors
`test-vectors/app-sync`; the manifest's `data.sync`; the app summary's `syncRequested`.

Tests: `tests/appSync/*.test.ts`; the real-Postgres and real-volume ones run with `FLAGSHIP_PG_REPLICATION_IT=1`
(`FLAGSHIP_DOCKER="sudo docker"` on a machine where the user isn't in the docker group). Gym: `sync-failover`.

Open: a promoted
standby issues its own custom-domain certificate (the export/import in `acme/customDomainCert.ts` has no transport);
the Pro one-app limit is counted per server from the orders it holds; an app still on the shared database must move to
its own first (no migration tool); not yet run on arch-v2's Podman path or through the Rust broker.
