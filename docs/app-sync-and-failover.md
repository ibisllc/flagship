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

## 2. Leadership and the sync switch (owner, 2026-12-01)

Two separate systems.

**Leadership is always on**, for every app that runs on more than one of the account's servers, sync or not: the
server holding the app's main name (`<label>.<user>.<apex>`, the relay slot) is its leader, and when the leader dies
another server takes the name. Nothing below changes how a leader is chosen, except rule 2.

**Sync is one switch per app**, deterministic, with no model involved at run time. It is on when:

- the owner's newest signed order for the app says on (the app's page; `flagship/app-sync/v1`, §3), or
- there is no owner order and the app's own definition says `data.sync: true` (written by its code or the AI builder);

and the account's plan includes it (Free none, Pro one app, Pro Max and Business every app) and the app has its own
database on this server. Held back for the plan or the database, the switch reads off and the status says why. The
owner's order always wins over the definition, both ways.

With the switch on, five rules, applied by every server on its own (`appSync/manager.ts`):

1. **Master = leader.** The server holding the app's main name is the master. Every other live server that has the app
   installed keeps a copy (Postgres streaming replication, §4, and the files folder, §5) and does not run the app.
2. **A copy stands for leadership only when the master has been silent for a minute and the copy is complete.** While
   the master answers, its copies stay out of the app's election, so a healthy master is never replaced by a copy
   earlier in the server order.
3. **A new leader promotes its copy** at a term one higher than any term it has seen, takes this server's own database
   names and passwords, and starts the app.
4. **A master that sees a higher term** (it was cut off and came back) stops the app, sets its data aside for a week
   (`pre-demote-<term>`, dropped earlier if the disk needs the room) and copies from the new master.
5. **Switch off:** every server keeps the data it has and runs the app on its own, as without sync.

What can be lost: writes the old master accepted after its last byte reached a copy (asynchronous replication), which
stay in its set-aside data. Who gets the copy is not chosen: every server with the app installed.

## 3. The order

`flagship/app-sync/v1|<serviceId>|<on|off>|<issuedAt>`, signed by the sensitive-order key like the app-copy order
(admin root when held, else the owner IRK; classical today, the hybrid form with the other server orders under strict).
It names no server. The owner's app sends it to every server with the app (`POST /api/screens/app-sync/order`); servers
also pass it on: every state probe between two servers carries the sender's newest order, and a server takes one that
verifies and is newer than its own. The status (`GET /api/screens/app-sync/status/<serviceId>`) gives `on`, `source`
(`owner`, `app`, `none`), `blocked` (why it is held back), `members`, `role`, `term`, `primary`, `lastError`.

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
- **Setting the records** (owner, 2026-12-01: Flagship never reaches the owner's DNS account): every app always shows
  the exact records to add, for any DNS host. Where the host speaks Domain Connect (§6a) and has taken Flagship's
  template, a "Set it up at <host>" button opens the host's own page, which signs the owner in and applies the
  records; no DNS token exists anywhere. "Buy a domain" links out to registrars.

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
3. **Domain Connect** (an open standard; Cloudflare, GoDaddy, IONOS and others speak it): Flagship's fixed template
   (`infra/domain-connect/flagshipserver.com.app-domain.json`: group `www` = the CNAME, group `apex` = the relay's A
   and AAAA) is registered with each host once. For the domain an account ordered for an app, `.com` finds the host
   from the public `_domainconnect` record and its settings, checks the host carries the template, and signs the
   apply link (RS256, key published at `_dck1.domainconnect.flagshipserver.com`; `packages/control-plane/src/
   domainConnect.ts`, route `POST /api/users/<u>/apps/<id>/custom-domain/domain-connect`). It signs nothing else, so a
   link can't aim someone's domain at another app. What `.com` learns: the domain (it already holds the order) and its
   DNS host (public).

The app shows the records as a plain list ("www CNAME notes.alice.flagship.services") to copy; the verifier then checks
them. Vectors (`test-vectors/dns-plan`) cover apex modes, existing conflicts, IDN domains (punycode) and refused inputs;
`dnsDiff` stays for the verifier and for reading what a host already has.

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

## 10. The crown: one writer per app (owner, 2026-12-04)

Leadership (§2: who holds the app's main name, chosen by gossip and the relay) is unchanged. On top of it `.com`
grants a write lease, **the crown**, to the elected leader, and **only the crowned server writes** the app's data:
its app runs, its database takes writes, it serves pairing, the replication stream and the files mirror to copies. A
leader without the crown keeps the app stopped and its data untouched. This closes the partition found on 2026-12-04
(0.5-RESUME §10: with peers unreachable, both boxes became primary).

**Wire.** The box asks with its app-sync hello (§4, keyd purpose `flagship/app-sync-hello/v1`, signed by its STK) on
the channel `crown`, addressed to `.com`'s host: `POST /api/app-sync/crown` `{hello, signature}` with

    flagship/app-sync-hello/v1|<from>|<to = .com host>|<serviceId>|crown|<orderIssuedAt>|<term>||<issuedAt>

`term` is the term asked for; 0 only asks what `.com` holds. `.com` checks the server in its directory (not revoked),
the signature, the host and the time (±5 min), and answers `{granted, crown, reason?}`, `crown` being the crown it
holds after the request, signed with the CA hot key (the plan attestation's chain):

    flagship/app-sync-crown/v1|<username>|<serviceId>|<term>|<holder>|<issuedAt>

`issuedAt` is when that term was granted. A crown has no expiry: it stands until a crown at a higher term replaces it.
Boxes verify it with `verifyCaSignedAppSyncCrown` (pin, ca-track chain, live CaEndorsement lease) and relay it to each
other in the state answer (`crown`), so a peer can tell a returning box about a newer crown. Protocol:
`packages/protocol/src/appSyncCrown.ts`, vectors `test-vectors/app-sync-crown/`. Rate limit `app-sync-crown` (per
address, 300 in 10 minutes).

**D1** (migration 0174): `app_sync_crowns(username, service_id, term, holder, granted_at, confirmed_at)`, one row per
account and app. **The compare-and-set rule** (`decideCrownClaim`, the same function the tests and vectors pin):

- no row: insert (the first crown);
- same term and same holder: renew (`confirmed_at` moves forward to the time the box signed the request, never past
  `.com`'s clock, so a replay never extends it);
- a higher term from the holder itself, or from another server once the holder has not renewed for **90 s**: replace,
  guarded by the old `(term, holder, confirmed_at)`, so of two concurrent claims exactly one wins;
- anything else (a lower or equal term, or a live holder): refused, and the caller is told the crown `.com` holds.

**What a box does** (`appSync/manager.ts`):

- **Leader, not crowned** (a copy that won the name, or the leader when the switch goes on): asks for the crown at one
  term above any it has seen (the leader at switch-on: term 1, or its own crown's term after a restart). Granted:
  promote the copy, start the app, feed the copies. Refused or `.com` unreachable: the app stays stopped, the data
  stays, it keeps following the crowned master if it answers. A server whose data is not a copy of the crowned
  master's never asks for the crown over it.
- **Crowned master:** renews every 30 s while it holds the name; without the name it only asks (renewing would keep
  the crown from the new leader). It steps down (rule 4: app stopped, data set aside as `pre-demote-<term>`, re-clone
  from the crowned master) as soon as it learns of a crown naming another server at its term or above, from `.com` or
  from a peer. Leases are lazy: when `.com` can't be asked, the holder of the newest crown it knows stays the writer.
- **After a restart:** the boot restore keeps every app the saved sync state tracks stopped (`appSync/bootHold.ts`,
  enforced in `RuntimeRouter` for every start: restore, restart, update); the first look asks `.com`, then starts a
  still-crowned master's app (also when `.com` can't be reached), or steps down.
- **Copy:** follows only the master the newest crown names.
- The status (`/api/screens/app-sync/status/<id>`) adds `writeLead`, `crownTerm`, `crownHolder`; a master waiting for
  the crown says so in `lastError`.

What remains possible: a crowned master cut off from both `.com` and its peers keeps writing while `.com` crowns a
leader that reaches it after 90 s (the owner's lazy rule; `.com` is assumed up). Its writes after that point stay in its
set-aside data when it steps down. Two servers that both reach `.com` never write at once.

**Direct access forgoes sync** (owner, 2026-12-04). Without `.com` a user has only direct-to-box access, which has no
failover, so an app with a direct name (`<slug>--<creator>.fshp.app`, docs/direct-access-and-domains.md) has no sync
and no copies on other servers for now. Enforced:

- `.com` refuses the crown for such an app (409 `sync-direct-access`) and refuses turning on a direct name for an app
  that two of the account's servers report running (`runsServices`, 409 `direct-access-has-copies`);
- the box refuses the owner's sync order "on" (409 `sync-direct-access`) and holds the switch back with the same
  sentence; the copy target refuses a copy order and the copy source refuses to bundle such an app (409
  `sync-direct-access`). The box learns the account's direct names from `.com`'s list, checking each owner order itself
  (`DirectNames.directApps`);
- the webapp, iOS and Android show the sentence in the owner's language. LAN-direct and the owner devices' direct path
  are transports for the owner's own devices, not an app's direct access, and are not gated.

Open: the crown is signed by `.com`'s classical CA key only (the CA has no ML-DSA half; 0.5-RESUME §13), and the box's
request is its classical STK signature.
