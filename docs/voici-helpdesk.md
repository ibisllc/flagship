# voi.ci helpdesk: a phone-only call desk for organizations

Status: design for owner review (2026-12-16). No code. After 0.5. Feature code lives on `feat/voici-helpdesk`; this
document belongs on `main` (design docs stay there). Extends `voici-calls.md`, `voici-calls-v2.md` §1-§2,
`enterprise-accounts.md` and `anonymous-vouchers.md`.

## Owner requirements (2026-12-16)

- Sell to institutions, starting in Cameroon. They pay a fee and get `voi.ci/<company>`, where people call them.
- **No box.** Any phone in the organization can join a round-robin queue. A lead's phone collects what the worker
  phones report and keeps a small CRM; write orders wait in sealed envelopes while the lead is away.
- Video stays, as an option. Operator script, a form filled in during the call, slides the caller sees (some with
  forms), and help on the page (highlight, prefill; the caller presses submit). Reference: doubleup.ai, a
  "server-less" version of it.
- A relay in Cameroon if we can, else Nigeria or France. Clients pay cash; the voucher steps happen in code.
- Optionally we supply human operators (they are reps of the client's organization).

Owner decisions (2026-12-16, on the first draft):

- **Calls are always direct to the phone.** No server of ours or anyone's terminates media.
- **A rep's phone acts as a device of the organization**, not as the person who carries it.
- **Anonymous calls stay.**
- **A rep sees their own call history. Admins see every call and which rep's phone took it.**
- **Slides and automations are editable per organization**, by a sales engineer, from the app's Social tab, using what
  is already there. Simple and elegant.
- **A rep may have a private Flagship account.** Clocking in (in Settings) switches to the company; admins get a
  clock-in view (who was online when).
- **The page shows either a comment thread or a slideshow the operator can control**, and looks good straight from the
  app.
- **Our sales engineer is added to the client's organization as a co-admin, or at least a middle manager, edits, and is
  then removed.** Reuse the existing security protocols as much as possible.

## 1. What exists

| Piece | State |
|---|---|
| Browser-to-phone calls, audio and video, X-Wing frame layer | Built, on `main`, calls on in production since 0.4. |
| Ringing: PushKit/CallKit, Telecom, answer while locked (call-only key) | Built. Android rings need the FCM secrets on `.com` (0.4 deploy sheet C4) or UnifiedPush: **check**. |
| Who rings | The **admin devices of one personal account**; all at once; first answer wins; **one call per account**. |
| Where media goes | TURN over TLS **on the answering phone**, reached through its bare name `<user>.<apex>` on our relay. |
| Organizations: admins, seats with pseudonyms, k-of-n ceremonies, key ring, plan by seats, sealed wallet | Built on `.com` and in the apps; its own status note says never run on a real device. |
| Org calls, queue, call hub | **Not built.** `voici-calls-v2.md` §2 designed it on an org box; this replaces that for box-less orgs. |
| voi.ci pages for an org name | **Not built.** A page is signed by a personal account's keys; an org has no UMK. |
| Slides, forms, script, data channel, CRM | **Not built.** The call SDP check refuses anything but audio and video. |
| Page editor in the Social tab (iOS, Android, webapp): inline editing of photo, name, bio, links, posts; Publish; three themes; call settings with business hours; admin-device-only publishing | Built. No slide, form, script or automation editing. |
| Comment threads on voi.ci | Built, per post: a post opts in, the page owner's device accepts each comment before it shows. No page-wide thread. |
| Org roles | Org admin, and seats with `member`, `server-admin`, `service-admin`, `servers-add`, `unlock`. There is no "manager" seat role (manager is an app rank). Raising a seat to an admin role takes the org's grant threshold; one admin removes it. A grant has an end date. |
| Several accounts on one phone ("Profiles", switched in Settings) | Built. Each has its own account key. |
| Anonymous (no account) callers | Built for pages whose setting allows it (proof of work). |

## 2. Every agent phone has its own name

"Direct to the phone" keeps today's path: the caller's browser connects to TURN over TLS **on the agent's phone**,
through our relay, which forwards ciphertext. It is not peer to peer: the phone is behind NAT and dials out to the
relay. What changes is the name. Today one account has one bare name and one call at a time, so each agent phone gets
its own.

- **Name.** `<device>.desk.<org>.<servicesApex>`, `<device>` random and opaque. `desk` becomes a reserved server name
  for every account. The root DNS wildcard already resolves it: no record per phone.
- **Certificate.** One per phone, private key made on that phone and never copied, ordered through the existing phone
  issuance path with a new class. Each new phone is one new certificate under the registered domain that all of
  Flagship shares. Let's Encrypt's default is 50 a week; `psl-submission-flagship-services.md` §0 records an approved
  raise to 5,000 a week (**verify before selling**). Renewals are steady state.
- **No shared `*.desk.<org>` key.** It would save certificates but sit on every rep's phone: removing a rep could not
  take it back until it was revoked and every other phone re-issued.
- **Relay.** New name class beside "bare": its own parser, one ledger entry per name (the ledger is already keyed by
  hostname), eligibility = a live desk-device record of that org instead of a master-admin grant, the call-only
  background exception as today. No pre-emption: nobody else may claim a phone's name.
- **Concurrency.** As many calls at once as phones on shift, one per phone. Limits are the plan, the relay's bandwidth
  (a video call passes through it twice, up to 1.2 Mbit/s each way) and each phone's network.
- **Mesh (checked 2026-12-17; needs an owner decision).** A mesh relay refuses desk sessions (`unavailable`), one
  relay or several. It admits a phone's name only from proof it checks against the relay log (the account's admin root,
  relay-mesh.md §8.2), so that even a blessed but compromised relay can't grant a name to a made-up key. A desk record
  is signed by org admins' seat keys, which the log doesn't carry. Visitor routing also reads `<device>.desk.<org>` as
  a box name. Choices:
  - **A (recommended).** A new relay-log entry: `.com` publishes each live desk name and its key, and removes it on
    revocation or plan lapse. Desk phones then get their own item type between relays, checked against that entry.
    Peers can't invent a desk key; `.com` is trusted as it already is for the log's account entries. Every relay must
    be upgraded before the first such entry, because an older one stops at an entry kind it doesn't know.
  - **B.** The relay holding the desk asks `.com`, as a non-mesh relay does, and tells no peer. Small, but works with
    one relay only, and `.com` learns which relay holds a desk phone (§12 says it never does).
- **Before a relay in Cameroon, Nigeria or France (code, not provisioning).**
  - The mesh item above, and a call across two relays, never tested.
  - Steering: `*.<apex>` is one address today. Without regional DNS steering the audio goes through the far relay even
    when both ends are local. relay-mesh.md §2 wants a Cloudflare load balancer on the wildcard, unverified;
    `npm run zone-health` and the release relay check expect the single address.
  - A non-Fly relay has Caddy in front of `:8443`, and the relay then sees every client as Caddy's address
    (`client_address` reads only `Fly-Client-IP` or the socket peer), so all phones share one per-address cap.
  - That cap (8 open phone tunnels per address, 20 `begin`s a minute) also hits a call centre behind one office
    connection, on any relay: a ninth rep can't start work there.
  - A shared `tunnel.<apex>` certificate across more than one Fly relay is still open (runbooks/relay-mesh.md §4).
- Certificate Transparency logs are public: they show how many phones an organization has enrolled, under opaque
  labels.

## 3. Organization, page, desk devices

- **Page.** `voi.ci/<orgname>`. The page index gains an org signer: an org admin's seat admin key. Admins are the
  existing org admin seats (personal accounts, at least two).
- **A desk device is not a seat and holds no account key.** No UMK, no IRK, no CGK, no org records key. It makes its
  own random keys (signing, X-Wing for records, TLS), kept on the phone and never backed up. It joins by scanning a
  one-time code from an admin and comparing a 6-digit code; the admin signs a **desk-device record**: org, rep id,
  device keys, hostname, name shown to callers, queues. The same phone may also carry the person's own Flagship
  account; the two share nothing.
- **Rep** is an org-side entry (name, queues) with one or more desk devices over time. The plan counts reps, which
  `orgPlan.ts` does not do today.
- **Removal.** An admin signs a revocation: the queue stops ringing the phone, the relays drop its eligibility, its
  certificate is revoked, `.com` refuses its reads, the app erases the desk profile when `.com` says it was removed
  (best effort), and the page inbox key is rotated. **What the rep already saw or copied cannot be taken back.**
- **Shift.** A rep clocks in (§10). Clocked out, the phone is never rung.

## 4. The queue

**Enterprise only** (owner, 2026-12-17: "this entire call suite solution should only be available to those on
enterprise plan"). Publishing a page, joining its queue, enrolling a desk phone and starting work all need the org to
hold the Enterprise plan (§11). When it ends, the page says calls aren't available.

The queue lives in the voi.ci Worker (one Durable Object per page, "Its own Worker" below), not on the lead's phone: an iPhone cannot run a service in
the background, and a queue must work when the lead is asleep.

1. The caller's browser posts the call request (checks as today, plus opening hours). The sealed
   part is for the **desk inbox key**, held by every enrolled desk phone, because the phone is not chosen yet; `.com`
   serves a request only to the phone it rings.
2. The queue rings **one** available phone: round robin by longest time since its last call. Ring-all is a setting.
3. No answer in about 20 s, or a decline: the next one. A rep who misses two in a row is clocked out.
4. Nobody free: the caller sees their position, keeps it for as long as the page stays open, or asks for a text.
   **Waiting long never costs anyone their place** (owner, 2026-12-17: the company sets no queue length, longest
   wait or text cap). At closing time everyone still waiting is told the company has closed, those who asked for a
   text by text.
5. The phone's signed answer carries its hostname and TURN credential. The browser accepts it only if the signing key
   is in an admin-signed desk-device record for that page. Then it connects to that name.

The voi.ci Worker records per call: which desk device was rung and answered, when, for how long, and the caller's pseudonymous
key. A dropped call is not transferred (no transfer in v1).

### Leave your number: a link when it is your turn (owner, 2026-12-17)

**Holding is the default** (owner, 2026-12-17): the caller sits on hold, connected to nothing, while their phone plays a
waiting tune (our own, synthesised in the browser, with a mute button, started by the Call tap). The page must stay
open: a phone browser may stop the sound, or drop the place, when the screen locks or the caller switches apps.
**The text is optional.**

A waiting caller may leave a number and close the page. **The company never calls them back.** When their turn is near,
they get an SMS with `voi.ci/<company>#<one-time code>`, which puts them at the head of the queue for 5 minutes. The
The SMS says nothing about the Flagship app until the app keeps ticket history and serves faster; today it does neither.

- The code is in the fragment, random, single use, and says nothing about the caller. Opening it claims the head spot.
- What the caller wrote about their problem is sealed to the desk in an envelope held by the voi.ci Worker under the code, so the
  person answering knows who this is. Our servers cannot read it.
- The SMS goes out before their turn (when they are about second in line). No person is kept idle for it: others are
  served until the link is opened. An unused link expires; the caller may leave the number again. A company with no opening
  hours never closes, so there a number stays sealed until its turn comes.
- The link works in a browser. The app is never required.
- **Any country** (owner, 2026-12-17: "a foreigner should be able to contact a business while traveling"). Any valid
  international (E.164) number is accepted. Numbers outside the company's country code (`smsCountry` in the signed
  page, +237 when absent) share a smaller daily allowance, so premium-rate or bulk foreign numbers cannot run up
  the bill. The per-number and per-address limits still apply.
- **The two alert options are SMS and, later, the app** (not built). SMS may be dropped later, only on evidence that
  callers use the app instead.
- **Our server (the voi.ci Worker) sends the SMS through an SMS provider's API**, and texts are included in the Enterprise plan: nothing is charged per
  message. Owner,
  2026-12-17: "I think it is safe to use an api on our server to send sms's - all we learn is that phone number X is in
  touch with voi.ci page Y. it is a tradeoff. given that voi.ci will eventually expand to allow for the payment of
  bills and all that in cameroon, I think we need to be comfortable handling some data (which we delete ASAP)".
- **Deletion rule.** The number is held only until the text is due, and deleted as soon as the provider accepts the
  message (or the caller cancels, or the company closes). It is never written to a log, an error or analytics. Only a
  keyed hash of it (a server secret, never a bare hash) is kept, for 24 hours, to limit abuse; then it is deleted.
- **What we cannot delete.** The SMS provider and the phone networks keep their own records of the number and the
  message. The caller page and the privacy text must say so.
- **Limits against abuse are ours alone** (configuration of the voi.ci Worker, per company): `DESK_MAX_LINE`
  callers in line (500), `DESK_SMS_DAILY_MAX` texts a day (2000), `DESK_SMS_ABROAD_DAILY_MAX` to other countries
  (200). A caller whose text would pass the daily cap keeps their place and is tried again later.
- **Bill payment is not covered.** Handling payments or bills later needs its own review, with counsel.
- Open: the provider and price for Cameroon.

### The app holds your place (design only, not built)

Owner, 2026-12-17: "when we say 'the app holds place in line' it is as simple as, rather than saving a phone number we
save a flagship/voici username, and the next free operator can call you using our tech." So there are two alerts: SMS
users get a link and are never called; app users are rung over the voi.ci call stack. No number and no SMS for them.

Rules:

- Whatever identifies the caller to ring is deleted when the call ends or the queue entry expires or is cancelled.
- The rep and the company do not see who it is, unless the caller chooses to say.
- A ring nobody answers gives the same 5 minutes at the head of the queue as a text link, then the place is gone.
- The rep's phone still hosts the media; the caller's app dials out to it.

**Proposal: use the conversation ring-back, not a stored username.** `docs/voici-calls.md` "Who may call a page, and
ringing a caller back" (approved 2026-11-15) already rings a pseudonymous caller through the conversation's mailbox:
the queue would hold only the conversation and ring ids, and never a username. It meets the three rules better than a
username does. Either way `.com` knows which account the ring push reaches, and the caller is told so.

What is built (checked in the code, not run for this): `.com` keeps ring-back channels
(`POST /api/voici/web/ring-back`) and rings one (`POST /api/voici/rings/<ringId>`), pushing to the account's own
devices; the voi.ci page and both phone apps can attach a channel; the Android app can ring as a page owner. An account
with **no server can be rung**: the push goes to the tokens its signed-in devices registered, and no server is read.

What is missing for the helpdesk, so nothing is wired:

- A channel hangs off a personal voi.ci page and its conversation, and only that page's owner key can ring it. A
  company desk page has neither: it needs a channel kind keyed to the queue entry, and a ring signed by the desk key
  the org recorded.
- The desk caller page has no sign-in or app hand-off to attach a channel.
- The app has no screen for a ring from a company's desk, or to answer by dialling that desk.
- iOS has no desk mode, and nothing has been rung on a real phone for this.

### Its own Worker (owner, 2026-12-17)

"we can delegate voi.ci to its own worker, to kind of isolate it from .com". The helpdesk queue, SMS sending, caller
envelopes and desk pages are built in a separate voi.ci Worker with its own D1 and its own secrets; the SMS provider's
key exists only there. It reaches `.com` through a narrow service binding, never `.com`'s database.

Checked against the code (`feat/voici-helpdesk`), the binding needs:

- **Org authority:** verify an admin-signed page or desk action. Today `loadOrg` and the org records are in `.com`'s D1.
- **Desk device records:** is this signing key a live desk of this org. Built on `.com` (`orgDesks.ts`), and the relay's
  eligibility reads them there, so they stay.
- **Ring push:** ring one desk. Push tokens and the FCM and APNs secrets stay on `.com` (today's `buildVoiciRingPusher`
  rings an account's admin devices; ringing one desk is not built).

Today voi.ci is served by the `.com` Worker (the `voi.ci/*` routes in `apps/com/wrangler.toml`, the shared
`flagship-state` D1, `apps/com/src/voici*.ts`). Moving the existing pages, messages and calls over is a separate later
step, with a data migration. Open: whether §6's sealed records live in the new D1 too.

**As built so far** (`feat/voici-helpdesk-queue`, not deployed):

- **Publishing (H4).** `POST /api/orgs/<id>/page` (the index, `flagship/org-page/v1`, one org admin: name, desk inbox
  X-Wing key, hours, proof-of-work bits, the company's country code) and `/page-content` (admin or page
  editor: bio, theme, comments or slideshow, deck). A newer verified version is live at once (the Worker reuses a page
  for 30 s). The content's signer is checked again on every read and the content left out once it no longer verifies.
- **Worker.** `apps/voici-desk`: the public page with a proof of work, the queue, clock in and out, holding, the text
  with its link, the sealed note (`flagship/desk-note/v1`), the call log. It asks `.com` two things (`deskAuthority`):
  is this a live desk phone, and what has this org published.
- **Caller page.** `apps/voici-site/src/deskApi.js` runs the desk views against the Worker. `npx tsx
  apps/voici-desk/dev/local.ts` runs the whole path locally (fake SMS, one pretend phone).

Missing: an editor or any client that signs and publishes; the content signature check in the caller's browser and on
rep phones (they trust `.com`); re-signing content when an editor is removed; scripts and automation rules in the
content; a comment thread on an org page; desk phones receiving the inbox secret; an SMS provider; ring push (a desk
polls); call set-up and media; the built voi.ci site does not include the desk page.

### Setting up the call (as built, 2026-12-17)

The helpdesk call reuses the voi.ci media path (audio, libwebrtc, frames sealed under X-Wing keys, TURN on the
phone) with its own signalling through the queue instead of a call room (`deskCall.ts`, vectors `desk-call`):

1. After joining, the caller's page posts an offer (`offer`, ticket-authorised): SDP, X-Wing key.
2. The rung phone gets it with its poll, and answers with a signed `desk-call-answer/v1` (ciphertext, answer SDP,
   one-time TURN credential). The Worker stores it only if the phone's recorded key signed it.
3. The page reads it from `status`, checks the signature under the desk key `.com` gave, and connects to
   `turns:<desk>.desk.<org>.<apex>:443`. No ICE trickle: the answer carries the phone's candidate.
4. The page inbox key reaches a desk as an admin-signed `desk-inbox-key/v1`
   (`POST /api/orgs/<id>/desks/<desk>/inbox-key`), sealed to that phone.

**Adding a phone (as built).** Settings → Organizations → an org → Rep phones shows a QR (org id and account). The
rep scans it with the app's scanner (or the camera; it is a `/desk-join` link, after which Settings → Start work appears) and types a name; the phone makes its keys and posts a self-signed
`desk-join/v1` (kept an hour, 20 at most). The admin checks the six digits (of both keys) and adds it: one admin's
approval over the desk-device record. The page inbox key is sent only from a phone that holds it (the one that
published the page).

**Ringing (as built).** On shift a foreground service holds the desk's name open, polls every 2 s and rings full
screen like a voi.ci call. The queue also asks `.com` (service binding) to push `{category: "desk-ring"}` with no
content to the token the desk registered (`desk-push/v1`), which restarts the service if the system stopped it.
Android only; no Telecom integration, so a headset or car button cannot answer.

Not built: video, slides and forms on the call, erasing the desk profile when the phone is removed, iOS. Nothing has
run over a real relay, desk certificate, push or phone.

## 5. During the call: script, forms, slides, help

A WebRTC data channel on the same connection, its messages sealed again with a key derived from the call's X-Wing
secret (new label `.../data`). The SDP rules gain exactly one `m=application` section.

- **Deck and script** are data, not HTML: a slide is a title, text, an image and optionally form fields; a script step
  is text plus the slide it goes with. An admin signs each deck version with the org's page key, the caller's
  browser checks the signature, and an agent can only move between approved slides.
- Agent to caller: show slide n; highlight a field; suggest a value. Suggested values are visibly marked and the
  caller can change them.
- Caller to agent: field values, only on the caller's submit, signed with the caller's browser key. A consent box is
  never prefilled.
- "Remote control" means this and nothing more: no control of the caller's device, other tabs or other sites.
- The caller's video-off layout: slide full screen, agent's video as a small tile.
- The agent's form (their own notes during the call) never crosses to the caller.

## 6. Call history and the CRM, without a server

Every record (a call report, a note, a submitted form, a contact edit, a follow-up) is an **operation**: its body
under a fresh content key, that key wrapped to **the org records key (admins only) and the writing rep's X-Wing key**,
the whole signed by the desk device, stored by `.com` as an opaque blob.

- **A rep sees their own history:** the records wrapped to them. **Admins see all**, with the rep and phone on each
  call, from the records and from `.com`'s call log. A missed call that rang nobody appears for admins only.
- **Consequence:** when a caller comes back and another rep answers, that rep sees no history. An admin can hand a
  contact over (re-wrap it to the new rep). A queue setting "try the same rep first" uses only the pseudonymous key.
- Each op has a random id (duplicates ignored), the writer's counter (gaps visible) and a timestamp. Field edits are
  last-writer-wins; notes only append. A rep's phone keeps ops until `.com` accepts them.
- **No lead phone has to be on.** Any admin device builds the whole CRM from the ops, exports it (CSV) and compacts it
  into an encrypted snapshot. A write sent while admins are away simply waits.
- **A rep's new phone** starts empty. An admin enrolls it under the same rep and re-wraps that rep's records to its
  key; one admin must open the app once. Ops the old phone never uploaded are lost.
- **Loss of admins.** The records key is in the org key ring. If every admin and recovery seat is lost, nobody can read
  the records, including us. It is rotated when an admin leaves.
- **Retention.** `.com` keeps ops until a snapshot covers them, then a fixed window; size capped per plan.

## 7. Anonymous callers

Built today: proof of work, a 10-an-hour and 30-a-day budget per page, a per-address limit, blocks. For a desk:

- Page budgets must scale with the plan; today's would cut a helpdesk off before lunch.
- Mobile carriers put many people behind one address, so per-address limits must be generous; measure in Cameroon.
- Opening hours are the company's setting; line length, texts a day and call length are limits we set.
- A block holds a browser key for 30 days; clearing the browser defeats it. A typed phone number is not verified.
- An org may require a signed-in caller, or allow video only after the rep turns it on.

## 8. Cameroon: relay, networks, phones

- **Placement.** Cameroon traffic often leaves the country before coming back, so a local relay is not
  automatically closer. Measure from MTN and Orange mobile data to a French, a Nigerian and a local host before
  choosing. The desk relay joins the mesh there; `.com` stays where it is. Caller and phone both pass through it.
- **Data cost.** Video is capped at 1.2 Mbit/s each way (about 9 MB a minute at the cap; the 300-600 kbit/s default is
  about 2-5 MB). Calls start as audio; video is a tap, with a data warning.
- **Android.** Common cheap phones kill background apps aggressively. Test ringing on the actual models before a sale.
- **iPhone.** Ringing works through PushKit/CallKit; nothing on an iPhone runs a standing service.
- **One phone does a lot** during a video call: camera, script, form, slide controls. v1 screen: video tile on top,
  then tabs Script / Form / Slides.
- French and English from the start (both are already app languages).

## 9. The editor, in the Social tab

The organization's Social tab, shown to admins and page editors, has four parts: **Page**, **Slides**, **Script**,
**Automations**. A form is a kind of slide. Nothing here is HTML or code.

**What the page shows** under its header and Call button is one choice:

- **Comments:** one thread, built from the existing per-post comments (a pinned post with comments on). An admin's
  device accepts each comment, as today.
- **Slideshow:** the visitor flips through it alone; during a call the operator drives it (§5).

**Looking good without design skills:** a handful of slide layouts (cover, picture with text, list, form, closing)
in the three existing themes, with pictures cropped to fit. No free positioning, fonts or colours.

**Reused from today's editor** (`PageEditorScreen.swift`, `PageEditorScreens.kt`, `page-editor.js`):

| Existing piece | Used for |
|---|---|
| Inline edit with pencil and Done, draft, Publish bar | editing a slide or script step in place |
| Photo picking and JPEG handling (no metadata, size caps) | slide images |
| Link list with add, reorder, remove | the slide list, script steps, form fields |
| Themes (Classic, Ink, Sea) | the look of page and slides |
| Call settings and business hours | opening hours |
| Signed, content-addressed pieces with anti-rollback | the deck format |

New: the slide, field, step and rule editors, and the renderer (also the preview).

- **Two records.** The page index (keys, who may call, call settings) is signed by an org admin. The **content**
  (photo, name, bio, links, posts, theme, comments or slideshow, deck, script, rules) is its own signed record with
  its own version number, so editing it never needs the admin's page key and cannot swap the keys callers talk to.

### As built: publishing from Android (2026-12-17)

Social tab, "Company page" (any phone holding an org seat with an admin key). The editor checks what `.com` serves
against the org's chain from the pinned genesis hash before it shows it, signs what changed (the index with an org
admin, the content with an admin or the page editor) and refuses to publish over a version it did not load.
Settings it does not know are kept. The first publish makes the inbox key on that phone and keeps the secret there,
wrapped; **sealing it to the desk phones is not wired**, so desks cannot open notes of a page published this way yet.
No pictures or logo yet. Server handlers accept the phone's requests (`orgPageAndroid.test.ts`).

**The caller's browser still trusts `.com` for signatures.** It knows only `voi.ci/<company>`, so the server that
names the company's org would also serve the chain it is checked against, and it serves the checking code. A check
means something only with (a) the org's genesis hash bound to the name by something `.com` cannot make alone (in the
link the company prints, `voi.ci/acme#g=<hash>`, or an offline-CA-signed name binding or public log), and (b) the
caller page served apart from whoever serves the records. Neither exists.

### Companies build their own pages (owner, 2026-12-16)

Self-service is the normal case: most companies get no sales engineer. Publishing is direct, with no approval step.
The editor must therefore take a new admin from an empty account to a good page on their own: pick a layout and theme,
fill a filled-in example deck, form and script, preview, publish.

### The sales engineer: training visits, added then removed

Our engineer is there to help the product grow. They teach the company to use the app, are given access by an admin in
front of them, and are removed by that admin when the training ends. Later help is the same again: a one-day job, in
person.

- **No new role.** The client admits them as a seat (their own Flagship account) with `service-admin` over one reserved
  reference, `voici.page`, shown in the app as "Page editor". The existing invite, grant and removal apply. One org admin is enough, as for every seat role
  (owner, 2026-12-16).
  A new role name would be refused by verifiers that do not know it. One small addition is needed: the authority check
  (`covers()` in `orgAuthority.ts`) knows servers and apps, so it gains a "page edit" action that this reference
  satisfies, in all the ports that verify.
- **Why not co-admin.** An org admin is given the org's keys, including the one that opens every call record and the
  CRM. A scoped seat is given no org key, so the engineer can edit and publish but cannot read calls or customers.
  Nor can they add reps, change call settings or remove anyone.
- **Temporary by construction.** This grant ends by default at the end of the same day (the apps fix every grant at a
  year today), and the admin removes it with one tap when the training ends. Add and remove both take place on the
  admin's phone with the engineer present.
- **Removal keeps their work, with one step.** Today's verifier (`verifyOrgRecordedApprovals`) rejects anything signed
  by a seat that is revoked or expired, so their published content would stop verifying. The **Remove** action
  therefore has the admin re-sign the current content with their own key in the same tap. Older versions need nothing:
  rolling back re-signs as whoever does it. If a grant expires or the engineer leaves first, the page shows only its
  header and Call button until an admin adopts the content. We do not accept "it was signed before the removal" on
  `.com`'s word.
- **What removal does not undo:** published content stays, anything they saw stays seen, and copies of slides they
  kept stay theirs.

- **Preview** plays the deck as a caller sees it, without a call. **Publish** applies to the next call; a call in
  progress keeps the version it started with. **Roll back** republishes one of the last 10 versions under a new number
  (keeping those versions' pieces is new work). The caller's browser and each rep phone check the content signature
  against the org's current seats.
- **Automations** are a fixed list, "when X, do Y", with at most one condition (a form field equals a value):

| When | Do |
|---|---|
| call answered; slide shown | show a slide or form; open a script step |
| caller submits a form | the same; fill CRM fields; tag; add a follow-up |
| rep picks an outcome; call ends | add a follow-up; tag; send a prepared message |
| call missed; nobody free; outside hours | show the caller a slide; text those who asked when it is their turn |

In-call rules run on the rep's phone. Rules for a call nobody took: `.com` can only show the caller signed slides and
log the miss; anything that writes a sealed record or sends a message happens when a desk phone next opens. No
webhooks, scripts or calls to other services in v1.

## 10. Clocking in

- A phone holds the desk profile beside the person's own accounts. **It is a new kind of profile**: no account key.
  Settings shows **Clock in** on it; clocking in switches the app to the company, clocking out switches back.
- **Calls while clocked in.** Today the app answers for one account at a time: it registers the ring token for the
  active account, keeps earlier registrations, and answers with the active account's keys (read from the code, not
  tested). So a private account's calls cannot be handled during a shift. v1: clock-in withdraws the private account's
  ring token (the request exists, a null token) and clock-out restores it, so private callers get "no answer" meanwhile.
  `.com` cannot do this itself without learning that the two belong to one person.
- **Attendance record.** `flagship/desk-shift/v1|<org>|<rep>|<device>|<in|out>|<counter>|<time>`, signed by the desk
  device; `.com` adds the time it received it, which is what counts. A rep is rung only once `.com` has the clock-in.
- **No clock-out** (app killed, flat battery, no network): the queue clocks the phone out after two missed rings, or at
  a maximum shift length. The entry reads "ended by the system", with the last time the phone was heard from. A
  clock-out made offline is sent later, with both times shown.
- **Admin view:** per rep and day, the shifts, how each ended, calls answered and missed; CSV export. A rep sees their
  own.
- **What it is not.** It shows who was clocked in and which rings they answered, not who was looking at the phone: an
  iPhone cannot report presence from the background. Whether a force-quit iPhone or an app swiped away on a cheap
  Android phone still rings must be tested.

## 11. The Enterprise plan, and paying with cash

**Enterprise** is what an org needs for the call suite (§4). Only the operator grants it, and no price is in code:

- **Grant.** `node scripts/cash-code.mjs grant <orgId> <days>` (0 ends it).
- **Code sold for cash.** `node scripts/cash-code.mjs enterprise <days>` prints a single-use code;
  `enterprise-void <code>` cancels an unused one. The org admin enters it on the org's Plan in the webapp
  (`POST /api/orgs/<id>/enterprise`), which adds its days to whatever is left.
- Kept in `org_enterprise` / `enterprise_codes` (D1 0202), apart from the seat plan: the trial every new org starts
  on, and paying for seats, never grant it. `.com` checks it on every page publish, desk record, inbox-key delivery
  and desk-phone lookup (so the relay, the certificate service and the queue too). Removing a desk phone stays allowed.
- Seats are still paid as before. Cash for those is a **top-up code** worth n vouchers
  (`cash-code.mjs new <vouchers>`, redeemed on the same screen into the org's sealed wallet; D1 0201). Vouchers give no
  anonymity in a direct sale and we should not claim any.
- **Texts are included** (owner, 2026-12-17): no text credits, nothing charged per message.

App store rules on business services paid outside the app: **check before submitting** an app that shows any of this.

For the owner: the Enterprise price and the period a code is sold for; whether it includes the org's seats (today
seats are billed separately); whether a helpdesk rep (a desk phone) is billed (not today).

## 12. For counsel before selling (not legal advice)

- Data protection law in Cameroon (and Nigeria or France if data or a relay is there): who is controller of the CRM,
  what notice and consent a caller needs, data leaving the country.
- Whether a relay in Cameroon needs a telecom licence or registration.
- **No call recording in v1.** It needs consent rules and a place to keep audio; neither exists.
- Recording employees' working hours: notice and retention duties toward reps.
- Terms for operators we supply: they see the client's customer data as that organization's reps.

## 13. Build order (sizes: S, M, L)

| # | Work | Size |
|---|---|---|
| H1 | Run real calls and org seats on real phones (built, proven on neither); a call across two relays | S |
| H2 | Desk devices: enrollment, records, removal, a desk profile in both apps with no account keys | L |
| H3 | Desk names: parser, certificate class, relay eligibility and ledger, several calls at once | M |
| H4 | Org page: org signer, publishing, desk inbox key, anonymous limits for desks | L |
| H5 | Queue object, shifts, round robin, missed and waiting states; agent screen and caller queue states | L |
| H6 | Data channel; deck and script format, editor, signing; slides, highlight, prefill, submit | L |
| H7 | Sealed records, rep history, admin view, hand-over, new-phone re-wrap, export, snapshots | L |
| H8 | Enterprise plan, cash codes and the operator script | M |
| H9 | Relay placement measurements and the second region | M |
| H10 | Content editor in the three Social tabs: layouts, comments or slideshow, form fields, script, preview, roll back, first-run setup from examples | L |
| H13 | Page editor seat (`voici.page`), same-day grant end, adopt-on-remove | S |
| H11 | Automations: the fixed rule set and its editor | M |
| H12 | Clock in and out, private ring token pause, attendance records, admin timesheet | M |

A first sellable slice is H1-H5 with H12 (a shared phone desk with video and timesheets), then H6 with H10, then H7
and H11.

## 14. What cannot work as asked

- An iPhone cannot run a standing service for the lead; the sealed records replace it.
- "Reps see only their own history" means a returning caller is a stranger to a new rep until an admin hands over.
- Removing a rep stops future access; it cannot erase what their phone already showed them.
- A removed engineer's content cannot stay valid on its own: an admin has to re-sign it (§9).
- The editor cannot be only "existing components": themes, images, lists, drafts and publishing are reused, but slide,
  form, script and rule editing do not exist.
- A rep cannot take private calls while clocked in (§10).
- "Who was online when" can only be "who was clocked in, and which rings they answered".

## 15. Open questions for the owner

1. Is it acceptable that a rep's private calls go unanswered during a shift? Assumed yes.
2. Who is the first client, how many reps, and what must their slides and form collect?
