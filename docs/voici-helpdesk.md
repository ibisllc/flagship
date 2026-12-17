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
- **Mesh.** A second relay region needs bare-class forwarding between relays. `relay-mesh.md` designs it;
  `voici-calls.md` still lists a call across two relays as open. Test it before the Cameroon relay.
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
- **Shift.** A rep taps "On shift". Off shift, the phone is never rung.

## 4. The queue

The queue lives in `.com` (one Durable Object per page), not on the lead's phone: an iPhone cannot run a service in
the background, and a queue must work when the lead is asleep.

1. The caller's browser posts the call request (checks as today, plus opening hours and queue length). The sealed
   part is for the **desk inbox key**, held by every enrolled desk phone, because the phone is not chosen yet; `.com`
   serves a request only to the phone it rings.
2. The queue rings **one** available phone: round robin by longest time since its last call. Ring-all is a setting.
3. No answer in about 20 s, or a decline: the next one. A rep who misses two in a row is set off shift.
4. Nobody free: the caller sees their position and an estimated wait, then "Leave a message".
5. The phone's signed answer carries its hostname and TURN credential. The browser accepts it only if the signing key
   is in an admin-signed desk-device record for that page. Then it connects to that name.

`.com` records per call: which desk device was rung and answered, when, for how long, and the caller's pseudonymous
key. A dropped call is not transferred (no transfer in v1).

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
- Queue length, maximum wait, maximum call length and opening hours are per-page settings.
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

## 9. Paying with cash

1. The owner (or a reseller) takes cash and issues a one-time **top-up code** for n vouchers from an admin screen.
2. The org admin enters the code; the app blinds its tokens and `.com` signs them, so spends stay unlinkable.
3. The org wallet spends vouchers on seats each month (built: `orgPlan.ts`, the sealed org wallet).

New work: step 1 and the redemption half of step 2 (no cash rail exists today). We will know which org redeemed a
code (we sold it to them); vouchers give no anonymity in a direct sale and we should not claim any.
App store rules on business services paid outside the app: **check before submitting** an app that shows any of this.

## 10. For counsel before selling (not legal advice)

- Data protection law in Cameroon (and Nigeria or France if data or a relay is there): who is controller of the CRM,
  what notice and consent a caller needs, data leaving the country.
- Whether a relay in Cameroon needs a telecom licence or registration.
- **No call recording in v1.** It needs consent rules and a place to keep audio; neither exists.
- Terms for operators we supply: they see the client's customer data as that organization's reps.

## 11. Build order (sizes: S, M, L)

| # | Work | Size |
|---|---|---|
| H1 | Run real calls and org seats on real phones (built, proven on neither); a call across two relays | S |
| H2 | Desk devices: enrollment, records, removal, a desk profile in both apps with no account keys | L |
| H3 | Desk names: parser, certificate class, relay eligibility and ledger, several calls at once | M |
| H4 | Org page: org signer, publishing, desk inbox key, anonymous limits for desks | L |
| H5 | Queue object, shifts, round robin, missed and waiting states; agent screen and caller queue states | L |
| H6 | Data channel; deck and script format, editor, signing; slides, highlight, prefill, submit | L |
| H7 | Sealed records, rep history, admin view, hand-over, new-phone re-wrap, export, snapshots | L |
| H8 | Cash top-up codes and the admin screen; billing per rep | M |
| H9 | Relay placement measurements and the second region | M |

A first sellable slice is H1-H5 (a shared phone desk with video), then H6, then H7.

## 12. What cannot work as asked

- An iPhone cannot run a standing service for the lead; the sealed records replace it.
- "Reps see only their own history" means a returning caller is a stranger to a new rep until an admin hands over.
- Removing a rep stops future access; it cannot erase what their phone already showed them.

## 13. Open questions for the owner

1. May reps have no personal Flagship account at all (a desk phone joins by scanning an admin's code)? Assumed yes.
2. Who is the first client, how many reps, and what must their slides and form collect?
