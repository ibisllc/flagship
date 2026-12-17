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
- Optionally we supply human operators (they are ordinary seats of the client's organization).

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

## 2. The one big change: media goes through a TURN server on our relay

Today's path cannot serve a team. The caller connects to a name that belongs to one account, with that account's
certificate. For an agent that would show their personal account name, or need a certificate per agent phone
(Let's Encrypt limits certificates per registered domain, and `flagship.services` is shared by everyone).

**Proposal:** for org pages only, run a standard TURN server (coturn) next to the relay. The caller's browser and the
agent's phone are both ordinary WebRTC peers that reach it with short-lived credentials `.com` mints.

- Privacy is unchanged in kind: every frame is already sealed under X-Wing keys that only the two ends hold. The
  relay sees addresses, timing and size, as it does today. Neither side learns the other's IP address (relay only).
- No bare name, no per-phone certificate, no claim or pre-emption, several calls at once with no extra work.
- A desk computer could answer later (a browser can be a TURN client; it cannot be a TURN server).
- Cost: it revises the 2026-11-08 decision "nothing else carries media: no third-party TURN, no box" (it is our own
  server, not a third party's). **Owner to confirm.** Personal pages keep the phone path.

## 3. Organization, page, agents

- **Page.** `voi.ci/<orgname>`. The page index gains an org signer: signed by an org admin's seat admin key. The page
  inbox key (X-Wing) is a new secret in the org key ring, sealed to desk seats.
- **Desk roster.** A record signed by an org admin: for each agent, the seat member key, the name the caller sees
  (chosen by the org, not the account name), and the queues. The caller's browser accepts an answer only from a key
  in the roster. Removing an agent is a new roster version plus the existing seat revocation and key-ring rotation.
- **Role.** "Agent" is a member seat listed in the roster; a "lead" also holds the CRM key and may edit script,
  deck and routing. No phone needs to be an org admin just to answer.
- **Shift.** An agent taps "On shift". Off shift, the phone is never rung.

## 4. The queue

The queue lives in `.com` (one Durable Object per page), not on the lead's phone: an iPhone cannot run a service in
the background, and a queue must work when the lead is asleep.

1. The caller's browser posts the call request (checks as today, plus opening hours and queue length).
2. The queue rings **one** available agent: round robin by longest time since their last call. Ring-all is a setting.
3. No answer in about 20 s, or a decline: the next one. An agent who misses two in a row is set off shift.
4. Nobody free: the caller sees their position and an estimated wait, then "Leave a message".
5. The winner's signed answer names their seat key; `.com` issues the TURN credentials for that call only.

`.com` knows: which seat (an opaque id) was rung and answered, when and for how long, and queue lengths. It never
sees names from the CRM, form contents or media. A dropped call is not transferred in v1 (no transfer at all yet).

## 5. During the call: script, forms, slides, help

A WebRTC data channel on the same connection, its messages sealed again with a key derived from the call's X-Wing
secret (new label `.../data`). The SDP rules gain exactly one `m=application` section.

- **Deck and script** are data, not HTML: a slide is a title, text, an image and optionally form fields; a script step
  is text plus the slide it goes with. An admin or lead signs each deck version with the org's page key, the caller's
  browser checks the signature, and an agent can only move between approved slides.
- Agent to caller: show slide n; highlight a field; suggest a value. Suggested values are visibly marked and the
  caller can change them.
- Caller to agent: field values, only on the caller's submit, signed with the caller's browser key. A consent box is
  never prefilled.
- "Remote control" means this and nothing more: no control of the caller's device, other tabs or other sites.
- The caller's video-off layout: slide full screen, agent's video as a small tile.
- The agent's form (their own notes during the call) never crosses to the caller.

## 6. The CRM, without a server

Every change is an **operation** in a sealed envelope, stored by `.com` as an opaque blob (the same store-and-forward
idea as the voi.ci mailbox): contact created or edited, call note, form submission, follow-up task.

- Sealed to the org's **CRM key** (key ring, X-Wing) and signed by the writing seat's member key.
- Each op has a random id (duplicates are ignored), the writer's own counter (gaps are visible) and a timestamp.
  Field edits are last-writer-wins per field; notes only append.
- The agent's phone queues ops on the device until `.com` accepts them, so a bad network loses nothing.
- **Any device holding the CRM key builds the same CRM from the ops.** The lead's phone is simply the one that keeps
  the full history, exports it (CSV) and compacts it into an encrypted snapshot. Nothing waits for the lead to be on.
- A returning caller's history must show while ringing, so desk seats get read access by default (a setting can
  restrict history to leads). The caller is matched by their browser key or the phone number typed in a form.
- **Loss.** Require at least two leads. If every holder of the CRM key is lost, the data cannot be read by anyone,
  including us; the org's recovery seats restore access through the existing ceremony.
- **Retention.** `.com` keeps ops until a lead's snapshot covers them, then a fixed window; size is capped per plan.

## 7. Cameroon: relay, networks, phones

- **Placement.** Cameroon traffic often leaves the country before coming back, so a local server is not
  automatically closer. Measure from MTN and Orange mobile data to a French, a Nigerian and a local host before
  choosing. The TURN server alone can sit there; `.com` and the existing relay stay where they are.
- **Data cost.** Video is capped at 1.2 Mbit/s each way (about 9 MB a minute at the cap; the 300-600 kbit/s default is
  about 2-5 MB). Calls start as audio; video is a tap, with a data warning.
- **Android.** Common cheap phones kill background apps aggressively. Test ringing on the actual models before a sale.
- **iPhone.** Ringing works through PushKit/CallKit; nothing on an iPhone runs a standing service.
- **One phone does a lot** during a video call: camera, script, form, slide controls. v1 screen: video tile on top,
  then tabs Script / Form / Slides.
- French and English from the start (both are already app languages).

## 8. Paying with cash

1. The owner (or a reseller) takes cash and issues a one-time **top-up code** for n vouchers from an admin screen.
2. The org admin enters the code; the app blinds its tokens and `.com` signs them, so spends stay unlinkable.
3. The org wallet spends vouchers on seats each month (built: `orgPlan.ts`, the sealed org wallet).

New work: step 1 and the redemption half of step 2 (no cash rail exists today). We will know which org redeemed a
code (we sold it to them); vouchers give no anonymity in a direct sale and we should not claim any.
App store rules on business services paid outside the app: **check before submitting** an app that shows any of this.

## 9. For counsel before selling (not legal advice)

- Data protection law in Cameroon (and Nigeria or France if data or a relay is there): who is controller of the CRM,
  what notice and consent a caller needs, data leaving the country.
- Whether a relay or TURN server in Cameroon needs a telecom licence or registration.
- **No call recording in v1.** It needs consent rules and a place to keep audio; neither exists.
- Terms for operators we supply: they see the client's customer data as that organization's seats.

## 10. Build order (sizes: S, M, L)

| # | Work | Size |
|---|---|---|
| H1 | Run real calls and org seats on real phones (both are built, neither is proven there) | S |
| H2 | TURN server: deploy, short-lived credentials, path in the browser and both apps | M |
| H3 | Org page: org signer, publishing, inbox key in the key ring, desk roster | L |
| H4 | Queue object, shifts, round robin, missed and waiting states, ringing seats | L |
| H5 | Agent screen on iOS and Android; caller page queue states | M |
| H6 | Data channel; deck and script format, editor, signing; slides, highlight, prefill, submit | L |
| H7 | CRM ops, mailbox, merge, contact view, export, snapshots | L |
| H8 | Cash top-up codes and the admin screen | S |
| H9 | Relay placement measurements and the second region | M |

A first sellable slice is H1-H5 (a shared phone desk with video), then H6, then H7.

## 11. Open questions for the owner

1. Confirm §2: a TURN server of ours carries org-page calls.
2. Must callers have no account? (Recommended: yes for org pages, with the proof-of-work check.)
3. May every agent see a caller's history, or only leads?
4. Who is the first client, how many agents, and what must their slides and form collect?
