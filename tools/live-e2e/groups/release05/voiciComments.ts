// voi.ci comments and reposts on the live gym (docs/voici-and-messages.md §15). Two throwaway REAL accounts (no box):
// the owner O publishes a page with a post that takes comments, one that doesn't and a quote of the first; the visitor
// V comments from a "browser" that is packages/flagship-web itself (a non-extractable WebCrypto P-256 key, the real
// buildVoiciComment / sendVoiciComment / fetchVoiciComments / buildCommentReport / buildCommentFollow) behind a fetch
// that enforces CORS with Origin https://gym.voi.ci. O's device is done here with the protocol package, as the apps do:
// it takes the pending list, checks each comment itself and signs accepts (ownerAnswers, unit-tested offline).
//
// Covered: a comment waits pending and no reader sees it; O's device accepts it and a follower (an anonymous reader,
// and V's push follow taken by .com) sees it verified under the page's key; a closed post refuses; the owner comments
// as the page; "quoted by" and the page's meta; a signed report reaches the operator's queue; the owner deletes a
// comment, then blocks V (V's next comment is answered pending, never reaches O's device, never shows); the operator
// takes down a comment and a post (the stream closes, the meta lists the post, a publish that still holds it is
// refused) and restores the post.
//
// Gym prerequisites, each a SKIP with its reason: VOICI_COMMENTS=on in the gym Worker (else every comment route is
// 404 comments-off); the voici group's own (VOICI_ENABLED, a gym abuse key, the visitor backdate);
// FLAGSHIP_ADMIN_SECRET for the report queue and takedowns.
//
// Leaves behind: two throwaway real accounts (O's page taken down).
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { resolve as resolvePath } from "node:path";
import { promisify } from "node:util";
import { bytesToHex } from "@noble/hashes/utils";
import {
  checkVoiciComment,
  deriveMessagesPseudonymKey,
  deriveMessagesSecret,
  deriveMessagesThreadKey,
  deriveVoiciInboxKey,
  deriveVoiciOwnerSignKey,
  signMessagesKeyAttestationRequest,
  signVoiciBlock,
  signVoiciCommentAccept,
  signVoiciCommentDelete,
  signVoiciOwnerComment,
  signVoiciPieceUpload,
  signVoiciThreadStatement,
  signWebDelegation,
  verifyVoiciStreamItem,
  type MessagesKeyAttestation,
  type VoiciCommentAccept,
  type VoiciPageState,
  type VoiciPost,
  type VoiciStreamComment,
  type WebDelegation,
} from "@flagship/protocol";
import { createRealAccount, REAL_PRIMARY_DEVICE_ID, type Account } from "../../lib/fleet.js";
import { accountReadHeaders } from "../../readToken.js";
import { ADMIN, CONTROL, SkipError, adminHeaders, assert, http, postJson, short, tryHttp, type Resp } from "../../lib/harness.js";
import { GYM_K_PUB } from "../../lib/gymAbuseKey.js";
import { buildIndex, corsFetch, deviceHeaders, newPost, VOICI_ORIGIN } from "../release03/voici.js";
import type { Group } from "../types.js";

const run = promisify(execFile);
const REPO = resolvePath(import.meta.dirname, "../../../..");
const API = `https://${CONTROL}`;
const DAY = 86_400_000;

// ── pure helpers (unit-tested in tools/live-e2e/tests/voiciComments.test.ts) ─────────────────────────────────────

export interface PendingItem {
  postId: string;
  envelope: unknown;
}

/**
 * What an owner device answers to the pending list (§15.2 "Acceptance"): every comment the page's rules let in (the
 * post is on the page with comments on, the author isn't blocked, the comment checks at its own sentAt) gets an
 * accept signed by the page's owner key; the rest are to be deleted. No approval queue.
 */
export function ownerAnswers(
  items: readonly PendingItem[],
  o: { pageId: string; posts: ReadonlyMap<string, VoiciPost>; origin: string; caKeys: readonly string[]; blocked: ReadonlySet<string>; ownerSignSeed: Uint8Array; now: number },
): { accepts: { accept: VoiciCommentAccept; signature: string }[]; refused: { postId: string; msgId: string }[] } {
  const accepts: { accept: VoiciCommentAccept; signature: string }[] = [];
  const refused: { postId: string; msgId: string }[] = [];
  for (const it of items) {
    const env = it.envelope as { sentAt?: unknown; msgId?: unknown } | null;
    const sentAt = typeof env?.sentAt === "number" ? env.sentAt : null;
    const open = o.posts.get(it.postId)?.comments === 1;
    const v = open && sentAt !== null ? checkVoiciComment(it.envelope, { pageId: o.pageId, postId: it.postId, origin: o.origin, caKeys: o.caKeys, now: sentAt, blocked: o.blocked }) : null;
    if (v?.ok) accepts.push(signVoiciCommentAccept(v.envelope, it.postId, o.now, o.ownerSignSeed));
    else if (typeof env?.msgId === "string") refused.push({ postId: it.postId, msgId: env.msgId });
  }
  return { accepts, refused };
}

/** The rows a reader shows from a stream answer: only items that verify under the page's current owner key. */
export function readRows(items: unknown, want: { pageId: string; postId: string; ownerSignPub: string }): VoiciStreamComment[] {
  return (Array.isArray(items) ? items : []).map((it) => verifyVoiciStreamItem(it, want)).filter((x): x is VoiciStreamComment => x !== null);
}

// ── the group ────────────────────────────────────────────────────────────────────────────────────────────────────

export const voiciComments: Group = {
  name: "voici-comments",
  title:
    "voi.ci comments: pending until the owner's device accepts, a follower sees it verified, a closed post refuses, the owner comments as the page, quoted by, a report in the operator's queue, delete, block (no oracle), comment and post takedowns",
  needs: [],
  phase: 10.8,
  parallel: false,
  async run({ rec }) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const W: any = await import(new URL("../../../../packages/flagship-web/src/index.js", import.meta.url).href);

    const on = await rec.check("the gym .com has voi.ci comments on (VOICI_COMMENTS) and voi.ci CORS (VOICI_ENABLED)", async () => {
      const r = await tryHttp(`${API}/api/voici/comments/${"0".repeat(32)}/${"0".repeat(32)}`, { headers: { origin: VOICI_ORIGIN } });
      if (r.json?.code === "comments-off") throw new SkipError(`comments are off on ${CONTROL} (VOICI_COMMENTS isn't "on" in the gym Worker)`);
      if (r.headers.get("access-control-allow-origin") !== VOICI_ORIGIN) throw new SkipError(`no voi.ci CORS on ${CONTROL}: VOICI_ENABLED is off there`);
      assert(r.status === 404 && r.json?.code === "not-found", `an unknown page's stream: ${r.status} ${short(r.text)}`);
      return "comments on; an unknown page's stream is 404 not-found";
    });
    if (!on) return;

    let O: Account;
    let V: Account;
    const made = await rec.check("setup: two throwaway real accounts, the owner O and the visitor V", async () => {
      O = await createRealAccount();
      V = await createRealAccount();
      return `O ${O.username}, V ${V.username}`;
    });
    if (!made) return;
    const owner = O!;
    const visitorAcct = V!;
    const user = owner.username;
    const pageId = randomBytes(16).toString("hex");
    const umk = { seed: owner.keys.umk };
    const inbox = deriveVoiciInboxKey(umk, pageId, 1);
    const ownerSign = deriveVoiciOwnerSignKey(umk, pageId, 1);
    const ownerSignPub = bytesToHex(ownerSign.publicKey);
    const browserFetch = corsFetch(VOICI_ORIGIN, (url, init) => fetch(url, { method: init.method, headers: init.headers, ...(init.body !== undefined ? { body: init.body } : {}), redirect: "manual" }));
    const want = (postId: string) => ({ pageId, postId, ownerSignPub });

    const open: VoiciPost = { ...newPost("Comments are open on this one."), comments: 1 };
    const closed = newPost("No comments on this one.");
    let state: VoiciPageState = {
      profile: { v: 1, displayName: "Gym Comments", bio: "A throwaway page of the live gym.", avatar: null, theme: "sea", links: [] },
      acceptsMessages: 1,
      chunks: [[open, closed]],
      issuedAt: 0,
    };
    let seq = 0;
    const publish = async (next: VoiciPageState): Promise<Resp> => {
      const issuedAt = Date.now();
      const b = buildIndex({ username: user, pageId, seq: seq + 1, issuedAt, state: next, inboxPub: bytesToHex(inbox.publicKey), ownerSignPub, signerSeed: owner.keys.adminRoot.privateKey });
      for (const [sha, bytes] of b.pieces) {
        const signature = signVoiciPieceUpload({ username: user, pageId, sha256: sha, size: bytes.length, issuedAt }, owner.keys.adminRoot.privateKey);
        const r = await http(`${API}/api/voici/pages/${user}/pieces`, {
          method: "POST",
          headers: {
            "content-type": "application/octet-stream",
            "x-flagship-page-id": pageId,
            "x-flagship-issued-at": String(issuedAt),
            "x-flagship-signature": signature,
            "x-flagship-sha256": sha,
            "x-flagship-size": String(bytes.length),
          },
          body: bytes,
          idempotent: true,
        });
        assert(r.status === 200, `piece ${sha.slice(0, 8)} ${r.status}: ${short(r.text)}`);
      }
      const p = await postJson(`${API}/api/voici/pages/${user}/publish`, { index: b.index });
      if (p.status === 200) {
        seq += 1;
        state = { ...next, issuedAt };
      }
      return p;
    };
    const posts = () => new Map(state.chunks.flat().map((p) => [p.id, p] as const));
    const stream = (postId: string) => W.fetchVoiciComments({ apiBase: API, pageId, postId, ownerSignPub, fetch: browserFetch });
    /** O's device: one pass over the pending list, as acceptPendingComments in the apps. */
    const ownerDevice = async (blocked: ReadonlySet<string> = new Set()) => {
      // The gym CA's key, as the voici group's simulated phone trusts it (the apps read it from their pinned mandate).
      const caKeys = (process.env.GYM_VOICI_CA_KEYS ?? GYM_K_PUB).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      const headers = await accountReadHeaders(CONTROL, user, owner.keys.irk);
      const p = await http(`${API}/api/voici/pages/${user}/comments/pending?since=`, { headers });
      assert(p.status === 200 && Array.isArray(p.json?.items), `pending ${p.status}: ${short(p.text)}`);
      const a = ownerAnswers(p.json.items as PendingItem[], { pageId, posts: posts(), origin: VOICI_ORIGIN, caKeys, blocked, ownerSignSeed: ownerSign.seed, now: Date.now() });
      if (a.accepts.length) {
        const r = await postJson(`${API}/api/voici/pages/${user}/comments/accept`, { items: a.accepts });
        assert(r.status === 200, `accept ${r.status}: ${short(r.text)}`);
      }
      for (const x of a.refused) await deleteComment(x.postId, x.msgId);
      return { pending: (p.json.items as unknown[]).length, accepted: a.accepts.length, refused: a.refused.length };
    };
    const deleteComment = async (postId: string, msgId: string) => {
      const del = { pageId, postId, msgId, issuedAt: Date.now() };
      const r = await postJson(`${API}/api/voici/pages/${user}/comments/delete`, { del, signature: signVoiciCommentDelete(del, ownerSign.seed) });
      assert(r.status === 200, `delete ${r.status}: ${short(r.text)}`);
    };

    try {
      const published = await rec.check("O publishes a page with a post that takes comments and one that doesn't; .com keeps which is which", async () => {
        const p = await publish(state);
        assert(p.status === 200, `publish ${p.status}: ${short(p.text)}`);
        const s = await stream(open.id);
        assert(s.ok && s.open === true && s.items.length === 0, `the open post's stream: ${short(s)}`);
        const c = await stream(closed.id);
        assert(c.ok && c.open === false, `the closed post's stream: ${short(c)}`);
        return `seq ${seq}; open post open, closed post closed`;
      });
      if (!published) return;

      // ── the visitor ───────────────────────────────────────────────────────────────────────────────────────────
      const vSecret = deriveMessagesSecret({ seed: visitorAcct.keys.umk });
      const pseud = deriveMessagesPseudonymKey(vSecret, pageId);
      const thread = deriveMessagesThreadKey(vSecret, pageId);
      const pPub = bytesToHex(pseud.publicKey);
      const attest = (): Promise<Resp> => {
        const path = `/api/accounts/${visitorAcct.username}/messages-attestation`;
        const request = { username: visitorAcct.username, pseudonymPub: pPub, renewOfHash: "", deviceCheckRef: "none" as const, issuedAt: Date.now() };
        return http(`${API}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", ...deviceHeaders(visitorAcct.username, REAL_PRIMARY_DEVICE_ID, visitorAcct.keys.primaryDevice, "POST", path) },
          body: JSON.stringify({ request, signature: signMessagesKeyAttestationRequest(request, visitorAcct.keys.primaryDevice.privateKey) }),
        });
      };
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      let session: any = null;
      const signedIn = await rec.check("V's app signs a browser in to O's page: an attestation from the gym CA (backdated unattested tier), a delegation to a fresh browser key, a thread statement", async () => {
        let r = await attest();
        if (r.status === 503 && r.json?.code === "no-abuse-key") throw new SkipError("the gym .com has no abuse key (see the voici group's attestation check)");
        if (r.status === 403 && r.json?.code === "unattested-too-new") {
          if (process.env.GYM_VOICI_BACKDATE === "0") throw new SkipError("GYM_VOICI_BACKDATE=0");
          assert(/^[a-z0-9-]+$/.test(visitorAcct.username), "bad username");
          await run("npx", ["wrangler", "d1", "execute", "flagship-state-gym", "--config", "wrangler.gym.toml", "--remote", "--command", `UPDATE usernames SET claimed_at = ${Date.now() - 8 * DAY} WHERE username = '${visitorAcct.username}'`], {
            cwd: resolvePath(REPO, "apps/com"),
            timeout: 120_000,
          }).catch((e) => {
            throw new SkipError(`backdating the throwaway visitor in the gym D1 failed: ${short(String(e), 300)}`);
          });
          r = await attest();
        }
        if (r.status === 429) throw new SkipError(`the unattested enrollment budget is spent for today (retry in ${r.json?.retryAfterSec} s)`);
        assert(r.status === 200 && r.json?.attestation, `attestation ${r.status}: ${short(r.text)}`);
        const attestation = r.json.attestation as MessagesKeyAttestation;
        const b = await W.createBrowserKey();
        const now = Date.now();
        const delegation: WebDelegation = {
          scope: "voici-messages",
          origin: VOICI_ORIGIN,
          audience: pageId,
          principalPub: pPub,
          delegateAlg: "p256",
          delegatePub: b.delegatePub,
          issuedAt: now - 5 * 60_000,
          expiresAt: Math.min(attestation.expiresAt, now + 29 * DAY),
          nonce: randomBytes(16).toString("hex"),
        };
        const threadStmt = { pageId, pseudonymPub: pPub, threadPub: bytesToHex(thread.publicKey), issuedAt: now - 5 * 60_000 };
        session = {
          v: 1,
          pageId,
          username: user,
          origin: VOICI_ORIGIN,
          privateKey: b.privateKey,
          delegatePub: b.delegatePub,
          pseudonymPub: pPub,
          attestation,
          delegation,
          delegationSig: signWebDelegation(delegation, pseud.seed),
          threadStmt,
          threadSig: signVoiciThreadStatement(threadStmt, pseud.seed),
          threadSeed: bytesToHex(thread.seed),
          savedAt: now,
        };
        return `pseudonym ${pPub.slice(0, 8)}…, browser key ${b.delegatePub.slice(0, 8)}…`;
      });
      if (!signedIn) return;
      const comment = async (postId: string, text: string) => {
        const env = await W.buildVoiciComment(session, { postId, text });
        return { env, r: await W.sendVoiciComment(env, postId, { apiBase: API, fetch: browserFetch }) };
      };

      let first: { env: { msgId: string } } | null = null;
      await rec.check("V comments: .com holds it pending and no reader sees it; a comment on the closed post is refused comments-off", async () => {
        const c = await comment(open.id, "Nice post! A comment from the live gym.");
        assert(c.r.ok && c.r.status === "pending", `send: ${short(c.r)}`);
        first = c;
        const s = await stream(open.id);
        assert(s.ok && s.items.length === 0, `a reader sees ${s.items?.length} comments before the owner accepted`);
        const shut = await comment(closed.id, "Hello?");
        assert(!shut.r.ok && shut.r.code === "comments-off", `closed post: ${short(shut.r)}`);
        return "pending, unseen; closed post comments-off";
      });

      await rec.check("V follows the post's comments: .com takes the B-signed follow with a Web Push subscription", async () => {
        const subscription = { endpoint: `https://fcm.googleapis.com/fcm/send/gym-${randomBytes(8).toString("hex")}`, keys: { p256dh: "B".repeat(87), auth: "A".repeat(22) } };
        const body = await W.buildCommentFollow(session, { postId: open.id, op: "on", subscription });
        const r = await browserFetch(`${API}/api/voici/comments/follow`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
        const j = (await r.json().catch(() => null)) as { follow?: string; code?: string } | null;
        if (r.status === 503 && j?.code === "unavailable") throw new SkipError("the gym .com has no Web Push sender (VAPID keys)");
        assert(r.status === 200 && j?.follow === "on", `follow ${r.status}: ${short(j)}`);
        return "follow on";
      });

      await rec.check("O's device takes the pending list, checks the comment itself at its sentAt and signs an accept; a follower then sees it, verified under the page's key", async () => {
        const d = await ownerDevice();
        assert(d.accepted === 1 && d.refused === 0, `owner device: ${short(d)}`);
        const s = await stream(open.id);
        assert(s.ok && s.items.length === 1 && s.items[0].owner === false && s.items[0].from === pPub, `the follower's read: ${short(s)}`);
        const raw = await http(`${API}/api/voici/comments/${pageId}/${open.id}?since=`);
        assert(readRows(raw.json?.items, want(open.id)).length === 1, "the raw stream doesn't verify here");
        return `accepted ${d.accepted} of ${d.pending}; the follower reads it as ${short(s.items[0].text, 40)}`;
      });

      await rec.check("the owner comments as the page: stored accepted at once, read back as the owner's", async () => {
        const c = { pageId, postId: open.id, msgId: randomBytes(16).toString("hex"), text: "Thanks for reading!", sentAt: Date.now() };
        const r = await postJson(`${API}/api/voici/pages/${user}/comments/owner`, { owner: c, signature: signVoiciOwnerComment(c, ownerSign.seed) });
        assert(r.status === 200 && r.json?.status === "accepted", `owner comment ${r.status}: ${short(r.text)}`);
        const forged = { ...c, msgId: randomBytes(16).toString("hex") };
        const f = await postJson(`${API}/api/voici/pages/${user}/comments/owner`, { owner: forged, signature: signVoiciOwnerComment(forged, pseud.seed) });
        assert(f.status === 403, `an owner comment signed by another key: ${f.status}`);
        const s = await stream(open.id);
        const mine = s.items.find((x: VoiciStreamComment) => x.msgId === c.msgId);
        assert(mine?.owner === true && mine.from === ownerSignPub, `the owner's comment reads ${short(mine)}`);
        return `${s.items.length} comments, the last the owner's`;
      });

      await rec.check("a quote of the open post counts in 'quoted by' (the stream and the page's meta)", async () => {
        const q: VoiciPost = { ...newPost("Quoting my own post."), quote: { u: user, pageId, postId: open.id, chunk: 0, sha256: "00".repeat(32) } };
        const p = await publish({ ...state, chunks: [[...state.chunks[0]!, q]] });
        assert(p.status === 200, `publish with a quote ${p.status}: ${short(p.text)}`);
        const s = await stream(open.id);
        assert(s.ok && s.quotedBy === 1, `quotedBy ${s.quotedBy}`);
        const m = await W.fetchVoiciPageMeta({ apiBase: API, username: user, fetch: browserFetch });
        assert(m.quotedBy.get(open.id) === 1 && m.refNames.get(pageId) === user, `meta quotedBy ${[...m.quotedBy]} refNames ${[...m.refNames]}`);
        return "quoted by 1; the meta names the page as it is now";
      });

      await rec.check("a report: a signed-in reader (V's browser) reports V's comment; the operator's queue lists it, signed and open", async () => {
        const msgId = first!.env.msgId;
        const body = await W.buildCommentReport({ pageId, postId: open.id, msgId, reason: "spam", note: "Live gym test report.", session });
        const r = await W.postPageReport(body, { apiBase: API, fetch: browserFetch });
        assert(r.ok, `report: ${short(r)}`);
        if (!ADMIN) throw new SkipError("FLAGSHIP_ADMIN_SECRET unset: the operator's queue can't be read");
        const q = await http(`${API}/api/admin/voici/reports`, { headers: adminHeaders() });
        const hit = (q.json?.reports as Array<Record<string, unknown>> | undefined)?.find((x) => x.kind === "comment" && x.msgId === msgId);
        assert(hit && hit.signed === true, `the queue: ${short(q.text, 300)}`);
        return `report ${String(hit.id).slice(0, 8)}… signed, open`;
      });

      await rec.check("the owner deletes V's comment: no reader sees it again", async () => {
        await deleteComment(open.id, first!.env.msgId);
        const s = await stream(open.id);
        assert(s.ok && !s.items.some((x: VoiciStreamComment) => x.msgId === first!.env.msgId), `still served: ${short(s)}`);
        return `${s.items.length} left`;
      });

      await rec.check("the owner blocks V: V's next comment is answered pending (no oracle), never reaches O's device and never shows; unblock lets the next one in", async () => {
        const block = (op: "block" | "unblock") => {
          const b = { pageId, pseudonymPub: pPub, op, issuedAt: Date.now() };
          return postJson(`${API}/api/voici/pages/${user}/block`, { block: b, signature: signVoiciBlock(b, ownerSign.seed) });
        };
        assert((await block("block")).status === 200, "block refused");
        const c = await comment(open.id, "Am I blocked?");
        assert(c.r.ok && c.r.status === "pending", `a blocked comment's answer: ${short(c.r)}`);
        const d = await ownerDevice(new Set([pPub]));
        assert(d.pending === 0, `${d.pending} comments reached O's device after the block`);
        assert((await block("unblock")).status === 200, "unblock refused");
        const again = await comment(open.id, "Back again.");
        assert(again.r.ok, `after unblock: ${short(again.r)}`);
        const d2 = await ownerDevice();
        assert(d2.accepted === 1, `after unblock: ${short(d2)}`);
        return "blocked: answered pending, nothing stored; unblocked: accepted";
      });

      await rec.check("takedowns: a comment leaves the stream; a post's stream closes, the meta lists it, a publish that holds it is refused; restore brings it back", async () => {
        if (!ADMIN) throw new SkipError("FLAGSHIP_ADMIN_SECRET unset");
        const before = await stream(open.id);
        const victim = before.items[before.items.length - 1] as VoiciStreamComment;
        const t = await postJson(`${API}/api/admin/voici/takedown-comment`, { pageId, msgId: victim.msgId, reason: "spam" }, adminHeaders());
        assert(t.status === 200, `takedown-comment ${t.status}: ${short(t.text)}`);
        const s = await stream(open.id);
        assert(!s.items.some((x: VoiciStreamComment) => x.msgId === victim.msgId), "the taken-down comment is still served");
        const tp = await postJson(`${API}/api/admin/voici/takedown-post`, { username: user, postId: open.id, reason: "illegal" }, adminHeaders());
        assert(tp.status === 200, `takedown-post ${tp.status}: ${short(tp.text)}`);
        const gone = await stream(open.id);
        assert(gone.ok && gone.removed === true && gone.items.length === 0, `the taken-down post's stream: ${short(gone)}`);
        const m = await W.fetchVoiciPageMeta({ apiBase: API, username: user, fetch: browserFetch });
        assert(m.removedPosts.has(open.id), "the meta doesn't list the post");
        const p = await publish(state);
        assert(p.status === 403 && p.json?.code === "post-taken-down" && p.json?.postId === open.id, `refusal ${short(p.text)}`);
        const back = await postJson(`${API}/api/admin/voici/restore-post`, { username: user, postId: open.id }, adminHeaders());
        assert(back.status === 200, `restore-post ${back.status}`);
        return `comment gone; post removed (publish refused ${p.status}); restored`;
      });
    } finally {
      if (ADMIN) await postJson(`${API}/api/admin/voici/takedown`, { username: user, reason: "spam" }, adminHeaders()).catch(() => undefined);
    }
  },
};
