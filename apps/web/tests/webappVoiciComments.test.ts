// The owner's side of voi.ci comments in the webapp (lib/voiciCommentsOwner.js; docs/voici-and-messages.md §15): the
// browser accepts a waiting comment the page's rules let in (signed with the page's owner key, as the vectors') and
// deletes one they don't; the repost link parses to the post a repost or quote becomes; the composer's switch is
// sticky.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as P from "../public/webapp/lib/voiciProtocol.js";
import { acceptPendingComments, allowCommentsChoice, loadPageMeta, loadPostComments, parseRepostLink, postOwnerComment, rememberAllowComments, repostPost } from "../public/webapp/lib/voiciCommentsOwner.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "packages", "protocol", "test-vectors", "voici-comments", "vectors.json"), "utf8"));
const session = { username: "alice", umk: new Uint8Array(32).fill(0x11) };
const page = (comments: boolean) => ({
  index: { pageId: V.keys.pageId, inboxEpoch: 1, ownerSignPub: V.keys.ownerSignPub },
  chunks: [[{ id: V.keys.postId, createdAt: 1, editedAt: null, text: "Hi", links: [], ...(comments ? { comments: 1 } : {}) }]],
});
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

function world() {
  const posted: { url: string; body: any }[] = [];
  const deps = {
    session,
    apex: "https://flagshipserver.com",
    now: () => V.accept.accept.acceptedAt,
    caKeys: [V.keys.caPub],
    origin: "https://voi.ci",
    readFetch: async () => json({ items: [{ postId: V.keys.postId, envelope: V.comment.envelope, storedAt: V.t0 }], cursor: "1", more: false }),
    fetch: async (url: string, init: RequestInit) => {
      posted.push({ url, body: JSON.parse(String(init.body)) });
      return json({ ok: true });
    },
  };
  return { deps, posted };
}

describe("webapp: the owner's comments", () => {
  it("accepts a comment the rules let in, signed exactly as the vectors' accept", async () => {
    const w = world();
    expect(await acceptPendingComments(page(true), w.deps)).toEqual({ accepted: 1, deleted: 0 });
    expect(w.posted).toHaveLength(1);
    expect(w.posted[0]!.url).toBe("https://flagshipserver.com/api/voici/pages/alice/comments/accept");
    expect(w.posted[0]!.body.items).toEqual([{ accept: V.accept.accept, signature: V.accept.signature }]);
  });

  it("deletes one on a closed post or from a blocked author", async () => {
    const closed = world();
    expect(await acceptPendingComments(page(false), closed.deps)).toEqual({ accepted: 0, deleted: 1 });
    expect(closed.posted[0]!.url).toBe("https://flagshipserver.com/api/voici/pages/alice/comments/delete");
    expect(P.verifyVoiciCommentDelete(closed.posted[0]!.body.del, closed.posted[0]!.body.signature, V.keys.ownerSignPub)).not.toBeNull();
    const blocked = world();
    expect(await acceptPendingComments(page(true), { ...blocked.deps, blocked: new Set([V.keys.pseudonymPub]) })).toEqual({ accepted: 0, deleted: 1 });
  });

  it("the repost link, and the posts it becomes", () => {
    const h = "ab".repeat(32);
    const link = parseRepostLink(`https://flagshipserver.com/app/voici-repost#u=carol&p=${V.keys.pageId}&i=${V.keys.postId}&c=2&h=${h}&k=quote`)!;
    expect(link).toEqual({ kind: "quote", ref: { u: "carol", pageId: V.keys.pageId, postId: V.keys.postId, chunk: 2, sha256: h } });
    expect(parseRepostLink(`https://flagshipserver.com/app/voici-repost#u=Carol&p=${V.keys.pageId}&i=${V.keys.postId}&c=2&h=${h}&k=quote`)).toBeNull();
    const q = repostPost(link, { text: "So true", allowComments: true, now: 5, id: "1".repeat(32) });
    expect(P.parseVoiciPost(q)).toEqual(q);
    const r = repostPost({ ...link, kind: "repost" }, { now: 5, id: "2".repeat(32) });
    expect(r).toEqual({ id: "2".repeat(32), createdAt: 5, editedAt: null, text: "", links: [], repost: link.ref });
    expect(P.parseVoiciPost(r)).toEqual(r);
  });

  it("the owner's own comment: signed with the page key, read back as the owner's", async () => {
    const w = world();
    const c = await postOwnerComment(page(true), V.keys.postId, "Thanks for reading", w.deps);
    expect(w.posted[0]!.url).toBe("https://flagshipserver.com/api/voici/pages/alice/comments/owner");
    const item = w.posted[0]!.body;
    expect(item.owner).toMatchObject({ pageId: V.keys.pageId, postId: V.keys.postId, text: "Thanks for reading", msgId: c.msgId });
    const want = { pageId: V.keys.pageId, postId: V.keys.postId, ownerSignPub: V.keys.ownerSignPub };
    expect(P.verifyVoiciOwnerComment(item, want).ok).toBe(true);
    await expect(postOwnerComment(page(true), V.keys.postId, "", w.deps)).rejects.toMatchObject({ code: "too-short" });
    const read = await loadPostComments(page(true), V.keys.postId, { ...w.deps, fetch: async () => json({ items: [item, V.accept.item], quotedBy: 0 }) });
    expect(read.items.map((x: { owner: boolean }) => x.owner)).toEqual([true, false]);
  });

  it("the page's meta for the post list: quoted-by counts and the current names of referenced pages", async () => {
    let asked = "";
    const fetch = async (url: string) => {
      asked = url;
      return json({ removedPosts: [], comments: true, quotedBy: { [V.keys.postId]: 2, bad: 1 }, refNames: { [V.keys.pageId]: "carol-new", ["ab".repeat(16)]: "BAD" } });
    };
    const m = await loadPageMeta("alice", { fetch, apex: "https://flagshipserver.com" });
    expect(asked).toBe("https://flagshipserver.com/api/voici/pages/alice/meta");
    expect([...m.quotedBy]).toEqual([[V.keys.postId, 2]]);
    expect([...m.refNames]).toEqual([[V.keys.pageId, "carol-new"]]);
    const off = await loadPageMeta("alice", { fetch: async () => { throw new Error("offline"); }, apex: "https://flagshipserver.com" });
    expect(off.quotedBy.size + off.refNames.size).toBe(0);
  });

  it("Allow comments is sticky from the last choice, on the first time", () => {
    const m = new Map<string, string>();
    const storage = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
    expect(allowCommentsChoice(storage)).toBe(true);
    rememberAllowComments(false, storage);
    expect(allowCommentsChoice(storage)).toBe(false);
  });
});
