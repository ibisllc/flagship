// flagship-web's comments (src/comments.js; docs/voici-and-messages.md §15) with Node's WebCrypto standing in for the
// browser's: a comment signed by a non-extractable browser key passes the receiver's check, the stream answer keeps
// only items that verify under the page's owner key, and a comment report signs the vectors' bytes.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as W from "../src/index.js";
import { p256 } from "../src/proto/vendor/noble-post-quantum/pq-seal.js";

const P = W.protocol;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "protocol", "test-vectors", "voici-comments", "vectors.json"), "utf8"));
const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");

async function vectorBrowserKey(): Promise<CryptoKey> {
  const d = P.hexToBytes(V.keys.browserPriv);
  const pub = p256.getPublicKey(d, false);
  const jwk = { kty: "EC", crv: "P-256", d: b64u(d), x: b64u(pub.slice(1, 33)), y: b64u(pub.slice(33, 65)), ext: false };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

async function session() {
  const cred = V.comment.envelope.cred;
  return { pageId: V.keys.pageId, pseudonymPub: V.keys.pseudonymPub, privateKey: await vectorBrowserKey(), ...cred };
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("flagship-web comments", () => {
  it("a WebCrypto-signed comment passes the receiver's check", async () => {
    const env = await W.buildVoiciComment(await session(), { postId: V.keys.postId, text: "Café au lait", sentAt: V.t0 });
    const ctx = { pageId: V.keys.pageId, postId: V.keys.postId, origin: V.keys.origin, caKeys: [V.keys.caPub], now: V.t0, fresh: true };
    const r = P.checkVoiciComment(env, ctx);
    expect(r.ok).toBe(true);
    expect(r.ok && r.body.text).toBe("Café au lait");
    await expect(W.buildVoiciComment(await session(), { postId: V.keys.postId, text: "" })).rejects.toMatchObject({ code: "too-short" });
  });

  it("the stream keeps only items that verify under the page's owner key", async () => {
    const bad = JSON.parse(JSON.stringify(V.accept.item));
    bad.accept.envHash = "00".repeat(32);
    let asked = "";
    const fetch = (async (url: string) => {
      asked = url;
      return json({ items: [V.accept.item, bad, V.ownerComment.item], next: "7", more: false, open: true, removed: false, quotedBy: 2 });
    }) as unknown as typeof globalThis.fetch;
    const r = await W.fetchVoiciComments({ apiBase: "https://flagshipserver.com", pageId: V.keys.pageId, postId: V.keys.postId, ownerSignPub: V.keys.ownerSignPub, fetch });
    expect(asked).toBe(`https://flagshipserver.com/api/voici/comments/${V.keys.pageId}/${V.keys.postId}?since=`);
    expect(r).toMatchObject({ ok: true, next: "7", open: true, quotedBy: 2 });
    expect(r.ok && r.items).toEqual([
      { msgId: V.comment.envelope.msgId, from: V.keys.pseudonymPub, text: V.comment.text, sentAt: V.t0, owner: false },
      { msgId: V.ownerComment.comment.msgId, from: V.keys.ownerSignPub, text: V.ownerComment.comment.text, sentAt: V.ownerComment.comment.sentAt, owner: true },
    ]);
  });

  it("the page's meta: removed posts, quoted-by counts and the current names of referenced pages", async () => {
    const fetch = (async () =>
      json({
        removedPosts: ["ab".repeat(16), "bad"],
        comments: true,
        quotedBy: { [V.keys.postId]: 3, ["cd".repeat(16)]: 0, nothex: 2 },
        refNames: { [V.keys.pageId]: "carol-new", ["ef".repeat(16)]: "Not A Name" },
      })) as unknown as typeof globalThis.fetch;
    const m = await W.fetchVoiciPageMeta({ apiBase: "https://flagshipserver.com", username: "alice", fetch });
    expect([...m.removedPosts]).toEqual(["ab".repeat(16)]);
    expect(m.comments).toBe(true);
    expect([...m.quotedBy]).toEqual([[V.keys.postId, 3]]);
    expect([...m.refNames]).toEqual([[V.keys.pageId, "carol-new"]]);
    const down = (async () => json({}, 500)) as unknown as typeof globalThis.fetch;
    expect(await W.fetchVoiciPageMeta({ apiBase: "https://flagshipserver.com", username: "alice", fetch: down })).toMatchObject({ comments: false });
  });

  it("a comment report: anonymous, or B over the vectors' bytes", async () => {
    const anon = await W.buildCommentReport({ ...V.report.report });
    expect(anon.signer).toBeNull();
    const signed = await W.buildCommentReport({ ...V.report.report, session: await session() });
    expect(P.p256VerifyP1363(signed.signer!.sig, P.canonicalVoiciCommentReport(V.report.report), V.keys.browserPub)).toBe(true);
    expect(W.repostLink({ apex: "flagshipserver.com", username: "alice", pageId: V.keys.pageId, postId: V.keys.postId, chunk: 2, sha256: "ab".repeat(32), kind: "quote" })).toBe(
      `https://flagshipserver.com/app/voici-repost#u=alice&p=${V.keys.pageId}&i=${V.keys.postId}&c=2&h=${"ab".repeat(32)}&k=quote`,
    );
  });
});
