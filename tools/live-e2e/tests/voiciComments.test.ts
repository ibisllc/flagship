// The voici-comments live group's own parts, offline, against the shared comment vectors: the owner device's answer
// to the pending list (accept what the rules let in, signed as the vectors' accept; delete the rest), the reader's
// rows from both kinds of stream item, and the group's registration.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { hexToBytes } from "@noble/hashes/utils";
import { verifyVoiciAcceptedComment, type VoiciPost } from "@flagship/protocol";
import { ownerAnswers, readRows, voiciComments } from "../groups/release05/voiciComments.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "packages", "protocol", "test-vectors", "voici-comments", "vectors.json"), "utf8"));
const pageId: string = V.keys.pageId;
const postId: string = V.keys.postId;
const post = (comments: boolean): VoiciPost => ({ id: postId, createdAt: 1, editedAt: null, text: "Hi", links: [], ...(comments ? { comments: 1 as const } : {}) });
const base = (comments: boolean, blocked: string[] = []) => ({
  pageId,
  posts: new Map([[postId, post(comments)]]),
  origin: V.keys.origin,
  caKeys: [V.keys.caPub],
  blocked: new Set(blocked),
  ownerSignSeed: hexToBytes(V.keys.ownerSignSeed),
  now: V.accept.accept.acceptedAt,
});

describe("voici-comments group helpers", () => {
  it("accepts a comment the rules let in, signed exactly as the vectors' accept", () => {
    const a = ownerAnswers([{ postId, envelope: V.comment.envelope }], base(true));
    expect(a.refused).toEqual([]);
    expect(a.accepts).toEqual([{ accept: V.accept.accept, signature: V.accept.signature }]);
    const item = { envelope: V.comment.envelope, accept: { ...a.accepts[0]!.accept, signature: a.accepts[0]!.signature } };
    expect(verifyVoiciAcceptedComment(item, { pageId, postId, ownerSignPub: V.keys.ownerSignPub }).ok).toBe(true);
  });

  it("refuses a closed post, a blocked author, an unknown post and a forged comment", () => {
    const msgId = V.comment.envelope.msgId;
    expect(ownerAnswers([{ postId, envelope: V.comment.envelope }], base(false)).refused).toEqual([{ postId, msgId }]);
    expect(ownerAnswers([{ postId, envelope: V.comment.envelope }], base(true, [V.keys.pseudonymPub])).refused).toEqual([{ postId, msgId }]);
    expect(ownerAnswers([{ postId: "9e".repeat(16), envelope: V.comment.envelope }], base(true)).accepts).toEqual([]);
    const forged = V.commentChecks.find((c: { name: string }) => c.name === "text changed").envelope;
    expect(ownerAnswers([{ postId, envelope: forged }], base(true)).accepts).toEqual([]);
  });

  it("a reader keeps a visitor's accepted comment and the owner's own, and drops what doesn't verify", () => {
    const bad = JSON.parse(JSON.stringify(V.accept.item));
    bad.accept.envHash = "00".repeat(32);
    const rows = readRows([V.accept.item, bad, V.ownerComment.item, { nonsense: true }], { pageId, postId, ownerSignPub: V.keys.ownerSignPub });
    expect(rows.map((r) => [r.text, r.owner])).toEqual([
      [V.comment.text, false],
      [V.ownerComment.comment.text, true],
    ]);
    expect(readRows("not a list", { pageId, postId, ownerSignPub: V.keys.ownerSignPub })).toEqual([]);
  });

  it("is registered, after the voici group, on its own", () => {
    expect(RELEASE_05_GROUPS).toContain(voiciComments);
    expect(GROUPS.filter((g) => g.name === "voici-comments")).toHaveLength(1);
    const voici = GROUPS.find((g) => g.name === "voici")!;
    expect(voiciComments.phase).toBeGreaterThan(voici.phase);
    expect(voiciComments.parallel).toBe(false);
    expect(voiciComments.needs).toEqual([]);
  });
});
