// Replays packages/protocol/test-vectors/voici-comments/ (tools/voici-comments-vectors.ts) against the TypeScript and
// checks the generator's output is fresh. The webapp, Swift and Kotlin read the same file.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as P from "../src/index.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(join(import.meta.dirname, "..", "test-vectors", "voici-comments", "vectors.json"), "utf8"));
const dec = new TextDecoder();
const code = (r: { ok: boolean; code?: string }) => (r.ok ? "ok" : r.code);

describe("voici comments vectors", () => {
  it("streams, text, post fields", () => {
    for (const s of V.streams) expect(P.voiciCommentStream(s.pageId, s.postId)).toBe(s.stream);
    for (const c of V.text) expect(P.checkVoiciCommentText(c.text)).toBe(c.expected);
    for (const c of V.posts) expect(P.parseVoiciPost(c.post), c.name).toEqual(c.parsed);
  });

  it("comment checks", () => {
    expect(P.voiciCommentHash(V.comment.envelope)).toBe(V.comment.hash);
    for (const c of V.commentChecks) {
      const ctx = {
        ...c.ctx,
        blocked: c.ctx.blocked ? new Set<string>(c.ctx.blocked) : undefined,
        revoked: c.ctx.revoked ? new Set<string>(c.ctx.revoked) : undefined,
        rateLimit: c.ctx.rateLimited ? () => "rate-limited" as const : undefined,
      };
      expect(code(P.checkVoiciComment(c.envelope, ctx)), c.name).toBe(c.expected);
    }
  });

  it("accept, reader, delete, follow, report", () => {
    expect(dec.decode(P.canonicalVoiciCommentAccept(V.accept.accept))).toBe(V.accept.canonical);
    const again = P.signVoiciCommentAccept(V.comment.envelope, V.keys.postId, V.accept.accept.acceptedAt, P.hexToBytes(V.keys.ownerSignSeed));
    expect(again).toEqual({ accept: V.accept.accept, signature: V.accept.signature });
    for (const c of V.readerChecks) expect(P.verifyVoiciAcceptedComment(c.item, c.want).ok, c.name).toBe(c.ok);
    expect(dec.decode(P.canonicalVoiciOwnerComment(V.ownerComment.comment))).toBe(V.ownerComment.canonical);
    expect(P.signVoiciOwnerComment(V.ownerComment.comment, P.hexToBytes(V.keys.ownerSignSeed))).toBe(V.ownerComment.signature);
    for (const c of V.ownerChecks) expect(P.verifyVoiciOwnerComment(c.item, c.want).ok, c.name).toBe(c.ok);
    expect(dec.decode(P.canonicalVoiciCommentDelete(V.delete.del))).toBe(V.delete.canonical);
    expect(P.signVoiciCommentDelete(V.delete.del, P.hexToBytes(V.keys.ownerSignSeed))).toBe(V.delete.signature);
    for (const c of V.deleteChecks) expect(P.verifyVoiciCommentDelete(c.del, c.signature, c.ownerSignPub) !== null, c.name).toBe(c.ok);
    expect(dec.decode(P.canonicalVoiciCommentFollow(V.follow.follow))).toBe(V.follow.canonical);
    expect(V.follow.follow.endpointHash).toBe(P.sha256Hex(V.follow.endpoint));
    expect(P.verifyVoiciCommentFollow(V.follow.follow, V.follow.signature, V.keys.browserPub)).toBe(true);
    expect(dec.decode(P.canonicalVoiciCommentReport(V.report.report))).toBe(V.report.canonical);
    expect(P.p256VerifyP1363(V.report.signature, P.canonicalVoiciCommentReport(V.report.report), V.keys.browserPub)).toBe(true);
  });

  it("the generator's output is fresh", () => {
    const root = join(import.meta.dirname, "..", "..", "..");
    execFileSync("npx", ["tsx", "tools/voici-comments-vectors.ts", "--check"], { cwd: root, stdio: "pipe" });
  });
});
