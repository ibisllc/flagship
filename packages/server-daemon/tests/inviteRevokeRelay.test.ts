import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { deriveIRK, hexToBytes, verifyServiceInviteBoxRevoke } from "@flagship/protocol";
import { buildInviteRevokeRelay } from "../src/inviteRevokeRelay.js";

const stk = deriveIRK({ seed: new Uint8Array(32).fill(9) });
const INVITE = "c3".repeat(32);

describe("relaying a withdraw to .com", () => {
  it("keeps it on disk until .com has it, signed afresh each try", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "revoke-relay-")), "pending.json");
    let status = 503;
    let at = 1_800_000_000_000;
    const sent: { request: { inviteId: string; issuedAt: number }; signature: string; serverDomain: string }[] = [];
    const relay = buildInviteRevokeRelay({
      path,
      controlPlaneBaseUrl: "https://com.test",
      username: "Alice",
      serverDomain: "Home.alice.flagship.services",
      stk,
      now: () => (at += 1000),
      fetchImpl: (async (_url: string, init: RequestInit) => {
        sent.push(JSON.parse(String(init.body)));
        return new Response("{}", { status });
      }) as typeof fetch,
    });
    await relay.add(INVITE);
    await relay.flush();
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual([INVITE]);
    status = 200;
    await relay.flush();
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual([]);
    const last = sent.at(-1)!;
    expect(last.request.issuedAt).toBeGreaterThan(sent[0]!.request.issuedAt);
    expect(
      verifyServiceInviteBoxRevoke(
        { username: "alice", serverDomain: "home.alice.flagship.services", ...last.request },
        hexToBytes(last.signature),
        stk.publicKey,
      ),
    ).toBe(true);
  });
});
