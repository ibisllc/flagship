import {describe, expect, it} from "vitest";
import {parseCommand} from "../src/command.js";
const command = (target: string) => ({v: 1, op: "members.rank", accountId: "aa".repeat(16), serverId: "bb".repeat(32), signer: "cc".repeat(32), authVersion: 1, stateHash: "dd".repeat(32), payload: {ref: "app", target, rank: "master", opId: "00".repeat(16)}, nonce: "11".repeat(16), issuedAt: 1, expiresAt: 600001, sig: {cred: "cc".repeat(32)}});
describe("members.rank typed target wire schema", () => {
  it.each([`device:${"ab".repeat(32)}`, `share:${"ab".repeat(16)}`, `aid:${"ab".repeat(32)}`, `invite:${"ab".repeat(16)}`, `grant:${"ab".repeat(16)}/${"cd".repeat(32)}`, "x".repeat(200)])("parses bounded target %s before executor-specific validation", target => {
    expect(parseCommand(command(target)).ok).toBe(true);
  });
  it("refuses overlong and non-string target fields", () => {
    expect(parseCommand(command("x".repeat(201))).ok).toBe(false);
    const c = command("valid"); expect(parseCommand({...c, payload: {...c.payload, target: null}}).ok).toBe(false);
  });
});
