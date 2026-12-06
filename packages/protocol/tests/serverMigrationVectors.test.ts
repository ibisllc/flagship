import { describe, expect, it } from "vitest";
import {
  ed,
  signServerMigrationAck,
  signServerMigrationAttach,
  verifyServerMigrationAck,
  verifyServerMigrationAttach,
  type Keypair,
  type ServerMigrationAck,
  type ServerMigrationAttach,
} from "../src/index.js";

/**
 * Cross-platform pins for the new box's server-migration messages (the owner's order and controls are commands: test-vectors/command-v1)
 * (docs/server-migration.md). The exact `|`-joined canonical strings here are
 * the contract any future Swift/Kotlin mirror must reproduce byte-for-byte.
 * Seed convention matches the other vector suites (32×0x07 etc.).
 */
function makeKey(seed: number): Keypair {
  const priv = new Uint8Array(32).fill(seed);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}

const ATTACH: ServerMigrationAttach = {
  serverDomain: "home.alice.flagship.services",
  newServerDomain: "attic.alice.flagship.services",
  newStkPubHex: "bb".repeat(32),
  issuedAt: 1900,
};
const ATTACH_CANONICAL =
  "flagship/server-migration-attach/v1|home.alice.flagship.services|" +
  "attic.alice.flagship.services|" +
  "bb".repeat(32) +
  "|1900";

const ACK: ServerMigrationAck = {
  serverDomain: "home.alice.flagship.services",
  stkPubHex: "bb".repeat(32),
  phase: "take-over",
  issuedAt: 2000,
};
const ACK_CANONICAL =
  "flagship/server-migration-ack/v1|home.alice.flagship.services|" +
  "bb".repeat(32) +
  "|take-over|2000";

describe("server-migration attach vector", () => {
  it("canonical bytes match the pinned string; signed by the new box STK", () => {
    const stk = makeKey(7);
    const sig = signServerMigrationAttach(ATTACH, stk);
    expect(ed.verify(sig, new TextEncoder().encode(ATTACH_CANONICAL), stk.publicKey)).toBe(true);
    expect(verifyServerMigrationAttach(ATTACH, sig, stk.publicKey)).toBe(true);
  });

  it("a different signer key does not verify", () => {
    const stk = makeKey(7);
    const sig = signServerMigrationAttach(ATTACH, stk);
    expect(verifyServerMigrationAttach(ATTACH, sig, makeKey(8).publicKey)).toBe(false);
  });
});

describe("server-migration ack vector", () => {
  it("canonical bytes match the pinned string", () => {
    const stk = makeKey(7);
    const sig = signServerMigrationAck(ACK, stk);
    expect(ed.verify(sig, new TextEncoder().encode(ACK_CANONICAL), stk.publicKey)).toBe(true);
    expect(verifyServerMigrationAck(ACK, sig, stk.publicKey)).toBe(true);
  });

  it("the phase is in the bytes — a pre-seeded ack can never replay as take-over", () => {
    const stk = makeKey(7);
    const preSeeded: ServerMigrationAck = { ...ACK, phase: "pre-seeded" };
    const sig = signServerMigrationAck(preSeeded, stk);
    expect(verifyServerMigrationAck(ACK, sig, stk.publicKey)).toBe(false);
  });
});
