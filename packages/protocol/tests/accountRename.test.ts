import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalNameChange, verifyNameChange, renamedServerDomain, walkRenameChain, serverAccountLabel, type RenameHop } from "../src/index.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../test-vectors/name-change/vectors.json"), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

describe("name-change vectors", () => {
  it("canonical bytes and signatures match", () => {
    for (const v of V.nameChanges) {
      expect(new TextDecoder().decode(canonicalNameChange(v.request))).toBe(v.canonical);
      expect(verifyNameChange(v.request, unhex(v.signatureHex), unhex(V.authorityPubHex))).toBe(true);
    }
  });

  it("renamed server names", () => {
    for (const d of V.renamedDomains) expect(renamedServerDomain(d.serverDomain, d.oldUsername, d.newUsername, V.apex)).toBe(d.expected);
  });

  it("chains", () => {
    const verify = (h: RenameHop) => verifyNameChange(h.request, unhex(h.signatureHex), unhex(V.authorityPubHex));
    for (const c of V.chains) {
      const r = walkRenameChain(c.serverDomain, V.apex, c.hops, verify);
      expect(r, c.name).toMatchObject(c.expected);
    }
  });

  it("only a server name directly under an account", () => {
    expect(serverAccountLabel("home.alice.flagship.services", "flagship.services")).toEqual({ server: "home", account: "alice" });
    expect(serverAccountLabel("alice.flagship.services", "flagship.services")).toBeNull();
    expect(serverAccountLabel("home.alice.gym.flagship.services", "gym.flagship.services")).toEqual({ server: "home", account: "alice" });
  });
});
