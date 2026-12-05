/**
 * The ca-track snapshot the daemon puts on /boot for the boot clients' CA-signed time (Q01 P18), and the shared
 * boot-ca-time vectors' verdicts reproduced through the daemon's own chain (makeCaTrustChain over the PQ-gated leases).
 */
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { verifyMandateChainFromPin, type CaEndorsement, type Mandate } from "@ibisllc/maintainers";
import { gateCaLeasesPq, verifySignedTime, type CaLeasePqPin } from "@flagship/protocol";
import { makeCaTrustChain } from "../src/caTrustChain.js";
import { BOOT_CA_TRUST_FILE, bootCaTrustBundle } from "../src/releaseVerifier.js";
import { writeBootCaTrust } from "../src/trustedClock.js";

const REPO = resolve(import.meta.dirname, "../../..");
const V = JSON.parse(readFileSync(join(REPO, "packages/protocol/test-vectors/boot-ca-time/vectors.json"), "utf8"));

let dir = "";
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "boot-ca-trust-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("the ca-track snapshot on /boot", () => {
  it("carries the committed ca mandates, leases and their PQ half", () => {
    const b = bootCaTrustBundle(REPO);
    expect(b.v).toBe(1);
    expect(b.mandates.length).toBeGreaterThan(0);
    expect(b.endorsements.length).toBeGreaterThan(0);
    expect((b.mandates as Mandate[]).every((m) => m.track === "ca")).toBe(true);
    expect(BOOT_CA_TRUST_FILE).toBe("flagship-ca-trust.json");
  });

  it("is written once and left alone while unchanged", async () => {
    const p = join(dir, BOOT_CA_TRUST_FILE);
    await writeBootCaTrust(p, V.bundle);
    expect(JSON.parse(await readFile(p, "utf8"))).toEqual(V.bundle);
    const first = (await stat(p)).mtimeMs;
    await new Promise((r) => setTimeout(r, 20));
    await writeBootCaTrust(p, V.bundle);
    expect((await stat(p)).mtimeMs).toBe(first);
    const notes: string[] = [];
    await writeBootCaTrust(join(p, "x.json"), V.bundle, (m) => notes.push(m));
    expect(notes[0]).toMatch(/could not write/);
  });

  it("reaches every vector's verdict through the daemon's chain", () => {
    for (const c of V.cases) {
      const b = c.bundle ?? V.bundle;
      const pin = c.caLeasePqPin as CaLeasePqPin;
      const at = typeof c.wire?.timeMs === "number" ? c.wire.timeMs : 0;
      const leases = gateCaLeasesPq(b.endorsements as CaEndorsement[], { bindings: b.pqBindings, endorsements: b.pqEndorsements }, { pin, now: at }).accepted;
      const chain = makeCaTrustChain(verifyMandateChainFromPin(c.mandatePin, b.mandates as Mandate[]), leases);
      expect(verifySignedTime(c.wire, c.nonce, chain, { holderBindings: b.pqBindings, caLeasePqPin: pin, pinnedMandateHash: c.mandatePin }), c.name).toEqual(c.expect);
    }
  });
});
