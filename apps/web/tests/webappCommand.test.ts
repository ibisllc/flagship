// The webapp's flagship/command/v1 signer (lib/command.js) against packages/protocol/test-vectors/command-v1: the
// canonical bytes, payload hash, deterministic signature and replay identity match the TypeScript port byte for byte.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { commandCanonical, commandHash, payloadHash, signCommand } from "../public/webapp/lib/command.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages", "protocol", "test-vectors", "command-v1", "vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

describe("webapp command-v1 signer", () => {
  beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "canonical")) {
    it(`canonical: ${c.name}`, async () => {
      const cmd = c.input.command;
      expect(commandCanonical(cmd)).toBe(c.output.canonical);
      expect(payloadHash(cmd.payload)).toBe(c.output.payloadHash);
      const cred = V.fixtures.credentials[c.input.signAs];
      const signed = await signCommand(cmd, b(cred.edSeed), b(cred.mldsaXi), { deterministic: true });
      expect(signed.sig).toEqual(c.output.sig);
      expect(commandHash(signed)).toBe(c.output.commandHash);
    });
  }

  it("re-signs every vector command that verifies byte for byte", async () => {
    const ok = V.cases.filter((x: { kind: string; expect: string; input: { command: { op: string } } }) => x.kind === "verify" && x.expect === "ok");
    for (const c of ok) {
      const { sig, ...cmd } = c.input.command;
      const as = Object.keys(V.fixtures.credentials).find((n) => V.fixtures.credentials[n].id === cmd.signer)!;
      const cred = V.fixtures.credentials[as];
      expect((await signCommand(cmd, b(cred.edSeed), b(cred.mldsaXi), { deterministic: true })).sig, c.name).toEqual(sig);
    }
  });

  it("refuses an op outside the table and another version before signing", async () => {
    const cmd = V.cases.find((x: { name: string }) => x.name === "canonical-com-read-token").input.command;
    const cred = V.fixtures.credentials.browser;
    await expect(signCommand({ ...cmd, op: "server.reboot" }, b(cred.edSeed), b(cred.mldsaXi))).rejects.toMatchObject({ code: "unsupported-version" });
    await expect(signCommand({ ...cmd, v: 2 }, b(cred.edSeed), b(cred.mldsaXi))).rejects.toMatchObject({ code: "unsupported-version" });
  });
});
