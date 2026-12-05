// The TypeScript reader of test-vectors/revocation (pq-suites.md §33.1, §30.7, §34.5; P28). The webapp, Swift and
// Kotlin read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { credentialEdit, permissionAllowed, RevocationError, revocationReport, revokedCredentials, unattendedRedeposits, widenedSecrets } from "../src/revocation.js";

type Case = { name: string; kind: string; input: any; expect: string; output?: any };
const v = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/revocation/vectors.json"), "utf8")) as { cases: Case[] };

describe("revocation vectors", () => {
  for (const c of v.cases) {
    it(c.name, () => {
      if (c.kind === "edit") {
        if (c.expect !== "ok") {
          let code: string | undefined;
          try {
            credentialEdit(c.input.credentials, c.input.edit);
          } catch (e) {
            expect(e).toBeInstanceOf(RevocationError);
            code = (e as RevocationError).code;
          }
          expect(code).toBe(c.expect);
          return;
        }
        const next = credentialEdit(c.input.credentials, c.input.edit);
        expect(next).toEqual(c.output.credentials);
        expect(revokedCredentials({ credentials: c.input.credentials }, { credentials: next })).toEqual(c.output.revoked);
      } else if (c.kind === "report") {
        expect(revocationReport(c.input.entry, { compromise: c.input.compromise })).toEqual(c.output);
      } else if (c.kind === "redeposit") {
        expect(unattendedRedeposits(c.input.body, c.input.credId, c.input.now)).toEqual(c.output.servers);
      } else if (c.kind === "allowed") {
        expect(permissionAllowed(c.input.kind, c.input.level, c.input.permission, c.input.servers)).toBe(c.output.allowed);
      } else if (c.kind === "widened") {
        expect(widenedSecrets(c.input.kind, c.input.before, c.input.after)).toEqual(c.output.secrets);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
