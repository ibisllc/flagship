// The webapp's revocation port (public/webapp/lib/revocation.js; the recovery window's copy is byte-identical) against
// packages/protocol/test-vectors/revocation (pq-suites.md §33.1, §30.7, §34.5; P28).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { credentialEdit, permissionAllowed, RevocationError, revocationReport, revokedCredentials, unattendedRedeposits, widenedSecrets } from "../public/webapp/lib/revocation.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/revocation/vectors.json"), "utf8"));

describe("revocation vectors (webapp)", () => {
  for (const c of V.cases as Array<{ name: string; kind: string; input: any; expect: string; output?: any }>) {
    it(c.name, () => {
      if (c.kind === "edit") {
        if (c.expect !== "ok") {
          let code: string | undefined;
          try {
            credentialEdit(c.input.credentials, c.input.edit);
          } catch (e) {
            expect(e).toBeInstanceOf(RevocationError);
            code = (e as { code: string }).code;
          }
          expect(code).toBe(c.expect);
          return;
        }
        const next = credentialEdit(c.input.credentials, c.input.edit);
        expect(next).toEqual(c.output.credentials);
        expect(revokedCredentials({ credentials: c.input.credentials }, { credentials: next })).toEqual(c.output.revoked);
      } else if (c.kind === "report") expect(revocationReport(c.input.entry, { compromise: c.input.compromise })).toEqual(c.output);
      else if (c.kind === "redeposit") expect(unattendedRedeposits(c.input.body, c.input.credId, c.input.now)).toEqual(c.output.servers);
      else if (c.kind === "allowed") expect(permissionAllowed(c.input.kind, c.input.level, c.input.permission, c.input.servers)).toBe(c.output.allowed);
      else if (c.kind === "widened") expect(widenedSecrets(c.input.kind, c.input.before, c.input.after)).toEqual(c.output.secrets);
      else throw new Error(c.kind);
    });
  }
});
