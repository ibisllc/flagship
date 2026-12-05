// The webapp's sub-roots port (public/webapp/lib/subRoots.js and the keystore's `...FromSeed` derivations with a
// sub-root as seed) against packages/protocol/test-vectors/sub-roots (pq-suites.md §26.3.1, §28.1.1, §34.5; P15).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  heldSubRoots,
  labelDigest,
  openCredentialLabel,
  openPersonLabel,
  profileDigest,
  pushTokenDigest,
  sealCredentialLabel,
  sealPersonLabel,
} from "../public/webapp/lib/subRoots.js";
import { deriveSubRoots } from "../public/webapp/lib/enrolmentV3.js";
import { deriveAccountProfileKey, deriveDeviceDirectoryKey, encryptProfile } from "../public/webapp/lib/accountMetadata.js";
import { deriveAccountIdFromSeed, deriveAppAccountIdFromSeed, hkdf32 } from "../public/webapp/keystore.js";
import { vaultKeys } from "../public/webapp/lib/vault.js";
import { deriveMessagesSecret, deriveMessagesStateKey, deriveVoiciDraftsKey, deriveVoiciInboxKey, deriveVoiciOwnerSignKey } from "../public/webapp/lib/voiciMessages.js";
import { deriveVoiciCallSettingsKey } from "../public/webapp/lib/voiciCallSettings.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/sub-roots/vectors.json"), "utf8"));
const b = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
const h = (x: Uint8Array) => Buffer.from(x).toString("hex");

async function run(c: { kind: string; input: Record<string, any> }): Promise<unknown> {
  const i = c.input;
  switch (c.kind) {
    case "sub-roots":
      return Object.fromEntries(Object.entries(deriveSubRoots(b(i.srk)) as Record<string, Uint8Array>).map(([k, v]) => [k, h(v)]));
    case "visitor": {
      const seed = b(i.visitorRoot);
      return {
        accountIdPub: h((await deriveAccountIdFromSeed(seed)).publicKey),
        appAccountIdPub: h((await deriveAppAccountIdFromSeed(seed, i.accountZone, i.appRef)).publicKey),
        appAccountIdSeed: h(await hkdf32(seed, `flagship/app-aid/v2|${i.accountZone}|${i.appRef}`)),
      };
    }
    case "directory": {
      const d = b(i.directoryKey);
      const n = b(i.nonce);
      const label = sealCredentialLabel(d, i.accountId, i.credId, i.deviceName, n);
      expect(openCredentialLabel(d, i.accountId, i.credId, label)).toBe(i.deviceName);
      const person = sealPersonLabel(d, i.accountId, i.personId, i.personName, n);
      expect(openPersonLabel(d, i.accountId, i.personId, person)).toBe(i.personName);
      const profileKey = await deriveAccountProfileKey(d);
      const p = await encryptProfile(i.displayName, profileKey, { accountId: i.accountId, recordType: "account-profile", revision: 1, keyVersion: 1, nonce: n });
      return {
        profileKey: h(profileKey), deviceDirectoryKey: h(await deriveDeviceDirectoryKey(d)), credentialLabel: label, credentialLabelDigest: labelDigest(label),
        personLabel: person, profileCiphertext: p.ciphertextHex, profileDigest: profileDigest(p.nonceHex, p.ciphertextHex),
      };
    }
    case "label-open":
      return i.personId ? openPersonLabel(b(i.directoryKey), i.accountId, i.personId, i.label) : openCredentialLabel(b(i.directoryKey), i.accountId, i.credId, i.label);
    case "household":
      return { householdKey: i.householdRoot };
    case "vault": {
      const k = await vaultKeys(b(i.vaultRoot), i.serverDomain);
      return { vaultId: k.vaultId, ownerPub: k.ownerPub, slot: k.slot };
    }
    case "thread": {
      const t = { seed: b(i.threadSeedRoot) };
      return {
        messagesSecret: h(deriveMessagesSecret(t)), draftsKey: h(deriveVoiciDraftsKey(t)), messagesStateKey: h(deriveMessagesStateKey(t)), callSettingsKey: h(deriveVoiciCallSettingsKey(t)),
        inboxSeed: h(deriveVoiciInboxKey(t, i.pageId, i.inboxEpoch).seed), ownerSignPub: h(deriveVoiciOwnerSignKey(t, i.pageId, i.inboxEpoch).publicKey),
      };
    }
    case "held":
      return Object.fromEntries(Object.entries(heldSubRoots(Object.fromEntries(Object.entries(i.delivered as Record<string, string>).map(([k, x]) => [k, b(x)]))) as Record<string, Uint8Array>).map(([k, x]) => [k, h(x)]));
    case "digest":
      return { tokenDigest: pushTokenDigest(i.providerToken) };
  }
  throw new Error(`unknown kind ${c.kind}`);
}

describe("webapp sub-roots against test-vectors/sub-roots", () => {
  for (const c of V.cases) {
    it(c.name, async () => {
      if (c.expect === "ok") {
        expect(await run(c)).toEqual(c.output);
      } else {
        let got = "ok";
        try {
          await run(c);
        } catch (e) {
          got = (e as { code?: string }).code ?? "thrown";
        }
        expect(got).toBe(c.expect);
      }
    });
  }
});
