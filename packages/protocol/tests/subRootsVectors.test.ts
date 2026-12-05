// The TypeScript reader of test-vectors/sub-roots (pq-suites.md §26.3.1, §28.1.1, §34.5). The webapp, Swift and Kotlin
// read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { encryptAccountProfile } from "../src/accountMetadata.js";
import { deriveSubRoots } from "../src/enrolmentV3.js";
import {
  SubRootError,
  directoryDeviceKey,
  directoryProfileKey,
  heldSubRoots,
  labelDigest,
  openCredentialLabel,
  openPersonLabel,
  profileDigest,
  pushTokenDigest,
  requireSubRoot,
  sealCredentialLabel,
  sealPersonLabel,
  threadInboxKey,
  threadKeysOf,
  threadOwnerSignKey,
  vaultKeysOf,
  visitorAccountId,
  visitorAppAccountId,
} from "../src/subRoots.js";
import { hexToBytes } from "../src/webEnvelope.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/sub-roots/vectors.json"), "utf8"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const b = hexToBytes;

function run(c: { kind: string; input: Record<string, any> }): unknown {
  const i = c.input;
  switch (c.kind) {
    case "sub-roots":
      return Object.fromEntries(Object.entries(deriveSubRoots(b(i.srk))).map(([k, v]) => [k, h(v)]));
    case "visitor": {
      const app = visitorAppAccountId(b(i.visitorRoot), i.accountZone, i.appRef);
      return { accountIdPub: h(visitorAccountId(b(i.visitorRoot)).publicKey), appAccountIdPub: h(app.publicKey), appAccountIdSeed: h(app.privateKey) };
    }
    case "directory": {
      const d = b(i.directoryKey);
      const n = b(i.nonce);
      const label = sealCredentialLabel(d, i.accountId, i.credId, i.deviceName, n);
      const profile = encryptAccountProfile(i.displayName, directoryProfileKey(d), { accountId: i.accountId, revision: 1, keyVersion: 1, nonce: n });
      expect(openCredentialLabel(d, i.accountId, i.credId, label)).toBe(i.deviceName);
      const person = sealPersonLabel(d, i.accountId, i.personId, i.personName, n);
      expect(openPersonLabel(d, i.accountId, i.personId, person)).toBe(i.personName);
      return {
        profileKey: h(directoryProfileKey(d)), deviceDirectoryKey: h(directoryDeviceKey(d)), credentialLabel: label, credentialLabelDigest: labelDigest(label),
        personLabel: person, profileCiphertext: profile.ciphertextHex, profileDigest: profileDigest(profile.nonceHex, profile.ciphertextHex),
      };
    }
    case "label-open":
      return i.personId
        ? openPersonLabel(b(i.directoryKey), i.accountId, i.personId, i.label)
        : openCredentialLabel(b(i.directoryKey), i.accountId, i.credId, i.label);
    case "household":
      return { householdKey: i.householdRoot };
    case "vault": {
      const k = vaultKeysOf(b(i.vaultRoot), i.serverDomain);
      return { vaultId: k.vaultId, ownerPub: h(k.owner.publicKey), slot: k.slot };
    }
    case "thread": {
      const t = b(i.threadSeedRoot);
      const k = threadKeysOf(t);
      return {
        messagesSecret: h(k.messagesSecret), draftsKey: h(k.draftsKey), messagesStateKey: h(k.messagesStateKey), callSettingsKey: h(k.callSettingsKey),
        inboxSeed: h(threadInboxKey(t, i.pageId, i.inboxEpoch).seed), ownerSignPub: h(threadOwnerSignKey(t, i.pageId, i.inboxEpoch).publicKey),
      };
    }
    case "held":
      return Object.fromEntries(Object.entries(heldSubRoots(Object.fromEntries(Object.entries(i.delivered as Record<string, string>).map(([k, x]) => [k, b(x)])))).map(([k, x]) => [k, h(x!)]));
    case "digest":
      return { tokenDigest: pushTokenDigest(i.providerToken) };
  }
  throw new Error(`unknown kind ${c.kind}`);
}

describe("sub-roots vectors (§26.3.1)", () => {
  for (const c of V.cases) {
    it(c.name, () => {
      if (c.expect === "ok") {
        expect(run(c)).toEqual(c.output);
      } else {
        let got = "ok";
        try {
          run(c);
        } catch (e) {
          if (!(e instanceof SubRootError)) throw e;
          got = e.code;
        }
        expect(got).toBe(c.expect);
      }
    });
  }

  it("a device without a sub-root is told which permission an admin must grant", () => {
    try {
      requireSubRoot({}, "visitor-root");
      throw new Error("no refusal");
    } catch (e) {
      expect(e).toBeInstanceOf(SubRootError);
      expect((e as SubRootError).code).toBe("needs-approval");
      expect((e as SubRootError).need).toBe("use:apps");
    }
  });
});
