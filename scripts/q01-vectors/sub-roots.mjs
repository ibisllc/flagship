// Generator of packages/protocol/test-vectors/sub-roots (pq-suites.md §26.3.1, §28.1.1, §34.5; P15).
// Run: npx tsx scripts/q01-vectors.mjs --write sub-roots   (tsx: it imports the TypeScript sources)
// The SRK is fx("srk"); every downstream output is the pre-0.5 formula with the sub-root in the UMK's place (O-14).
import { deriveSubRoots } from "../../packages/protocol/src/enrolmentV3.ts";
import {
  directoryDeviceKey,
  directoryProfileKey,
  heldSubRoots,
  labelDigest,
  openCredentialLabel,
  openPersonLabel,
  profileDigest,
  pushTokenDigest,
  sealCredentialLabel,
  sealPersonLabel,
  SubRootError,
  threadInboxKey,
  threadKeysOf,
  threadOwnerSignKey,
  vaultKeysOf,
  visitorAccountId,
  visitorAppAccountId,
} from "../../packages/protocol/src/subRoots.ts";
import { encryptAccountProfile } from "../../packages/protocol/src/accountMetadata.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));

export async function generate({ fixtures: F, fx }) {
  const srk = fx("srk");
  const roots = deriveSubRoots(srk);
  const accountId = F.accountId;
  const credId = hex(fx("member-phone/cred-id"));
  const personId = F.people.a;
  const zone = "alice.flagship.services";
  const appRef = "alice--notes";
  const pageId = hex(fx("voici/page").subarray(0, 16));
  const cases = [];

  cases.push({ name: "sub-roots-from-srk", kind: "sub-roots", input: { srk: hex(srk) }, expect: "ok", output: Object.fromEntries(Object.entries(roots).map(([k, v]) => [k, hex(v)])) });

  const v = roots["visitor-root"];
  cases.push({
    name: "visitor-root", kind: "visitor", input: { visitorRoot: hex(v), accountZone: zone, appRef }, expect: "ok",
    output: { accountIdPub: hex(visitorAccountId(v).publicKey), appAccountIdPub: hex(visitorAppAccountId(v, zone, appRef).publicKey), appAccountIdSeed: hex(visitorAppAccountId(v, zone, appRef).privateKey) },
  });

  const d = roots["directory-key"];
  const nonce = fx("label/nonce").subarray(0, 12);
  const credLabel = sealCredentialLabel(d, accountId, credId, "Alice's iPhone", nonce);
  const personLabel = sealPersonLabel(d, accountId, personId, "Alice", nonce);
  const profile = encryptAccountProfile("Alice Example", directoryProfileKey(d), { accountId, revision: 1, keyVersion: 1, nonce });
  cases.push({
    name: "directory-key", kind: "directory", input: { directoryKey: hex(d), accountId, credId, personId, nonce: hex(nonce), deviceName: "Alice's iPhone", personName: "Alice", displayName: "Alice Example" },
    expect: "ok",
    output: {
      profileKey: hex(directoryProfileKey(d)),
      deviceDirectoryKey: hex(directoryDeviceKey(d)),
      credentialLabel: credLabel,
      credentialLabelDigest: labelDigest(credLabel),
      personLabel,
      profileCiphertext: profile.ciphertextHex,
      profileDigest: profileDigest(profile.nonceHex, profile.ciphertextHex),
    },
  });
  const labelCase = (name, input, fn) => {
    let got;
    try {
      fn();
      got = "ok";
    } catch (e) {
      if (!(e instanceof SubRootError)) throw e;
      got = e.code;
    }
    if (got === "ok") throw new Error(`${name}: opened`);
    cases.push({ name, kind: "label-open", input, expect: got });
  };
  const otherCred = hex(fx("browser/cred-id"));
  labelCase("credential-label-other-cred", { directoryKey: hex(d), accountId, credId: otherCred, label: credLabel }, () => openCredentialLabel(d, accountId, otherCred, credLabel));
  const flipped = credLabel.slice(0, -2) + (credLabel.endsWith("00") ? "01" : "00");
  labelCase("credential-label-tampered", { directoryKey: hex(d), accountId, credId, label: flipped }, () => openCredentialLabel(d, accountId, credId, flipped));
  labelCase("credential-label-wrong-key", { directoryKey: hex(roots["vault-root"]), accountId, credId, label: credLabel }, () => openCredentialLabel(roots["vault-root"], accountId, credId, credLabel));
  labelCase("credential-label-short", { directoryKey: hex(d), accountId, credId, label: credLabel.slice(0, 40) }, () => openCredentialLabel(d, accountId, credId, credLabel.slice(0, 40)));
  labelCase("person-label-as-credential", { directoryKey: hex(d), accountId, personId, label: credLabel }, () => openPersonLabel(d, accountId, personId, credLabel));
  if (openCredentialLabel(d, accountId, credId, credLabel) !== "Alice's iPhone") throw new Error("label round trip");

  cases.push({ name: "household-key", kind: "household", input: { householdRoot: hex(roots["household-key"]) }, expect: "ok", output: { householdKey: hex(roots["household-key"]) } });

  const vk = vaultKeysOf(roots["vault-root"], "home.alice.flagship.services");
  cases.push({ name: "vault-root", kind: "vault", input: { vaultRoot: hex(roots["vault-root"]), serverDomain: "home.alice.flagship.services" }, expect: "ok", output: { vaultId: vk.vaultId, ownerPub: hex(vk.owner.publicKey), slot: vk.slot } });

  const t = roots["thread-seed-root"];
  const tk = threadKeysOf(t);
  cases.push({
    name: "thread-seed-root", kind: "thread", input: { threadSeedRoot: hex(t), pageId, inboxEpoch: 1 }, expect: "ok",
    output: {
      messagesSecret: hex(tk.messagesSecret), draftsKey: hex(tk.draftsKey), messagesStateKey: hex(tk.messagesStateKey), callSettingsKey: hex(tk.callSettingsKey),
      inboxSeed: hex(threadInboxKey(t, pageId, 1).seed), ownerSignPub: hex(threadOwnerSignKey(t, pageId, 1).publicKey),
    },
  });

  const held = (name, delivered) => {
    const h = heldSubRoots(Object.fromEntries(Object.entries(delivered).map(([k, x]) => [k, unhex(x)])));
    cases.push({ name, kind: "held", input: { delivered }, expect: "ok", output: Object.fromEntries(Object.entries(h).map(([k, x]) => [k, hex(x)])) });
  };
  held("held-admin-phone", { srk: hex(srk), umk: F.umk });
  held("held-browser-default", { "directory-key": hex(d), "visitor-root": hex(v), wallet: hex(fx("wallet")) });
  held("held-unlock-only", {});

  cases.push({ name: "push-token-digest", kind: "digest", input: { providerToken: "apns-token-0123" }, expect: "ok", output: { tokenDigest: pushTokenDigest("apns-token-0123") } });

  return {
    set: "sub-roots",
    spec: "pq-suites.md §26.3.1, §28.1.1, §34.5",
    generator: "scripts/q01-vectors/sub-roots.mjs",
    about: "Purpose sub-roots from the SRK and each downstream derivation with the sub-root in the UMK's place (P15, O-14): visitor ids, directory keys and sealed labels, household, Vault, voi.ci keys, what a device holds from its delivered secrets, and the command digests.",
    now: 1790000000000,
    fixtures: { srk: hex(srk), umk: F.umk, accountId, credId, personId },
    cases,
  };
}
