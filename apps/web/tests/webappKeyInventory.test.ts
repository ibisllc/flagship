import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * SECURITY-HARDENING-PLAN.md 18.6 (N06): no private signing, identity, recovery, authorization or
 * channel-encryption key may exist in website JavaScript. The webapp predates that rule and still
 * holds the account key and admin root in the browser, so this is a RATCHET: every file that
 * generates, imports or exports key material is listed here, with the reason it still exists. A new
 * file, or a new call in a file not listed, fails the build until someone decides it belongs.
 * Removing a file from the list is the progress; adding one needs the owner's sign-off.
 */
const KNOWN: Record<string, string> = {
  "keystore.js": "account key, admin root and device key custody in the browser: to move to the phone",
  "lib/edKey.js": "imports Ed25519 public keys only, to verify behind the low-order key check (no key material)",
  "lib/leases.js": "boot-lease keys: to move to the phone",
  "lib/bootApproval.js": "boot approval signing: to move to the phone",
  "lib/pairingRelay.js": "ephemeral pairing keys for the QR relay: native-assisted flow needed",
  "lib/buildDraft.js": "sealing a draft to the box: no signing key",
  "lib/watchBootDelegate.js": "opens/seals the boot-only disk-key copy for a watch: no signing key (the account signature comes from the caller)",
  "lib/enrollment.js": "checks a new server's first-contact proof with the recipe's one-time secret, and Studio's report of the key it saw (HMAC): no signing or account key",
  "lib/serverShare.js": "share envelopes",
  "lib/serverShares.js": "share envelopes",
  "lib/identityRollover.js": "identity rollovers after an account-key change: the per-relationship rollover keys and the old and new member keys and app ids, derived from the account keys the browser holds (docs/account-key-rotation.md)",
  "lib/pinLock.js": "local app-lock wrap key for the credential's lock key (never leaves the browser, signs nothing)",
  "lib/servingAuthority.js": "the serving renewal key: a non-extractable WebCrypto ECDSA P-256 key in IndexedDB that signs only serving leases, delegated by the admin root; the admin root itself stays in the keystore",
  "lib/directoryKeyDelivery.js": "directory key envelopes",
  "lib/accountMetadata.js": "metadata sealing",
  "views/create-server.js": "recipe signing in the browser: to move to the phone",
  "providers.js": "AI-provider key sealing",
  "lib/x25519.js": "X25519 helper used by pairing and sealing",
  "lib/ohttp.js": "OHTTP: a fresh X25519 key per voucher spend, sealed to .com's public gateway key; no account or signing key",
  "lib/orgJoin.js": "opens an org seat invitation with the one-time AES-GCM key from the link fragment; holds no seat keys",
  "lib/serverBackupFormat.js": "backup file wrap",
  "lib/keyfile.js": "keyfile export/import: to move to the phone",
  "lib/serviceInvite.js": "invite envelopes",
  "lib/peerBackup.js": "peer-backup key derivation",
  "lib/orgDirectoryConsole.js": "an org invitation's one-time link key (AES-GCM over the offer and the pseudonym, the same as the phones'); seat keys stay in lib/orgSeat.js and the passkey vault",
  "lib/voiciCallOut.js": "a one-time P-256 visitor session key for a call handed to a voi.ci tab (lives at most 9 minutes; no account key)",
  "lib/accountKeyRotation.js": "account master-key rotation (Phase 1 protocol, not wired to any screen yet): a web admin signs the hop with the admin root it already holds, seals the new UMK to kept devices with a one-shot X25519 key, and a kept browser opens its delivery; owner sign-off pending (2026-11-27)",
  "lib/browserSession.js": "the webapp session as this browser's credential (Q01 P14): opens the stored credential for one command signature, and its PIN lock layer (a random lock key the PIN wraps); never the UMK",
  "lib/credential.js": "this browser profile's own revocable hybrid credential (owner decision D1, 2026-12-04; q01-plan-v2 P01, pq-suites §27): random seeds, never the UMK, kept under a non-extractable AES-GCM key in IndexedDB and opened for one signature; never granted admin",
  "lib/keyCustody.js":"the admin root and its ML-DSA half sealed under a passkey's PRF output and the account key, opened for one signature (owner, 2026-11-15: webapp custody 1-6, docs/webapp-key-custody.md)",
};

const ROOT = join(__dirname, "../public/webapp");
const PATTERN = /generateKey\(|exportKey\(|importKey\(|randomPrivateKey|x25519\.utils/;

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (name === "vendor" || name === "node_modules") continue;
    if (statSync(p).isDirectory()) walk(p, out);
    else if (name.endsWith(".js")) out.push(p);
  }
  return out;
}

describe("keys in website JavaScript (N06 ratchet)", () => {
  const found = walk(ROOT)
    .filter((f) => PATTERN.test(readFileSync(f, "utf8")))
    .map((f) => relative(ROOT, f))
    .sort();

  it("no file outside the known list touches key material", () => {
    expect(found.filter((f) => !(f in KNOWN))).toEqual([]);
  });

  it("every listed file still does (delete a line when its file stops)", () => {
    expect(Object.keys(KNOWN).filter((f) => !found.includes(f))).toEqual([]);
  });
});
