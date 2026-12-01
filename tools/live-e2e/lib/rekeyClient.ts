// What an admin device sends after an account-key change (docs/account-key-rotation.md "Servers", "Other owners'
// servers"), as the gym plays it:
//   - the per-server re-keys: the CGK and the server's SWK from the new account key, the disk key's copy on `.com`
//     sealed again to the new account key (`flagship/luks-rekey-confirm/v1`), and the disk's keyslot
//     (`flagship/disk-rekey/v1`), each carrier built by the webapp's own builders (lib/accountKeyRotation.js, as
//     webapp/lib/serverRekeys.js sends them) through `.com`'s re-key lane;
//   - the identity rollovers on another account's box: a co-manager's member key on a shared server
//     (`flagship/server-share-member-rollover/v1`) and a member's per-app id (`flagship/app-aid-rollover/v1`), signed by
//     the old key, the new key and a rollover key `.com` attests (protocol identityRollover.ts, the same bytes as the
//     webapp's lib/identityRollover.js).
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  deriveAppAccountId,
  deriveAppRolloverKey,
  deriveCGK,
  deriveSWK,
  deriveShareMemberKey,
  deriveShareRolloverKey,
  signAppAidRollover,
  signShareMemberRollover,
  type AccountKeyAttestation,
  type AppAidRollover,
  type ShareMemberRollover,
  type SignedRollover,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
let builders: Promise<Any> | null = null;
/** The webapp's re-key builders (plain browser ES modules; they run in node). */
export function webappRekeyBuilders(): Promise<Any> {
  builders ??= import(new URL("../../../apps/web/public/webapp/lib/accountKeyRotation.js", import.meta.url).href);
  return builders;
}

export type RekeyFamily = "cgk" | "swk" | "disk";

export interface ServerRekeyOptions {
  /** `https://<control apex>` */
  control: string;
  serverDomain: string;
  /** The box's identity key (STK) the carriers are sealed to, from `/pods`. */
  stkHex: string;
  toEpoch: number;
  oldUmk: Uint8Array;
  newUmk: Uint8Array;
  adminRootSeed: Uint8Array;
  /** The account key before and after the change (the disk copy is sealed to the first and moves to the second). */
  oldIrkSeed: Uint8Array;
  newIrkSeed: Uint8Array;
  /** The families the server reports due (`/api/screens/account-key/status` rekeyDue). */
  families: readonly string[];
  /** Read headers for the account (after the change: a token the new account key minted). */
  readHeaders: () => Promise<Record<string, string>>;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

/**
 * Seals the disk copy on `.com` to the new account key (when there is one), then sends every due re-key through the
 * lane. Resolves what it did; throws on a refusal that is not "already done".
 */
export async function sendServerRekeys(o: ServerRekeyOptions): Promise<{ sent: RekeyFamily[]; diskCopy: "resealed" | "already" | "none" }> {
  const f = o.fetchImpl ?? fetch;
  const now = o.now ?? Date.now;
  const base = o.control.replace(/\/+$/, "");
  const d = o.serverDomain.toLowerCase();
  const C = await webappRekeyBuilders();
  const boxIdentityPub = unhex(o.stkHex);
  const newIrkPubHex = hex(ed25519.getPublicKey(o.newIrkSeed));

  let diskKey: Uint8Array | null = null;
  let diskCopy: "resealed" | "already" | "none" = "none";
  const wantsDisk = o.families.includes("disk");
  if (wantsDisk) {
    const r = await f(`${base}/api/server/${encodeURIComponent(d)}/sealed-luks-key`, { headers: await o.readHeaders(), signal: AbortSignal.timeout(30_000) });
    if (r.status !== 404) {
      if (!r.ok) throw new Error(`the disk copy on .com: HTTP ${r.status} ${(await r.text()).slice(0, 120)}`);
      const sealed = unhex(String(((await r.json()) as { sealedKey?: string }).sealedKey ?? ""));
      try {
        diskKey = C.openSealedToEd25519(sealed, o.oldIrkSeed);
      } catch {
        diskKey = C.openSealedToEd25519(sealed, o.newIrkSeed);
        diskCopy = "already";
      }
      if (diskCopy !== "already") {
        const again: Uint8Array = C.sealToBox(diskKey, unhex(newIrkPubHex));
        const confirm = { serverDomain: d, toEpoch: o.toEpoch, sealedKeyDigestHex: createHash("sha256").update(again).digest("hex"), issuedAt: now() };
        const res = await f(`${base}/api/server/${encodeURIComponent(d)}/sealed-luks-key/rekey`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            confirm,
            sealedKey: hex(again),
            signatureHex: C.signRekey(C.canonicalLuksRekeyConfirm(confirm), o.newIrkSeed),
            replacesDigestHex: createHash("sha256").update(sealed).digest("hex"),
          }),
          signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok && res.status !== 409) throw new Error(`the disk copy sealed again: HTTP ${res.status} ${(await res.text()).slice(0, 160)}`);
        diskCopy = res.ok ? "resealed" : "already";
      }
    }
  }

  const common = { serverDomain: d, toEpoch: o.toEpoch, boxIdentityPub, issuedAt: now(), adminRootSeed: o.adminRootSeed };
  const carriers: Array<{ family: RekeyFamily; carrier: unknown }> = [];
  if (o.families.includes("cgk")) carriers.push({ family: "cgk", carrier: C.buildCgkRekey({ ...common, cgk: deriveCGK(o.newUmk) }) });
  if (o.families.includes("swk")) {
    carriers.push({ family: "swk", carrier: C.buildSwkRekey({ ...common, oldSwk: deriveSWK({ seed: o.oldUmk }, d), newSwk: deriveSWK({ seed: o.newUmk }, d) }) });
  }
  if (wantsDisk && diskKey) carriers.push({ family: "disk", carrier: C.buildDiskRekey({ ...common, diskKey, newIrkSeed: o.newIrkSeed }) });
  diskKey?.fill(0);
  const sent: RekeyFamily[] = [];
  for (const c of carriers) {
    const r = await f(`${base}/api/server/${encodeURIComponent(d)}/rekey-deposit`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ deposit: c.carrier }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!r.ok && r.status !== 409) throw new Error(`the ${c.family} re-key: HTTP ${r.status} ${(await r.text()).slice(0, 160)}`);
    sent.push(c.family);
  }
  return { sent, diskCopy };
}

/** A co-manager's member key on `serverDomain` moved from the old account key's to the new one's. */
export function shareRolloverFor(o: { serverDomain: string; shareId: string; oldUmk: Uint8Array; newUmk: Uint8Array; attestation: AccountKeyAttestation; issuedAt?: number }): SignedRollover<ShareMemberRollover> {
  const old = deriveShareMemberKey({ seed: o.oldUmk }, o.shareId);
  const next = deriveShareMemberKey({ seed: o.newUmk }, o.shareId);
  const rollover = deriveShareRolloverKey({ seed: o.newUmk }, o.serverDomain, o.shareId);
  return signShareMemberRollover(
    { serverDomain: o.serverDomain, shareId: o.shareId, oldMemberPubHex: hex(old.publicKey), newMemberPubHex: hex(next.publicKey), rolloverKeyPubHex: hex(rollover.publicKey), issuedAt: o.issuedAt ?? Date.now() },
    { old, new: next, rollover },
    o.attestation,
  );
}

/** The rollover key for one share (what `.com` is asked to attest before the move is signed). */
export function shareRolloverKeyPub(newUmk: Uint8Array, serverDomain: string, shareId: string): string {
  return hex(deriveShareRolloverKey({ seed: newUmk }, serverDomain, shareId).publicKey);
}

/** A member's id for one app (`<creator>--<slug>` on `<account>.<apex>`) moved from the old account key's to the new one's. */
export function appAidRolloverFor(o: { accountZone: string; appRef: string; oldUmk: Uint8Array; newUmk: Uint8Array; attestation: AccountKeyAttestation; issuedAt?: number }): SignedRollover<AppAidRollover> {
  const old = deriveAppAccountId({ seed: o.oldUmk }, o.accountZone, o.appRef);
  const next = deriveAppAccountId({ seed: o.newUmk }, o.accountZone, o.appRef);
  const rollover = deriveAppRolloverKey({ seed: o.newUmk }, o.accountZone, o.appRef);
  return signAppAidRollover(
    { accountZone: o.accountZone, appRef: o.appRef, oldAidPubHex: hex(old.publicKey), newAidPubHex: hex(next.publicKey), rolloverKeyPubHex: hex(rollover.publicKey), issuedAt: o.issuedAt ?? Date.now() },
    { old, new: next, rollover },
    o.attestation,
  );
}

export function appRolloverKeyPub(newUmk: Uint8Array, accountZone: string, appRef: string): string {
  return hex(deriveAppRolloverKey({ seed: newUmk }, accountZone, appRef).publicKey);
}
