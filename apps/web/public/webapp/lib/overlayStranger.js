// The owner's opt-in for showing strangers a direct path (docs/overlay-network.md §10). A path
// other than the relay shows each side the other's network address; people outside the account
// get one only while this is on. One sensitive order per server, signed by an admin device:
//
//   flagship/overlay-stranger-direct/v1|<serverDomain>|<on|off>|<issuedAt>
//
// Port of packages/protocol/src/overlayPunch.ts (the order only). Must pass
// packages/protocol/test-vectors/overlay/punch.json (strangerOrder).

import { sensitiveHybridSigner, signedParts } from "./adminSigning.js";
import { bytesToHex } from "../keystore.js";
import { getSession } from "./state.js";

export const TAG_OVERLAY_STRANGER = "flagship/overlay-stranger-direct/v1";
export const STRANGER_DIRECT_PATH = "/api/screens/overlay/stranger-direct";

export function canonicalOverlayStrangerOrder(o) {
  const domain = String(o?.serverDomain ?? "");
  if (!domain || domain.includes("|") || !Number.isSafeInteger(o?.issuedAt) || o.issuedAt <= 0) throw new Error("overlay-stranger order: bad field");
  return new TextEncoder().encode([TAG_OVERLAY_STRANGER, domain, o.enabled ? "on" : "off", String(o.issuedAt)].join("|"));
}

/** `{order, signatureHex, pqSignature?}` signed with the sensitive-order key (admin root; the IRK only where none is pinned). */
export async function signOverlayStrangerOrder(order, deps = {}) {
  const umk = deps.umk ?? getSession()?.umk;
  if (!umk) throw Object.assign(new Error("locked"), { code: "locked" });
  const sign = deps.sign ?? sensitiveHybridSigner();
  const { signature, pqSignature } = signedParts(await sign(umk, canonicalOverlayStrangerOrder(order)));
  return { order, signatureHex: bytesToHex(signature), ...(pqSignature ? { pqSignature } : {}) };
}
