/**
 * Identity rollovers on this box (docs/account-key-rotation.md "Other owners' servers"): the CA chain `.com`'s word
 * on a rollover key is checked under, and the check of the rollovers an app journal's `share` and `aid-rollover`
 * entries carry.
 */
import {
  parseSignedAppAidRollover,
  parseSignedShareMemberRollover,
  verifyRolloverAttestation,
  type CaTrustChain,
} from "@flagship/protocol";
import type { AccessEntry } from "../accessJournal.js";
import { caTrustChainFromFolder } from "../releaseVerifier.js";

/** The maintainer CA chain this box ships with; null when it can't be read (every attestation then fails closed). */
export function readCaChain(): CaTrustChain | null {
  try {
    return caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
  } catch {
    return null;
  }
}

/**
 * Whether every rollover a handed-over entry carries had `.com`'s word on its rollover key when it was made. Checked
 * at the rollover's own time: the server that took it checked it then, and an app's other servers apply it later.
 * The signatures are the applier's (TypeScript or the Rust access authority). Entries without rollovers pass.
 */
export function journalRolloversAttested(e: AccessEntry, chain: CaTrustChain | null, now = Date.now()): boolean {
  if (e.kind === "aid-rollover") {
    const r = parseSignedAppAidRollover(e.rollover);
    return r !== null && verifyRolloverAttestation(r, chain, now, { atStatementTime: true }).ok;
  }
  if (e.kind !== "share" || !e.rollovers?.length) return true;
  for (const raw of e.rollovers) {
    const r = parseSignedShareMemberRollover(raw);
    if (!r || !verifyRolloverAttestation(r, chain, now, { atStatementTime: true }).ok) return false;
  }
  return true;
}
