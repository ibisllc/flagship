/**
 * Restore authorizations (pq-suites.md §31.4, Q01 P24). A `server.restore` command, checked by the box command gate
 * (signer holds `restore-to:<this server>`, not revoked, fresh account state), names an archive, its digest and the
 * digest of the key envelope that will open it. The box notes it here; the restore commit (a server made to restore, or
 * a restore-merge into a running one) takes it once, only for the very archive and envelope it names, and only if the
 * envelope's sender is the credential that signed the command.
 */
import type { Command } from "@flagship/protocol";
import type { CommandExecution } from "../commandRoute.js";

export interface RestoreAuthorization {
  archiveId: string;
  archiveDigest: string;
  keyEnvelopeDigest: string;
  /** The credential that signed the command. */
  signer: string;
  expiresAt: number;
}

/**
 * How long a noted command authorizes the commit. It outlasts the command's own ten minutes on purpose (§31.8): the
 * data file is uploaded after the command, and a backup takes longer than that to send. It is single use, bound to the
 * archive, the data digest and the key envelope, and re-checked against the box's head when taken (`holds`).
 */
export const RESTORE_AUTH_TTL_MS = 24 * 3_600_000;
const MAX_HELD = 4;

export class RestoreAuthorizations {
  #held: RestoreAuthorization[] = [];
  /**
   * `holds(signer)`: whether the credential that signed the command still holds `restore-to` this server on the box's
   * effective head; a credential revoked or narrowed since the command was noted authorizes nothing. Unset: always.
   */
  #holds: (signer: string) => boolean;
  constructor(
    private readonly now: () => number = Date.now,
    holds: (signer: string) => boolean = () => true,
  ) {
    this.#holds = holds;
  }

  /** The daemon sets it once the box's head and own server id are known. */
  setHolds(holds: (signer: string) => boolean): void {
    this.#holds = holds;
  }

  /** The executor for `server.restore`. */
  note = async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { archiveId: string; archiveDigest: string; keyEnvelopeDigest: string };
    const t = this.now();
    this.#held = this.#held.filter((a) => a.expiresAt > t && a.archiveId !== p.archiveId);
    this.#held.push({ archiveId: p.archiveId, archiveDigest: p.archiveDigest, keyEnvelopeDigest: p.keyEnvelopeDigest, signer: cmd.signer, expiresAt: t + RESTORE_AUTH_TTL_MS });
    if (this.#held.length > MAX_HELD) this.#held.shift();
    return { outcome: { authorized: true, archiveId: p.archiveId } };
  };

  /** Takes (consumes) the authorization for this archive, digest and envelope; null when there is none. */
  take(archiveId: string, archiveDigest: string, keyEnvelopeDigest: string): RestoreAuthorization | null {
    const t = this.now();
    const at = this.#held.findIndex((a) => a.archiveId === archiveId && a.archiveDigest === archiveDigest && a.keyEnvelopeDigest === keyEnvelopeDigest && a.expiresAt > t);
    if (at < 0) return null;
    const [a] = this.#held.splice(at, 1);
    return a && this.#holds(a.signer) ? a : null;
  }
}
