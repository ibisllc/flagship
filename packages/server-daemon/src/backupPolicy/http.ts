/**
 * The server page's backup policy:
 *
 *   GET /api/screens/backup-policy  → { policy, cap, peer, cluster, vault }  (owner sessions; companions refused)
 *   `server.backup-policy` { policy, limitBytes, vault }  (a command; commandRoute.ts)
 *
 * `peer` is whatever the peer engine reports while the policy is "peer"
 * (null otherwise, or until an engine is plugged in with setPeerStatus).
 */
import type { BackupPolicyKind, Command } from "@flagship/protocol";
import { CommandEffectError } from "../commandRoute.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import { formatGb, limitFor, type BackupCap } from "./cap.js";
import type { BackupPolicyStore } from "./policy.js";

export const BACKUP_POLICY_PATH = "/api/screens/backup-policy";

const J = { "content-type": "application/json" } as const;

export function isBackupPolicyPath(path: string): boolean {
  return path === BACKUP_POLICY_PATH;
}

export function buildBackupPolicyHttp(deps: {
  policy: BackupPolicyStore;
  cap: BackupCap;
  /**
   * May a server choose the Peer policy? The wiring answers from FLAGSHIP_PEER_BACKUP (off at GA:
   * no live cross-account restore has run). A server already on Peer is left alone. Omitted = yes.
   */
  peerAllowed?: () => boolean;
  note?: (kind: string, detail: string, ok?: boolean) => void;
}) {
  let peerStatus: (() => Promise<unknown>) | null = null;
  let clusterStatus: (() => Promise<unknown>) | null = null;
  let vaultStatus: (() => Promise<unknown>) | null = null;
  const ask = async (fn: (() => Promise<unknown>) | null) => {
    if (!fn) return null;
    try {
      return (await fn()) ?? null;
    } catch {
      return null;
    }
  };
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });

  async function view() {
    const policy = deps.policy.current();
    let peer: unknown = null;
    if (policy.policy === "peer" && peerStatus) {
      try {
        peer = (await peerStatus()) ?? null;
      } catch {
        peer = null;
      }
    }
    const cluster = policy.policy === "cluster" ? await ask(clusterStatus) : null;
    const vault = policy.vault ? await ask(vaultStatus) : null;
    return { policy, cap: deps.cap.view(), peer, cluster, vault };
  }

  const LABEL = { phone: "Phone-side backups", peer: "Peer-distributed backups", cluster: "Your servers back each other up", none: "No backups" } as const;

  return {
    /** The peer engine's status for the server page (one provider). */
    setPeerStatus(fn: (() => Promise<unknown>) | null): void {
      peerStatus = fn;
    },
    /** Cluster backup's status (null unless the policy is cluster). */
    setClusterStatus(fn: (() => Promise<unknown>) | null): void {
      clusterStatus = fn;
    },
    /** The vault's status (null unless the vault is on). */
    setVaultStatus(fn: (() => Promise<unknown>) | null): void {
      vaultStatus = fn;
    },
    /**
     * The effect of a verified `server.backup-policy` command: refuses a policy this server can't take now
     * (`over-backup-limit`, `peer-backup-not-available`, with the sentence), else holds it.
     */
    async apply(cmd: Command) {
      const p = cmd.payload as { policy: BackupPolicyKind; limitBytes: number; vault: boolean };
      const before = deps.policy.current().policy;
      const beforeVault = deps.policy.current().vault;
      if (before !== "peer" && p.policy === "peer" && deps.peerAllowed && !deps.peerAllowed()) {
        throw new CommandEffectError("peer-backup-not-available", "Backups on other servers aren't available yet. Choose another policy.");
      }
      // A policy whose limit the server is already over can't be chosen.
      const used = deps.cap.usedBytes();
      if (used !== null) {
        const limit = limitFor({ policy: p.policy, phoneReserveBytes: p.limitBytes }, deps.cap.diskBytes());
        if (limit !== null && used > limit) {
          const sentence =
            p.policy === "phone"
              ? `This server holds ${formatGb(used)} of app data, more than the ${formatGb(limit)} your device would keep. Reserve at least ${formatGb(used)} on that device, or remove apps or data first.`
              : p.policy === "cluster"
                ? `This server holds ${formatGb(used)} of app data, more than a third of its disk (${formatGb(limit)}), which is all a server may use when your servers back each other up. Remove apps or data first, or choose another policy.`
                : `This server holds ${formatGb(used)} of app data, more than a third of its disk (${formatGb(limit)}), which is all a server may use with peer backups. Remove apps or data first, or choose another policy.`;
          throw new CommandEffectError("over-backup-limit", sentence);
        }
      }
      const refused = await deps.policy.adoptVerified({ policy: p.policy, phoneReserveBytes: p.limitBytes, vault: p.vault, issuedAt: cmd.issuedAt });
      if (refused) throw new CommandEffectError(/malformed/.test(refused) ? "bad-encoding" : "stale-backup-policy", refused);
      await deps.cap.refresh();
      const now = deps.policy.current();
      if (now.policy !== before && now.policy !== "unset") deps.note?.("server.backup.policy", `Backup policy: ${LABEL[now.policy]}.`);
      if (now.vault !== beforeVault) deps.note?.("server.backup.vault", now.vault ? "Off-site copies go to Flagship Vault." : "Off-site copies to Flagship Vault are off.");
      return { policy: now.policy, vault: now.vault };
    },
    async handle(path: string, method: string, _req: HttpRequest, ctx: { companion: boolean }): Promise<HttpResponse | null> {
      if (!isBackupPolicyPath(path)) return null;
      if (ctx.companion) return json(403, { error: "companion sessions can't see or change the backup policy: open your owner app", code: "companion-write-not-allowed" });
      if (method !== "GET") return json(405, { error: "method not allowed" });
      return json(200, await view());
    },
  };
}

export type BackupPolicyHttp = ReturnType<typeof buildBackupPolicyHttp>;
