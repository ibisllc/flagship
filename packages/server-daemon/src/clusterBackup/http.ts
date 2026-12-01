/**
 * Cluster backup's owner routes (owner sessions only; companions and shares refused):
 *
 *   GET /api/screens/cluster-backup/held                                    → { copies: [...] }
 *   GET /api/screens/cluster-backup/held/<source>/<archiveId>/bundle?offset=N → ≤ 4 MiB of the `.flagship` file
 *
 * The copies are other servers' sealed backups; the apps download one and run the ordinary import
 * (docs/plans-and-backup-offer.md §10.3, "Restore").
 */
import type { PairedSessionGate } from "../alertInboxHttp.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import type { ClusterHolder } from "./holder.js";

const J = { "content-type": "application/json" } as const;
const HELD = "/api/screens/cluster-backup/held";
const BUNDLE = /^\/api\/screens\/cluster-backup\/held\/([a-z0-9.-]{1,253})\/([0-9a-f]{32})\/bundle$/;

export function buildClusterBackupHttp(deps: { holder: ClusterHolder; gate: PairedSessionGate }) {
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  return async (req: HttpRequest): Promise<HttpResponse | null> => {
    const [path, query = ""] = req.path.split("?", 2) as [string, string?];
    if (path !== HELD && !BUNDLE.test(path)) return null;
    const denied = deps.gate.check(req);
    if (denied) return denied;
    if (req.method !== "GET") return json(405, { error: "method not allowed" });
    if (path === HELD) {
      const copies = await deps.holder.list();
      return json(200, {
        copies: copies.map((c) => ({ source: c.source, archiveId: c.archiveId, createdAt: c.createdAt, bytes: c.bytes, sha256: c.sha256, refreshedAt: c.refreshedAt })),
      });
    }
    const m = BUNDLE.exec(path)!;
    const offset = Number(new URLSearchParams(query).get("offset") ?? "0");
    const got = await deps.holder.read(m[1]!, m[2]!, offset);
    if (!got) return json(404, { error: "no such copy here", code: "no-copy" });
    return {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "x-flagship-bundle-bytes": String(got.copy.bytes),
        "x-flagship-bundle-sha256": got.copy.sha256,
        "cache-control": "no-store",
      },
      body: got.bytes,
    };
  };
}
