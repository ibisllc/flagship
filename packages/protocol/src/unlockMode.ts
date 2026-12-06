/**
 * A server's unattended-start switch as a `change` (pq-suites.md §28.13, §30.7; Q01 P29c).
 *
 * `unlockMode: "lease"` is an admin's signed consent to unattended starts: apps holding `lease:<serverId>` deposit
 * leases the box opens by itself. "Require my phone each boot" is the kill switch: an admin-signed `change` sets the
 * server's `unlockMode` to `approve`. `unlockModeEdit` computes the next `servers` and `credentials` of that change;
 * `verifyHop` (`checkServersChange`) refuses any other edit of the server list, so a client cannot widen it by mistake.
 * What the switch does after it is accepted is the verifiers' own: `.com` drops every stored lease of the server, the
 * box refuses a lease while the projection says `approve` (§30.9), and keyd rotates `K_boot` so a lease already
 * opened elsewhere is dead (`wrapsForKeyd`).
 */
import type { AuthCredentialEntry, AuthServerEntry } from "./authState.js";

export class UnlockModeError extends Error {
  constructor(readonly code: "wrong-server" | "signer-unknown" | "no-change") {
    super(code);
    this.name = "UnlockModeError";
  }
}

const utf16Less = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The `servers` and `credentials` of the next `change` body after setting `serverId`'s `unlockMode` to `mode`.
 * `approve`: no credential keeps `lease:<serverId>` (a credential left with no permission is dropped, as a join
 * does). `lease`: the signing credential gains `lease:<serverId>`. Refuses an unknown server or signer and a mode the
 * server already has. The signer's `admin` permission is `verifyHop`'s to check.
 */
export function unlockModeEdit(
  body: { servers: readonly AuthServerEntry[]; credentials: readonly AuthCredentialEntry[] },
  serverId: string,
  mode: "approve" | "lease",
  signerCredId: string,
): { servers: AuthServerEntry[]; credentials: AuthCredentialEntry[] } {
  const server = body.servers.find((s) => s.serverId === serverId);
  if (!server) throw new UnlockModeError("wrong-server");
  if (server.unlockMode === mode) throw new UnlockModeError("no-change");
  if (!body.credentials.some((c) => c.id === signerCredId)) throw new UnlockModeError("signer-unknown");
  const lease = `lease:${serverId}`;
  const credentials: AuthCredentialEntry[] = [];
  for (const c of body.credentials) {
    let permissions = [...c.permissions];
    if (mode === "approve") permissions = permissions.filter((p) => p !== lease);
    else if (c.id === signerCredId && !permissions.includes(lease)) permissions = [...permissions, lease].sort(utf16Less);
    if (permissions.length === 0) continue;
    credentials.push({ ...c, permissions });
  }
  return { servers: body.servers.map((s) => (s.serverId === serverId ? { ...s, unlockMode: mode } : { ...s })), credentials };
}
