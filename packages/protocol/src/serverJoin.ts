/**
 * The server join (pq-suites.md §28.3 "change", q01-plan-v2 P47): the one place a `servers` entry enters the
 * authorization state. An admin credential signs a `change` whose `servers` carries the box's entry; this is the pure
 * part, the next `servers` and `credentials`. Whoever calls it must have authenticated the entry's keys on its own
 * (never on `.com`'s word): a key that differs from the one the state already names for the domain is refused unless
 * the caller says it is a replacement the owner made.
 */
import type { AuthCredentialEntry, AuthServerEntry, AuthStateBody } from "./authState.js";
import { parsePermission } from "./authState.js";

export class ServerJoinError extends Error {
  constructor(readonly code: "server-key-changed" | "signer-unknown") {
    super(code);
    this.name = "ServerJoinError";
  }
}

export interface ServerJoinOptions {
  /** The admin credential that signs the hop. */
  signer: string;
  /** The owner rebuilt or replaced this server (a new recipe for the name): another key may take the domain. */
  replace?: boolean;
}

export interface ServerJoinChange {
  servers: AuthServerEntry[];
  credentials: AuthCredentialEntry[];
}

const less = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const SERVER_FIELDS = ["serverId", "domain", "stkEd", "stkMldsa", "bootKeyId", "boxKemId", "custody", "unlockMode"] as const;

/**
 * The `servers` and `credentials` of the `change` that joins `entry`, or null when the state already holds exactly it.
 * A replaced server's id leaves every grant that named it (nothing granted to the old key passes to the new one). An
 * unattended-unlock server gives the signer `lease:<serverId>`, which no wildcard covers.
 */
export function serverJoinChange(
  body: Pick<AuthStateBody, "servers" | "credentials">,
  entry: AuthServerEntry,
  opts: ServerJoinOptions,
): ServerJoinChange | null {
  if (!body.credentials.some((c) => c.id === opts.signer)) throw new ServerJoinError("signer-unknown");
  const held = body.servers.find((s) => s.domain === entry.domain);
  if (held && held.serverId !== entry.serverId && !opts.replace) throw new ServerJoinError("server-key-changed");
  const gone = new Set(
    body.servers.filter((s) => s.domain === entry.domain && s.serverId !== entry.serverId).map((s) => s.serverId),
  );
  const servers = [...body.servers.filter((s) => s.domain !== entry.domain && s.serverId !== entry.serverId), { ...entry }].sort((a, b) =>
    less(a.serverId, b.serverId),
  );
  const lease = entry.unlockMode === "lease" ? `lease:${entry.serverId}` : null;
  const credentials: AuthCredentialEntry[] = [];
  for (const c of body.credentials) {
    let permissions = c.permissions.filter((p) => !gone.has(parsePermission(p)?.server ?? ""));
    if (lease && c.id === opts.signer && !permissions.includes(lease)) permissions = [...permissions, lease].sort(less);
    const shared = c.servers?.filter((s) => !gone.has(s));
    if (permissions.length === 0 || (shared && shared.length === 0)) continue;
    credentials.push({ ...c, permissions, ...(shared ? { servers: shared } : {}) });
  }
  const same =
    held !== undefined &&
    SERVER_FIELDS.every((k) => held[k] === entry[k]) &&
    (!lease || body.credentials.find((c) => c.id === opts.signer)!.permissions.includes(lease));
  return same ? null : { servers, credentials };
}
