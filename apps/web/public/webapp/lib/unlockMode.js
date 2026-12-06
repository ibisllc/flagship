// A server's unattended-start switch as a `change` (pq-suites.md §28.13, §30.7; Q01 P29c). Port of
// packages/protocol/src/unlockMode.ts; packages/protocol/test-vectors/unlock-mode pins both. The recovery window keeps
// a byte-identical copy (its lib/).
//
//   unlockModeEdit   the next `servers` and `credentials` of a change that sets one server's unlockMode: "approve" is
//                    "Require my phone each boot" (no credential keeps `lease:<server>`), "lease" is an admin's consent
//                    to unattended starts (the signer gains `lease:<server>`).

export class UnlockModeError extends Error {
  constructor(code) {
    super(code);
    this.name = "UnlockModeError";
    this.code = code;
  }
}

const utf16Less = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

export function unlockModeEdit(body, serverId, mode, signerCredId) {
  const server = body.servers.find((s) => s.serverId === serverId);
  if (!server) throw new UnlockModeError("wrong-server");
  if (server.unlockMode === mode) throw new UnlockModeError("no-change");
  if (!body.credentials.some((c) => c.id === signerCredId)) throw new UnlockModeError("signer-unknown");
  const lease = `lease:${serverId}`;
  const credentials = [];
  for (const c of body.credentials) {
    let permissions = [...c.permissions];
    if (mode === "approve") permissions = permissions.filter((p) => p !== lease);
    else if (c.id === signerCredId && !permissions.includes(lease)) permissions = [...permissions, lease].sort(utf16Less);
    if (permissions.length === 0) continue;
    credentials.push({ ...c, permissions });
  }
  return { servers: body.servers.map((s) => (s.serverId === serverId ? { ...s, unlockMode: mode } : { ...s })), credentials };
}
