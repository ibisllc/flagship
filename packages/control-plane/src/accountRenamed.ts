// After a rename, the account's other devices and its servers still know the old name
// (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
//
//   GET  /api/accounts/:old/renamed   a device of the account, signed with its device key for the OLD name (the
//                                    directory request it already signs), learns the current name
//   POST /api/server/:host/rename    a box of the account, signed with its box key (the box read-token request for
//                                    its OLD name), gets the owner's signed rename orders from its own account on
//
// Both answer only the account's own device or box, and otherwise exactly what an unknown name answers
// (`404 account-not-found`): no public "old name → new name" record exists, and a deleted account and a renamed one look
// the same to anyone else. A name can change hands after its 30-day hold, so every rename away from the name is tried
// and the chain is followed only while the account id (AID) stays the same.

import {
  renamedServerDomain,
  serverAccountLabel,
  verifyAccountDirectoryRequestFast,
  verifyBoxReadTokenRequestFast,
  type AccountDirectoryRequest,
  type BoxReadTokenRequest,
  type NameChange,
  type RenameHop,
} from "@flagship/protocol";
import type { DeviceIdentityStorage, NameChangeRecord, NameChangeStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
import type { DirectoryAuthorization } from "./accountDirectory.js";
import { hexToBytes } from "./hex.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

/** The longest chain followed: one rename per 30 days, so a year away from the account. */
export const MAX_RENAME_HOPS = 12;

export interface AccountRenamedDeps {
  usernames: UsernameStorage;
  nameChanges: Pick<NameChangeStorage, "fromName">;
  identities?: Pick<DeviceIdentityStorage, "get">;
  servers?: Pick<ServerStorage, "get">;
  now?: () => number;
  freshnessMs?: number;
  /** The data apex the account's servers live under (`flagship.services`). */
  apex?: string;
}

function notFound(): HandlerResponseWithHeaders {
  return { status: 404, body: { error: "account-not-found", code: "account-not-found" } };
}

/**
 * Every chain of renames from `oldName` that ends at a live account with the same AID, newest first. Each is the list
 * of renames, oldest first.
 */
export async function renameChainsFrom(deps: Pick<AccountRenamedDeps, "usernames" | "nameChanges">, oldName: string): Promise<NameChangeRecord[][]> {
  const out: NameChangeRecord[][] = [];
  for (const first of await deps.nameChanges.fromName(oldName.toLowerCase())) {
    const chain = [first];
    let at = first;
    let live = false;
    for (let i = 0; i < MAX_RENAME_HOPS; i++) {
      const rec = await deps.usernames.get(at.newUsername);
      if (rec && rec.aidPubHex && rec.aidPubHex.toLowerCase() === first.aidPubHex.toLowerCase()) {
        live = true;
        break;
      }
      // Renamed again: the next hop is this account's rename away from the name it reached, after this one.
      const next = (await deps.nameChanges.fromName(at.newUsername)).find(
        (r) => r.aidPubHex === first.aidPubHex && r.at >= at.at,
      );
      if (!next) break;
      chain.push(next);
      at = next;
    }
    if (live) out.push(chain);
  }
  return out;
}

/** `GET /api/accounts/:old/renamed` with the device's directory headers, signed for `:old`. */
export async function handleAccountRenamed(
  deps: AccountRenamedDeps,
  oldName: string,
  auth: DirectoryAuthorization | undefined,
  path: string,
): Promise<HandlerResponseWithHeaders> {
  const name = oldName.toLowerCase();
  const r = auth?.request;
  if (
    !deps.identities ||
    !r ||
    typeof auth.signature !== "string" ||
    typeof r.accountId !== "string" ||
    r.accountId.toLowerCase() !== name ||
    r.method !== "GET" ||
    r.path !== path ||
    typeof r.deviceId !== "string" ||
    typeof r.signerPubHex !== "string" ||
    typeof r.requestId !== "string" ||
    typeof r.issuedAt !== "number"
  ) {
    return notFound();
  }
  const now = (deps.now ?? Date.now)();
  if (Math.abs(now - r.issuedAt) > (deps.freshnessMs ?? 5 * 60_000)) return notFound();
  // A live account under the name answers for itself (its own routes); this route is only for a name that moved.
  if (await deps.usernames.get(name)) return notFound();
  if (!(await verifyAccountDirectoryRequestFast(r as AccountDirectoryRequest, auth.signature, hexToBytes(r.signerPubHex.toLowerCase())))) {
    return notFound();
  }
  for (const chain of await renameChainsFrom(deps, name)) {
    const current = chain[chain.length - 1]!.newUsername;
    const device = await deps.identities.get(current, r.deviceId.toLowerCase());
    if (!device || device.revokedAt !== null || device.devicePubHex !== r.signerPubHex.toLowerCase()) continue;
    return ok({
      renamed: true,
      oldUsername: name,
      username: current,
      /** Every name on the way, oldest first: profile records sealed under an older name still open with it. */
      names: [name, ...chain.map((h) => h.newUsername)],
    });
  }
  return notFound();
}

function hopOf(rec: NameChangeRecord): RenameHop | null {
  if (!rec.requestJson || !rec.signatureHex) return null;
  try {
    const { command, ...rest } = JSON.parse(rec.requestJson) as NameChange & { command?: unknown };
    const request: NameChange = { aidPubHex: rest.aidPubHex, oldUsername: rest.oldUsername, newUsername: rest.newUsername, issuedAt: rest.issuedAt };
    return { request, signatureHex: rec.signatureHex, ...(command !== undefined ? { command } : {}) };
  } catch {
    return null;
  }
}

/** `POST /api/server/:host/rename` — `{ box, signature }`, the box's read-token request for its own (old) name. */
export async function handleServerRename(
  deps: AccountRenamedDeps,
  host: string,
  body: { box?: Partial<BoxReadTokenRequest>; signature?: unknown } | undefined,
): Promise<HandlerResponseWithHeaders> {
  const apex = deps.apex ?? "flagship.services";
  const domain = host.toLowerCase();
  const box = body?.box;
  const parts = serverAccountLabel(domain, apex);
  if (
    !deps.servers ||
    !parts ||
    !box ||
    typeof body?.signature !== "string" ||
    typeof box.username !== "string" ||
    typeof box.serverDomain !== "string" ||
    typeof box.stkPubHex !== "string" ||
    !/^[0-9a-f]{64}$/.test(box.stkPubHex) ||
    typeof box.issuedAt !== "number" ||
    typeof box.nonceHex !== "string" ||
    box.serverDomain.toLowerCase() !== domain ||
    box.username.toLowerCase() !== parts.account
  ) {
    return notFound();
  }
  const now = (deps.now ?? Date.now)();
  if (Math.abs(now - box.issuedAt) > (deps.freshnessMs ?? 5 * 60_000)) return notFound();
  if (await deps.usernames.get(parts.account)) return notFound();
  if (!(await verifyBoxReadTokenRequestFast(box as BoxReadTokenRequest, body.signature, hexToBytes(box.stkPubHex)))) return notFound();
  for (const chain of await renameChainsFrom(deps, parts.account)) {
    const hops = chain.map(hopOf);
    if (hops.some((h) => h === null)) continue;
    let target = domain;
    for (const h of chain) target = renamedServerDomain(target, h.oldUsername, h.newUsername, apex) ?? target;
    // The box is known under its old name or, once the rename moved it, under the new one: its key must match.
    const row = (await deps.servers.get(target)) ?? (await deps.servers.get(domain));
    if (!row || row.revokedAt || row.identityPubKeyHex.toLowerCase() !== box.stkPubHex) continue;
    return ok({
      renamed: true,
      serverDomain: target,
      username: chain[chain.length - 1]!.newUsername,
      hops: hops as RenameHop[],
    });
  }
  return notFound();
}
