/**
 * Moving an account's servers to its new name (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
 *
 * A rename (`flagship/name-change/v1`, nameDibs.ts) moves every server `<server>.<old>.<apex>` to
 * `<server>.<new>.<apex>`. Nothing new is signed for the move: the box takes the owner's own rename order, signed under
 * the account's admin authority (admin root when pinned, else the IRK), verifies it under the authority it pins, and
 * works out its new name itself with {@link renamedServerDomain}. `.com` only carries the orders. A box that was off
 * through several renames gets the chain (`a → b`, `b → c`) and walks it with {@link walkRenameChain}: every hop must
 * start where the one before ended, and the first must start at the box's own account.
 *
 * Vectors: `test-vectors/name-change/vectors.json` (`tools/name-change-vectors.ts`).
 */
import type { NameChange } from "./nameDibs.js";

const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function cleanApex(apex: string): string {
  return apex.trim().toLowerCase().replace(/^\./, "").replace(/\.$/, "");
}

/** The account label of a server name `<server>.<account>.<apex>` (exactly one server label), else null. */
export function serverAccountLabel(serverDomain: string, dataApex: string): { server: string; account: string } | null {
  if (typeof serverDomain !== "string" || typeof dataApex !== "string") return null;
  const host = serverDomain.trim().toLowerCase().replace(/\.$/, "");
  const apex = cleanApex(dataApex);
  if (!apex || !host.endsWith(`.${apex}`)) return null;
  const labels = host.slice(0, host.length - apex.length - 1).split(".");
  if (labels.length !== 2 || !labels.every((l) => DNS_LABEL.test(l))) return null;
  return { server: labels[0]!, account: labels[1]! };
}

/**
 * The server's name after its account moved from `oldUsername` to `newUsername`: `<server>.<new>.<apex>`. Null when
 * the name is not one of `oldUsername`'s servers (another account's, an app host, a name outside the apex).
 */
export function renamedServerDomain(serverDomain: string, oldUsername: string, newUsername: string, dataApex: string): string | null {
  const parts = serverAccountLabel(serverDomain, dataApex);
  const oldName = String(oldUsername).toLowerCase();
  const newName = String(newUsername).toLowerCase();
  if (!parts || parts.account !== oldName || !DNS_LABEL.test(newName) || newName === oldName) return null;
  return `${parts.server}.${newName}.${cleanApex(dataApex)}`;
}

/** One committed rename as `.com` carries it to a box: the owner's order and its signature (128 hex). */
export interface RenameHop {
  request: NameChange;
  /** The command's Ed25519 half (kept with the rename history). */
  signatureHex: string;
  /** The `com.account-rename` command `.com` ran (pq-suites.md §29.5); the box verifies it on its own state. */
  command?: unknown;
}

export type RenameChainResult =
  | { ok: true; serverDomain: string; username: string; hops: number }
  | { ok: false; reason: "empty" | "not-this-account" | "broken-chain" | "bad-hop" | "signature" | "not-this-box" };

/**
 * Walks a chain of renames from the box's own name. `verify(hop)` checks one hop's signature under the authority the
 * box pins (the account's admin authority does not change with its name). The account's AID is the same in every hop.
 */
export function walkRenameChain(
  serverDomain: string,
  dataApex: string,
  hops: readonly RenameHop[],
  verify: (hop: RenameHop) => boolean,
): RenameChainResult {
  if (!Array.isArray(hops) || hops.length === 0) return { ok: false, reason: "empty" };
  const start = serverAccountLabel(serverDomain, dataApex);
  if (!start) return { ok: false, reason: "not-this-box" };
  let domain = serverDomain.trim().toLowerCase();
  let account = start.account;
  let aid: string | null = null;
  for (const [i, hop] of hops.entries()) {
    const r = hop?.request;
    if (
      !r ||
      typeof r.oldUsername !== "string" ||
      typeof r.newUsername !== "string" ||
      typeof r.aidPubHex !== "string" ||
      !/^[0-9a-f]{64}$/.test(r.aidPubHex) ||
      typeof r.issuedAt !== "number" ||
      typeof hop.signatureHex !== "string" ||
      !/^[0-9a-f]{128}$/.test(hop.signatureHex)
    ) {
      return { ok: false, reason: "bad-hop" };
    }
    if (r.oldUsername.toLowerCase() !== account) return { ok: false, reason: i === 0 ? "not-this-account" : "broken-chain" };
    if (aid !== null && r.aidPubHex !== aid) return { ok: false, reason: "broken-chain" };
    const next = renamedServerDomain(domain, r.oldUsername, r.newUsername, dataApex);
    if (!next) return { ok: false, reason: "bad-hop" };
    if (!verify(hop)) return { ok: false, reason: "signature" };
    aid = r.aidPubHex;
    domain = next;
    account = r.newUsername.toLowerCase();
  }
  return { ok: true, serverDomain: domain, username: account, hops: hops.length };
}
