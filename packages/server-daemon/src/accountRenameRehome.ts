/**
 * The box follows its account to a new name (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
 *
 * After a rename `.com` answers the box's account reads with `404 account-not-found`, exactly as for a deleted account.
 * So when the account-gone gate first holds (and once at start-up, for a box that was off through the rename) the box
 * asks `POST /api/server/<its name>/rename`, signed with its box key for its own name. `.com` answers only this box,
 * with the account's renames from the box's account on, each carrying the `com.account-rename` command `.com` ran
 * (pq-suites.md §29.5). The box takes them only on the account's word: each command is verified against the
 * authorization state the box holds (`verifyRelayedComCommand`: the signer, `order:lifecycle` and the hybrid
 * signature under the state the command names, Q01 P05R), its `from`/`to`/`issuedAt` must be the hop's, the chain must
 * start at the box's own account, and the box works out its new name itself (`walkRenameChain`). `.com`'s own
 * `serverDomain` must agree, or nothing moves. A box without an authorization state follows no rename.
 *
 * The move reuses transfer-a-box's re-home marker (transferRehomeConsumer.ts): the marker names the new canonical and
 * the account's (unchanged) owner IRK, with no admin field, so the boot path serves under the new name, the A′ cert
 * logic re-issues the certificate for `[<server>.<new>, *.<server>.<new>]`, and the entitlement self-heal asks the
 * owner's phone for an entitlement under the new canonical through the box request inbox. The daemon then restarts
 * into it. An offline box does the same on its next start.
 */
import { walkRenameChain, signBoxReadTokenRequest, type Bytes, type RenameHop } from "@flagship/protocol";
import { randomBytes } from "node:crypto";
import { writeFileDurable } from "./durableFile.js";
import { readRehomeMarker, type RehomeMarker } from "./transferRehomeConsumer.js";

export interface CheckRenameOptions {
  /** The box's live canonical (`<server>.<account>.<apex>`). */
  serverDomain: string;
  dataApex: string;
  controlPlaneBaseUrl: string;
  /** The re-home marker (shared with transfer-a-box). */
  markerPath: string;
  boxPublicKey: () => Bytes;
  signAsBox: (msg: Bytes) => Bytes;
  /** The config-pinned owner IRK: unchanged by a rename, carried into the marker. */
  ownerIrkPub: Uint8Array;
  /**
   * The account's `com.account-rename` command checked against the box's authorization state (the holder's
   * `verifyRelayedComCommand`); null while the box holds no state (then no rename is followed).
   */
  verifyCommand: () => ((command: unknown) => string) | null;
  fetchImpl?: typeof fetch;
  now?: () => number;
  onLog?: (m: string) => void;
}

export type RenameOutcome =
  | { moved: true; marker: RehomeMarker }
  | { moved: false; reason: "not-renamed" | "already-current" | "refused" | "error" };

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** The hop's command is the account's `com.account-rename` for exactly this hop, and verifies on the box's state. */
export function renameHopVerifies(hop: RenameHop, verify: (command: unknown) => string, log: (m: string) => void = () => {}): boolean {
  const c = hop.command as { op?: unknown; issuedAt?: unknown; payload?: { from?: unknown; to?: unknown }; sig?: { ed?: unknown } } | undefined;
  if (!c || typeof c !== "object" || c.op !== "com.account-rename") return false;
  const from = c.payload?.from;
  const to = c.payload?.to;
  if (typeof from !== "string" || typeof to !== "string") return false;
  if (from.toLowerCase() !== hop.request.oldUsername.toLowerCase() || to.toLowerCase() !== hop.request.newUsername.toLowerCase()) return false;
  if (c.issuedAt !== hop.request.issuedAt || c.sig?.ed !== hop.signatureHex) return false;
  const v = verify(c);
  if (v !== "ok") log(`[rename] the rename command was refused: ${v}`);
  return v === "ok";
}

/** One check: ask `.com`, verify the owner's orders, write the marker. Never throws. */
export async function checkAndRecordRename(opts: CheckRenameOptions): Promise<RenameOutcome> {
  const log = opts.onLog ?? (() => {});
  const fetchImpl = opts.fetchImpl ?? fetch;
  const domain = opts.serverDomain.toLowerCase();
  const account = domain.split(".")[1] ?? "";
  const box = {
    username: account,
    serverDomain: domain,
    stkPubHex: hex(opts.boxPublicKey()),
    issuedAt: (opts.now ?? Date.now)(),
    nonceHex: randomBytes(16).toString("hex"),
  };
  let body: { serverDomain?: unknown; username?: unknown; hops?: unknown };
  try {
    const signature = signBoxReadTokenRequest(box, opts.signAsBox);
    const base = opts.controlPlaneBaseUrl.replace(/\/+$/, "");
    const res = await fetchImpl(`${base}/api/server/${encodeURIComponent(domain)}/rename`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ box, signature }),
      signal: AbortSignal.timeout(20_000),
    });
    if (res.status === 404) return { moved: false, reason: "not-renamed" };
    if (!res.ok) {
      log(`[rename] .com answered ${res.status}`);
      return { moved: false, reason: "error" };
    }
    body = (await res.json()) as typeof body;
  } catch (e) {
    log(`[rename] check failed: ${(e as Error).message}`);
    return { moved: false, reason: "error" };
  }
  const verify = opts.verifyCommand();
  if (!verify) {
    log("[rename] .com reports a rename, but this server holds no authorization state to check it against");
    return { moved: false, reason: "refused" };
  }
  const hops = Array.isArray(body.hops) ? (body.hops as RenameHop[]) : [];
  const walked = walkRenameChain(domain, opts.dataApex, hops, (hop) => renameHopVerifies(hop, verify, log));
  if (!walked.ok) {
    log(`[rename] refused the rename .com reported: ${walked.reason}`);
    return { moved: false, reason: "refused" };
  }
  if (typeof body.serverDomain !== "string" || body.serverDomain.toLowerCase() !== walked.serverDomain) {
    log("[rename] .com's new name differs from the one the owner's orders give; refusing");
    return { moved: false, reason: "refused" };
  }
  const existing = await readRehomeMarker(opts.markerPath);
  if (existing?.newServerDomain === walked.serverDomain) return { moved: false, reason: "already-current" };
  const marker: RehomeMarker = {
    newServerDomain: walked.serverDomain,
    acquirerUsername: walked.username,
    acquirerIrkPubHex: hex(opts.ownerIrkPub),
    oldServerDomain: domain,
    claimedAt: hops[hops.length - 1]!.request.issuedAt,
  };
  try {
    await writeFileDurable(opts.markerPath, JSON.stringify(marker));
  } catch (e) {
    log(`[rename] could not write the marker: ${(e as Error).message}`);
    return { moved: false, reason: "error" };
  }
  log(`[rename] the account was renamed: ${domain} → ${walked.serverDomain}; serving under it after a restart`);
  return { moved: true, marker };
}

export interface RenameWatcher {
  /** Check now (start-up, or the account-gone gate just closed). One check at a time. */
  check(): Promise<RenameOutcome>;
}

/** Checks on demand, one at a time, and asks for the restart once the marker is written. */
export function buildRenameWatcher(opts: CheckRenameOptions & { onMoved: (m: RehomeMarker) => void }): RenameWatcher {
  let running: Promise<RenameOutcome> | null = null;
  let moved = false;
  return {
    check() {
      if (moved) return Promise.resolve({ moved: false, reason: "already-current" } as const);
      running ??= checkAndRecordRename(opts)
        .then((out) => {
          if (out.moved) {
            moved = true;
            opts.onMoved(out.marker);
          }
          return out;
        })
        .finally(() => {
          running = null;
        });
      return running;
    },
  };
}
