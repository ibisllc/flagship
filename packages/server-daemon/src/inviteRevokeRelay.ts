/**
 * After this box runs an admin's `members.invite-withdraw`, `.com` must stop redeeming the link. The box relays the
 * revoke under its STK and keeps it on disk until `.com` has it, so an outage can't lose it.
 */
import { readFile } from "node:fs/promises";
import { signServiceInviteBoxRevoke, type Keypair } from "@flagship/protocol";
import { keepCorruptAside, withFileLock } from "./durableFile.js";

export interface InviteRevokeRelayOptions {
  path: string;
  controlPlaneBaseUrl: string;
  username: string;
  serverDomain: string;
  stk: Keypair;
  fetchImpl?: typeof fetch;
  now?: () => number;
  intervalMs?: number;
  log?: (m: string) => void;
}

export function buildInviteRevokeRelay(opts: InviteRevokeRelayOptions) {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? (() => Date.now());
  const username = opts.username.toLowerCase();
  const serverDomain = opts.serverDomain.toLowerCase();
  let timer: ReturnType<typeof setInterval> | null = null;

  async function load(): Promise<string[]> {
    let text: string;
    try {
      text = await readFile(opts.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw e;
    }
    try {
      const v = JSON.parse(text) as unknown;
      if (Array.isArray(v) && v.every((x) => typeof x === "string")) return v as string[];
      throw new Error("not a list of invite ids");
    } catch (e) {
      await keepCorruptAside(opts.path, e, "withdrawn links waiting to reach .com are lost");
      return [];
    }
  }

  const update = (change: (ids: string[]) => string[]) =>
    withFileLock(opts.path, async (write) => write(JSON.stringify(change(await load()))));

  async function send(inviteId: string): Promise<boolean> {
    const issuedAt = now();
    const signature = Buffer.from(signServiceInviteBoxRevoke({ username, serverDomain, inviteId, issuedAt }, opts.stk)).toString("hex");
    try {
      const res = await fetchImpl(`${opts.controlPlaneBaseUrl}/api/users/${encodeURIComponent(username)}/service-invites/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ request: { inviteId, issuedAt }, signature, serverDomain }),
      } as RequestInit);
      // 404: `.com` has no such invite, so there is nothing left to stop.
      if (res.ok || res.status === 404) return true;
      opts.log?.(`[invites] .com refused a withdraw (${res.status}); will retry`);
    } catch {
      /* offline: the next pass retries */
    }
    return false;
  }

  async function flush(): Promise<void> {
    for (const id of await load()) {
      if (await send(id)) await update((ids) => ids.filter((x) => x !== id));
    }
  }

  return {
    /** Records the withdraw before returning; sending happens behind it. */
    async add(inviteId: string): Promise<void> {
      await update((ids) => (ids.includes(inviteId) ? ids : [...ids, inviteId]));
      void flush().catch((e) => opts.log?.(`[invites] withdraw relay failed: ${(e as Error).message}`));
    },
    flush,
    start(): void {
      if (timer) return;
      void flush().catch(() => {});
      timer = setInterval(() => void flush().catch(() => {}), opts.intervalMs ?? 60_000);
      if (typeof timer.unref === "function") timer.unref();
    },
    stop(): void {
      if (timer) clearInterval(timer);
      timer = null;
    },
  };
}
