/**
 * The boot unlock's private relay (docs/outbound-proxy.md "Disk unlock at boot"). While the server has an outbound
 * proxy, it keeps `/boot/flagship-ohttp` (the relay URLs and the gateway's key configuration, both public) on the
 * live boot partition, which the initramfs unlock reads at the next start; without a proxy the file is removed and
 * the unlock asks directly, as before. When a start-up could not use the relay, the unlock leaves
 * `/boot/flagship-ohttp-fallback` (`<unix seconds> <reason>`); the server turns it into an owner warning and removes it.
 */
import { readFile, rm } from "node:fs/promises";
import { writeFileDurable } from "../durableFile.js";
import type { OhttpPublicConfig } from "@flagship/protocol";

/** The same shapes the unlock script accepts; anything else would only make it fall back. */
const RELAY_URL = /^https:\/\/[A-Za-z0-9.:_~/-]+$/;
const KEY_HEX = /^[0-9a-f]{16,1024}$/;
const REASON = /^[a-z0-9-]{1,40}$/;
export const BOOT_OHTTP_MAX_RELAYS = 3;

/** The file's text, or null when the config can't give the unlock a usable relay. */
export function bootOhttpFile(cfg: OhttpPublicConfig | null): string | null {
  const key = cfg?.keyConfigHex?.toLowerCase() ?? "";
  if (!KEY_HEX.test(key)) return null;
  const relays = (cfg?.relays ?? []).map((r) => r.url).filter((u) => RELAY_URL.test(u)).slice(0, BOOT_OHTTP_MAX_RELAYS);
  if (relays.length === 0) return null;
  return `${relays.map((u) => `relay=${u}`).join("\n")}\nkey=${key}\n`;
}

export function parseFallbackNote(text: string): { at: number; reason: string } | null {
  const m = /^(\d{1,12}) ([^\s]+)\s*$/.exec(text);
  if (!m || !REASON.test(m[2]!)) return null;
  return { at: Number(m[1]) * 1000, reason: m[2]! };
}

/** The reason in words for the owner's Activity line (the box's own sentence under the translated title). */
export function fallbackDetail(reason: string): string {
  const why =
    reason === "settings-unreadable"
      ? "its private relay settings could not be read"
      : reason === "relay-unreachable"
        ? "the private relay did not answer"
        : reason === "undecryptable"
          ? "the private relay's answer could not be opened"
          : reason.startsWith("relay-http-")
            ? `the private relay refused the request (HTTP ${reason.slice("relay-http-".length)})`
            : "the private relay could not be used";
  return (
    `At its last start-up ${why}, so this server asked Flagship to unlock it directly: flagshipserver.com saw this ` +
    "server's address. The server started normally. If this keeps happening, check the private relay's status or " +
    "change the server's proxy."
  );
}

export interface BootOhttpDeps {
  ohttpPath: string;
  fallbackPath: string;
  note: (kind: string, detail: string, opts: { ok?: boolean }) => void;
  log?: (m: string) => void;
}

export function bootOhttpKeeper(deps: BootOhttpDeps) {
  let written: string | null | undefined;
  return {
    /** Keep the file in step with the proxy setting and the relay config. Never throws. */
    async sync(proxySet: boolean, cfg: OhttpPublicConfig | null): Promise<void> {
      const text = proxySet ? bootOhttpFile(cfg) : null;
      if (text === written) return;
      try {
        if (text) await writeFileDurable(deps.ohttpPath, text, 0o644);
        else await rm(deps.ohttpPath, { force: true });
        written = text;
        if (proxySet && !text) deps.log?.("[proxy] no usable private relay for the boot unlock yet; the next start-up asks directly");
      } catch (e) {
        deps.log?.(`[proxy] could not update ${deps.ohttpPath}: ${(e as Error).message}`);
      }
    },
    /** At start: turn the unlock's fallback note into an owner warning, once. */
    async reportFallback(): Promise<{ at: number; reason: string } | null> {
      let text: string;
      try {
        text = await readFile(deps.fallbackPath, "utf8");
      } catch {
        return null;
      }
      await rm(deps.fallbackPath, { force: true }).catch(() => {});
      const n = parseFallbackNote(text) ?? { at: Date.now(), reason: "unknown" };
      deps.note("server.boot.private-relay-down", fallbackDetail(n.reason), { ok: false });
      return n;
    },
  };
}
