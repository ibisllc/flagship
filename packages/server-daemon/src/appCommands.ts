/**
 * The effects of the owner's app commands (Q01 P30, pq-suites §29.5): `app.install`, `app.uninstall`, `app.env`.
 * The box command gate (`commandGate.ts`) has already verified the credential, its `order:apps` permission, the head
 * receipt and the window and reserved the operation; an executor here only checks what the payload binds (the manifest
 * and the env value ride beside the command as its attachment, and the signed payload carries their digests) and
 * calls the platform. Nothing here verifies a signature: no phone-held key signs an app order any more.
 */
import { createHash } from "node:crypto";
import { parseServiceId, serviceEnvValueSha256, type Command } from "@flagship/protocol";
import { CommandEffectError, type CommandBeside, type CommandExecution } from "./commandRoute.js";
import type { ServicePlatform } from "./servicePlatform.js";

const sha256Hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

function decodeAttachment(beside: CommandBeside): string {
  const a = beside.attachment;
  if (typeof a !== "string" || a.length % 2 !== 0 || !/^[0-9a-f]*$/.test(a)) throw new CommandEffectError("attachment-missing", "the command's attachment is missing");
  return Buffer.from(a, "hex").toString("utf8");
}

function appOf(ref: string): { creator: string; slug: string } {
  const p = parseServiceId(ref);
  if (!p) throw new CommandEffectError("bad-ref", "that is not an app reference");
  return p;
}

export interface AppCommandOptions {
  platform: () => ServicePlatform | undefined;
  /** This box's FQDN (the install request names it). */
  serverFqdn: string;
}

function platformOf(o: AppCommandOptions): ServicePlatform {
  const p = o.platform();
  if (!p) throw new CommandEffectError("platform-not-ready", "the app platform is not ready yet");
  return p;
}

/** `app.install`: a new app, or a new version of one this server already runs (the manifest rides beside the command). */
export function appInstallExecutor(o: AppCommandOptions) {
  return async (cmd: Command, beside: CommandBeside): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; manifestDigest: string; opId: string };
    const manifestJson = decodeAttachment(beside);
    if (sha256Hex(manifestJson) !== p.manifestDigest) throw new CommandEffectError("attachment-mismatch", "the manifest is not the one that was signed");
    const { creator, slug } = appOf(p.ref);
    const platform = platformOf(o);
    const request = { serverId: o.serverFqdn, creator, slug, manifestJson, addOwnerToMembership: false, issuedAt: cmd.issuedAt };
    if (platform.byServiceId(p.ref)) {
      const r = await platform.redeploy({ request, command: { opId: p.opId } });
      if (!r.ok) throw new CommandEffectError("install-failed", r.reason);
      return { outcome: { serviceId: p.ref, updated: true } };
    }
    const r = await platform.install({ request, command: { opId: p.opId } });
    if (!r.ok) throw new CommandEffectError("install-failed", r.reason);
    return { outcome: { serviceId: r.app.serviceId, urlLabel: r.app.urlLabel, port: r.app.containerPort } };
  };
}

/** `app.uninstall`: idempotent (an app already gone is success). */
export function appUninstallExecutor(o: AppCommandOptions) {
  return async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; opId: string };
    const { creator, slug } = appOf(p.ref);
    const r = await platformOf(o).uninstall({ request: { serverId: o.serverFqdn, creator, slug, issuedAt: cmd.issuedAt }, command: { opId: p.opId } });
    if (!r.ok) throw new CommandEffectError("uninstall-failed", r.reason);
    return { outcome: { ref: p.ref, alreadyGone: r.alreadyGone ?? false } };
  };
}

/** `app.env`: one variable; a set's value rides beside the command and only its hash is signed. Never echoed. */
export function appEnvExecutor(o: AppCommandOptions) {
  return async (cmd: Command, beside: CommandBeside): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; name: string; change: "set" | "unset"; valueHash?: string; opId: string };
    let value: string | undefined;
    if (p.change === "set") {
      value = decodeAttachment(beside);
      if (serviceEnvValueSha256(value) !== p.valueHash) throw new CommandEffectError("attachment-mismatch", "the value does not match the signed change");
    }
    const r = await platformOf(o).changeEnv({ command: { opId: p.opId }, serviceId: p.ref, name: p.name, op: p.change, ...(value !== undefined ? { value } : {}) });
    // Generic reasons only: never a value.
    if (!r.ok) throw new CommandEffectError("env-failed", r.reason);
    return { outcome: { ref: p.ref, name: p.name, change: p.change } };
  };
}
