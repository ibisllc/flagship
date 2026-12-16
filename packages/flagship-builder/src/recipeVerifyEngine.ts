/**
 * The desktop Studios' check of a recipe's trust chain (pq-suites.md §31.9), as one script their JavaScript engines run
 * (JavaScriptCore, Jint): the same `verifyRecipeTrust` the CLI uses, so there is no second implementation. A recipe
 * with no account-key signature is applied only after this says ok for the account the person confirmed.
 */
import { verifyRecipeTrust } from "@flagship/protocol";
import { parseInstallBlob } from "./installBlobParse.js";

/** `pins` is for tests; the Studios never pass it, so their installer's own roots apply. */
export function verifyRecipeChain(recipeJson: string, now: number, account?: string, pins?: Parameters<typeof verifyRecipeTrust>[0]["pins"]): string {
  const refused = JSON.stringify({ ok: false, reason: "bad-encoding" });
  const parsed = JSON.parse(recipeJson) as Record<string, unknown>;
  // One blob only: the envelope or the flat form, never a `blob` member beside the fields another reader would apply.
  const envelope = parsed.blob !== undefined;
  if (envelope && (!parsed.blob || typeof parsed.blob !== "object" || typeof parsed.blobSignature !== "string")) return refused;
  const nested = envelope ? (parsed.blob as Record<string, unknown>) : parsed;
  if (nested.kind === "org") return refused;
  const blob = parseInstallBlob(nested);
  if (!blob) return refused;
  return JSON.stringify(
    verifyRecipeTrust({
      trust: parsed.recipeTrust, authPin: parsed.authPin, blob, now,
      ...(account ? { expected: { username: account } } : {}), ...(pins ? { pins } : {}),
    }),
  );
}

(globalThis as unknown as { FlagshipRecipeTrust?: unknown }).FlagshipRecipeTrust = { verifyRecipeChain, version: 1 };
