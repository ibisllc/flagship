/**
 * The desktop Studios' check of a recipe's trust chain (pq-suites.md §31.9), as one script their JavaScript engines run
 * (JavaScriptCore, Jint): the same `verifyRecipeTrust` the CLI uses, so there is no second implementation. A recipe
 * with no account-key signature is applied only after this says ok for the account the person confirmed.
 */
import { verifyRecipeTrust } from "@flagship/protocol";
import { parseInstallBlob } from "./installBlobParse.js";

export function verifyRecipeChain(recipeJson: string, now: number, account?: string): string {
  const parsed = JSON.parse(recipeJson) as Record<string, unknown>;
  const nested = parsed.blob && typeof parsed.blob === "object" ? (parsed.blob as Record<string, unknown>) : parsed;
  const blob = parseInstallBlob(nested);
  if (!blob) return JSON.stringify({ ok: false, reason: "bad-encoding" });
  return JSON.stringify(
    verifyRecipeTrust({ trust: parsed.recipeTrust, authPin: parsed.authPin, blob, now, ...(account ? { expected: { username: account } } : {}) }),
  );
}

(globalThis as unknown as { FlagshipRecipeTrust?: unknown }).FlagshipRecipeTrust = { verifyRecipeChain, version: 1 };
