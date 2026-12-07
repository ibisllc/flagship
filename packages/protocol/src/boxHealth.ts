/**
 * The box health report's signed bytes (control-plane serverHealth.ts, server-daemon healthReporter.ts).
 *
 *   flagship/box-health/v1|<report JSON, verbatim>
 *
 * A 0.3 box signs these; a 0.2 box signed the bare report JSON, which `.com` takes only from a box that never
 * reported `boxLevel` >= 3 and never sent a tagged report.
 */
import type { Bytes } from "./types.js";

export const TAG_BOX_HEALTH = "flagship/box-health/v1";

export function canonicalBoxHealthReport(reportJson: string): Bytes {
  return new TextEncoder().encode(`${TAG_BOX_HEALTH}|${reportJson}`);
}

export const TUNNEL_FAILURE_CODES = ["transport", "tls", "hello-binding", "hello-registration", "hello-refused", "hello-build", "unknown"] as const;
export type TunnelFailureCode = typeof TUNNEL_FAILURE_CODES[number];
export function isTunnelFailureCode(value: unknown): value is TunnelFailureCode {
  return typeof value === "string" && (TUNNEL_FAILURE_CODES as readonly string[]).includes(value);
}
