/**
 * Worker-side construction of the #30 maintainer→CA `CaTrustChain`.
 *
 * The Cloudflare Worker has NO filesystem, so the daemon's
 * `releaseVerifier` (fs-based) cannot run here. Instead this module
 * `import`s the committed ca-track mandate chain + the committed
 * `CaEndorsement` bundle as bundled JSON (esbuild inlines both into the
 * Worker script — a few KB) and runs the REAL `@ibisllc/maintainers`
 * verifier over them, exactly the same algorithm the daemon runs:
 *
 *   verifyMandateChainFromPin(BAKED_PIN, caTrackMandates)   // links 1-2
 *     → verifyCaEndorsements(endorsements, chain, now)       // link 3
 *       (wrapped as a CaTrustChain via authorizedCaKeys)
 *
 * This is NOT a weakened shortcut: the Worker does not "trust a
 * pre-verified endorsement" or "only check the lease TTL + signature".
 * It re-derives the forward-from-pin ca-track authority and resolves
 * the live lease itself, every request, from the SAME baked
 * `MAINTAINER_PINNED_MANDATE_HASH` every other surface bakes. A
 * forked/tampered chain or a forged endorsement yields `[]` authorized
 * keys ⇒ the protocol chokepoint fail-closes.
 *
 * The pin lives in `@flagship/protocol`; the verifier in
 * `@ibisllc/maintainers`; this module only glues them to the JSON the
 * repo commits under `.maintainers/`.
 */

import {
  authorizedCaKeys,
  verifyMandateChainFromPin,
  type CaEndorsement,
  type Mandate,
} from "@ibisllc/maintainers";
import {
  gateCaLeasesPq,
  MAINTAINER_PINNED_MANDATE_HASH,
  type CaLeasePqMaterial,
  type CaTrustChain,
} from "@flagship/protocol";

// Bundled at build time by esbuild/wrangler (resolveJsonModule).
// Path: apps/com/src → repo root `.maintainers/`.
// The ca-track ORIGIN mandate (the pin anchors exactly this file's
// canonical bytes — see Gate B / docs/ca-operations.md).
import caOriginMandate from "../../../.maintainers/tracks/ca/mandates/20260519T120808-706880c9.json";
// Same-holder renewal (2026-10-06) after the ORIGIN mandate's
// 2026-08-27 expiry lapsed ~6 weeks undetected (no renewal pager
// exists yet — see docs/ca-operations.md "OPS-3"). Extends the forward
// chain from the same pin; does not change MAINTAINER_PINNED_MANDATE_HASH.
import caRenewal20261006 from "../../../.maintainers/tracks/ca/mandates/20261006T192041-9859b26b.json";
// The committed CaEndorsement leases. Starts `[]`; the human ceremony
// appends (see docs/ca-operations.md "CaEndorsement ceremony runbook").
import caEndorsementsBundle from "../../../.maintainers/ca-endorsements/bundle.json";
// Their hybrid PQ companions and the ca-track key's binding (caLeasePq.ts). While the code pin
// CA_LEASE_PQ_PIN names no key they change nothing; once it does, a lease without a verified
// companion (or not listed as signed before the cut-over) gives no authority.
import caLeasePqBundle from "../../../.maintainers/ca-pq/bundle.json";

/**
 * The committed ca-track mandate log, oldest-first (canonical-log
 * order). The ORIGIN mandate plus every successor mandate added by a
 * ceremony since — keep it filename-sorted, exactly the daemon's
 * `readStoreFromDisk` convention.
 */
const CA_TRACK_MANDATES: Mandate[] = [
  caOriginMandate as Mandate,
  caRenewal20261006 as Mandate,
];

const CA_LEASE_PQ: CaLeasePqMaterial = caLeasePqBundle as CaLeasePqMaterial;

/** The ca-track statements for the CA's hybrid keys (`.maintainers/ca-pq/ca-keys/`, caKeyPq.ts), from the bundle. */
export function workerCaKeysPq(): readonly unknown[] {
  const k = (caLeasePqBundle as { caKeys?: unknown }).caKeys;
  return Array.isArray(k) ? k : [];
}
const RAW_CA_ENDORSEMENTS: CaEndorsement[] = caEndorsementsBundle as CaEndorsement[];
// Gated once per isolate, on the first request: a Worker's clock reads 0 at module load.
let gatedCaEndorsements: CaEndorsement[] | null = null;
function caEndorsements(): CaEndorsement[] {
  gatedCaEndorsements ??= gateCaLeasesPq(RAW_CA_ENDORSEMENTS, CA_LEASE_PQ, { now: Date.now() }).accepted;
  return gatedCaEndorsements;
}

/**
 * The forward chain for a pin, verified once per isolate. The mandate JSON is
 * static for a deployed bundle, so re-verifying its signatures on every request
 * only burned CPU (about a third of a signed device-list request, which pushed
 * the gym Worker over its CPU limit: Cloudflare error 1102). A throw is not
 * cached, so a bad pin still fails closed on every call.
 */
const verifiedChains = new Map<string, ReturnType<typeof verifyMandateChainFromPin>>();
function verifiedChainFor(pinnedMandateHash: string): ReturnType<typeof verifyMandateChainFromPin> {
  let chain = verifiedChains.get(pinnedMandateHash);
  if (!chain) {
    chain = verifyMandateChainFromPin(pinnedMandateHash, CA_TRACK_MANDATES);
    verifiedChains.set(pinnedMandateHash, chain);
  }
  return chain;
}

/**
 * Build the #30 `CaTrustChain` the control-plane handlers consult. The
 * forward chain is verified ONCE at module load (the mandate JSON is
 * static for the lifetime of a deployed bundle); the live-lease
 * resolution (`authorizedCaKeys`) is re-run per request at the caller's
 * `now`, so a lease that expires between two requests is correctly
 * dropped without a redeploy. Pure functions over injected JSON — no
 * I/O, Worker-safe.
 */
export function workerCaTrustChain(
  pinnedMandateHash: string = MAINTAINER_PINNED_MANDATE_HASH,
): CaTrustChain {
  const verifiedChain = verifiedChainFor(pinnedMandateHash);
  return {
    authorizedCaKeys(now: number): string[] {
      return authorizedCaKeys(caEndorsements(), verifiedChain, new Date(now));
    },
  };
}

/**
 * Read the deploy-safe ENFORCE switch. Default (unset / not exactly
 * "true") ⇒ OBSERVE — the gate logs its verdict but signing proceeds
 * byte-for-byte as today. A human flips this to the literal string
 * `"true"` ONLY after a valid CaEndorsement is committed and verified
 * (docs/ca-operations.md). This is the single, documented control.
 */
export function caEnforceFromEnv(
  env: Record<string, string | undefined>,
): boolean {
  return env.CA_ENDORSEMENT_ENFORCE === "true";
}

/**
 * OPS-3 — the `notAfter` (ms) of every committed CA endorsement whose
 * authority resolves at `now` (i.e. the leases `authorizedCaKeys` would
 * return a key for). Drives the CA-lease lapse warning + the
 * `/api/admin/ca-lease-status` endpoint. Reuses the SAME committed bundle
 * + verified chain the gate consults, so it can never disagree with the
 * authority the signing path enforces.
 */
/**
 * The PUBLIC maintainer-trust material a client needs to verify, for
 * itself, that `.com` is maintainer-blessed: the baked pin, the ca-track
 * mandate log, and the committed CaEndorsement bundle. All of this is
 * already public (it lives in the repo under `.maintainers/`); serving it
 * is not a trust grant — a client re-derives `verifyMandateChainFromPin →
 * authorizedCaKeys(clientNow)` against its OWN baked pin and confirms the
 * served CA pubkey is in the resulting set. A rogue `.com` cannot forge a
 * chain that hashes to the baked pin, so this endpoint is safe even when
 * `.com` is the suspected party.
 */
export function caTrustChainPublicMaterial(): {
  pinnedMandateHash: string;
  mandates: readonly Mandate[];
  caEndorsements: readonly CaEndorsement[];
  caLeasePq: CaLeasePqMaterial;
} {
  return {
    pinnedMandateHash: MAINTAINER_PINNED_MANDATE_HASH,
    mandates: CA_TRACK_MANDATES,
    caEndorsements: RAW_CA_ENDORSEMENTS,
    caLeasePq: CA_LEASE_PQ,
  };
}

export function activeCaLeaseNotAfterMs(now: number): number[] {
  const verifiedChain = verifiedChainFor(MAINTAINER_PINNED_MANDATE_HASH);
  // An endorsement contributes authority iff its caPubkey is among the
  // keys authorizedCaKeys resolves at `now` AND it is itself live
  // (notBefore <= now < notAfter). We filter the committed endorsements
  // by the resolved key set, then surface their notAfter timestamps.
  const liveKeys = new Set(
    authorizedCaKeys(caEndorsements(), verifiedChain, new Date(now)),
  );
  const out: number[] = [];
  for (const e of caEndorsements()) {
    if (!liveKeys.has(e.caPubkey)) continue;
    const notAfter = Date.parse(e.notAfter);
    const notBefore = Date.parse(e.notBefore);
    if (Number.isNaN(notAfter)) continue;
    if (!Number.isNaN(notBefore) && now < notBefore) continue;
    // Skip a lease past its OWN window. A still-live sibling lease can
    // re-authorize the same caPubkey (e.g. a backdated renewal committed
    // alongside the lapsed original) — so the key is in `liveKeys` — but
    // the EXPIRED lease's notAfter must not be reported, or the soonest-
    // expiry is the past date and the status/cron false-alarm "expired"
    // while the authority is actually live.
    if (now >= notAfter) continue;
    out.push(notAfter);
  }
  return out;
}
