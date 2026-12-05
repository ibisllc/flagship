#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the boot clients' CA-signed time (pq-suites.md §30, Q01 P18): the Go unseal helper
 * (installer/unseal-helper/internal/catime) and the Rust boot client (flagship_crypto::ca_time) take
 * `/boot/flagship-ca-trust.json` (the daemon's copy of `.maintainers/`' ca-track mandates, CA leases and their PQ
 * half) and `.com`'s answer to `POST /api/time`, and must reach the verdict the TypeScript library reaches:
 * `verifySignedTime` over the chain `verifyMandateChainFromPin` + `gateCaLeasesPq` + `authorizedCaKeys` builds.
 * The boot clients gate the leases at the answer's own time (`timeMs`).
 *
 * The snapshot is synthetic (its own pins); `bakedPins` are the live ones, which each port bakes too.
 *
 * Run:          npx tsx tools/boot-ca-time-vectors.ts
 * CI freshness: npx tsx tools/boot-ca-time-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { authorizedCaKeys, canonicalCaEndorsement, canonicalMandate, mandatePinHash, verifyMandateChainFromPin, type CaEndorsement, type Mandate } from "@ibisllc/maintainers";
import { ed25519 } from "@noble/curves/ed25519.js";
import { CA_LEASE_PQ_BINDING_SUBJECT, CA_LEASE_PQ_PIN, caLeaseV1Digest, gateCaLeasesPq, signCaLeasePq, type CaLeasePqPin } from "../packages/protocol/src/caLeasePq.js";
import { makeCaKeyBinding, signAsCaHybrid, signCaKeyPq } from "../packages/protocol/src/caKeyPq.js";
import { MAINTAINER_PINNED_MANDATE_HASH } from "../packages/protocol/src/maintainerCa.js";
import { hybridSign, hybridSigKeygen, pqKeyId, SUITE_HYBRID_SIG_ED25519_MLDSA65_V1 } from "../packages/protocol/src/pqHybrid.js";
import { signPqKeyBinding, TAG_PQ_KEY_BINDING } from "../packages/protocol/src/pqTrust.js";
import { canonicalSignedTime, signSignedTime as signLive, verifySignedTime, type SignedTimeWire } from "../packages/protocol/src/signedTime.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/boot-ca-time/vectors.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fill = (v: number): Uint8Array => new Uint8Array(32).fill(v);
const T = Date.parse("2030-03-01T00:00:00.000Z");
const NONCE = "5a".repeat(32);

// The ca-track holder: one Ed25519 key (the mandate holder, the lease signer) with its ML-DSA half.
const holder = hybridSigKeygen(fill(0x51), fill(0x61));
const holderEd = hex(holder.publicKey.subarray(0, 32));
const holderKey = { ed25519PubHex: holderEd, mldsaPubHex: hex(holder.publicKey.subarray(32)) };
const holderKeyId = hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, holder.publicKey));
const edSign = async (m: Uint8Array) => ed25519.sign(m, fill(0x51));

function mandate(): Mandate {
  const m = {
    kind: "Mandate",
    version: 1,
    mandateId: "boot-ca-time-root",
    track: "ca",
    holder: holderEd,
    issuedAt: "2030-01-01T00:00:00.000Z",
    expiresAt: "2030-12-01T00:00:00.000Z",
    successors: [holderEd],
    approvalRule: { kind: "threshold", threshold: 1 },
    minSuccessors: 1,
    maxDurationSeconds: 400 * 86_400,
    defaultDurationSeconds: 90 * 86_400,
    project: { name: "test", contact: "x@example.com", tracks: ["ca"] },
    signedBy: holderEd,
    signatures: [],
  } as unknown as Mandate;
  m.signatures = [{ pubkey: holderEd, sig: hex(ed25519.sign(canonicalMandate(m), fill(0x51))) }];
  return m;
}

const CA_SEED = fill(0x71);
const CA_MLDSA = fill(0x72);
const caPub = hex(ed25519.getPublicKey(CA_SEED));

function lease(): CaEndorsement {
  const e = {
    kind: "CaEndorsement" as const,
    version: 1 as const,
    endorsementId: "boot-ca-time-lease",
    track: "ca",
    caPubkey: caPub,
    scope: "flagship/directory-attestation",
    notBefore: "2030-01-01T00:00:00.000Z",
    notAfter: "2030-12-01T00:00:00.000Z",
    issuedAt: "2030-01-01T00:00:00.000Z",
    signedBy: holderEd,
  };
  return { ...e, signatures: [{ pubkey: holderEd, sig: hex(ed25519.sign(canonicalCaEndorsement(e), fill(0x51))) }] } as CaEndorsement;
}

const root = mandate();
const theLease = lease();
const holderBinding = signPqKeyBinding(
  { role: "release-key", subjectId: CA_LEASE_PQ_BINDING_SUBJECT, ...holderKey, issuedAt: T - 86_400_000 },
  (m) => hybridSign(holder.secretKey, TAG_PQ_KEY_BINDING, m, { deterministic: true }),
);
const leasePq = await signCaLeasePq(theLease, holderKey, edSign, fill(0x61), { deterministic: true });
const caBinding = makeCaKeyBinding(CA_SEED, CA_MLDSA, T - 86_400_000, { deterministic: true });
const caPq = await signCaKeyPq(caBinding, holderKey, edSign, fill(0x61), T - 86_400_000, { deterministic: true });
const hybrid = { edSeed: CA_SEED, mldsaSeed: CA_MLDSA, caPq };

/** `.com`'s signer, with the hybrid half signed deterministically so the file is stable. */
function signSignedTime(nonce: string, timeMs: number, seed: Uint8Array, h?: typeof hybrid): SignedTimeWire {
  const w = signLive(nonce, timeMs, seed);
  if (h) w.pq = { signature: signAsCaHybrid(h.edSeed, h.mldsaSeed, "flagship/signed-time/v1", canonicalSignedTime(nonce, timeMs), { deterministic: true }), caPq: h.caPq };
  return w;
}

interface Bundle {
  v: 1;
  mandates: unknown[];
  endorsements: unknown[];
  pqBindings: unknown[];
  pqEndorsements: unknown[];
}
const bundle: Bundle = { v: 1, mandates: [root], endorsements: [theLease], pqBindings: [holderBinding], pqEndorsements: [leasePq] };
const mandatePin = mandatePinHash(root);
const leasePin: CaLeasePqPin = { version: 1, keyIds: [holderKeyId], legacyLeases: [] };

/** The TypeScript verdict for one case, as a boot client must reach it. */
function verdict(b: Bundle, wire: unknown, nonce: string, mPin: string, lPin: CaLeasePqPin): { ok: true; timeMs: number } | { ok: false; code: string } {
  const at = (wire as { timeMs?: unknown } | null)?.timeMs;
  const now = typeof at === "number" && Number.isSafeInteger(at) ? at : 0;
  const chain = verifyMandateChainFromPin(mPin, b.mandates as Mandate[]);
  const leases = gateCaLeasesPq(b.endorsements as CaEndorsement[], { bindings: b.pqBindings, endorsements: b.pqEndorsements }, { pin: lPin, now }).accepted;
  const trust = { authorizedCaKeys: (n: number) => authorizedCaKeys(leases, chain, new Date(n)) };
  return verifySignedTime(wire, nonce, trust, { holderBindings: b.pqBindings, caLeasePqPin: lPin, pinnedMandateHash: mPin });
}

const flip = (h: string): string => h.slice(0, -2) + (h.slice(-2) === "00" ? "01" : "00");
const good = signSignedTime(NONCE, T, CA_SEED, hybrid);
const later = Date.parse("2031-01-01T00:00:00.000Z");
const forgedMandate = { ...root, signatures: [{ pubkey: holderEd, sig: flip(root.signatures[0]!.sig) }] };

interface Case {
  name: string;
  wire: unknown;
  nonce: string;
  mandatePin: string;
  caLeasePqPin: CaLeasePqPin;
  /** Replaces the top-level bundle. */
  bundle?: Bundle;
  expect?: unknown;
}
const cases: Case[] = [
  { name: "the answer to this nonce, hybrid, under a live lease", wire: good, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a replayed answer (another nonce)", wire: good, nonce: "6b".repeat(32), mandatePin, caLeasePqPin: leasePin },
  { name: "another baked mandate pin", wire: good, nonce: NONCE, mandatePin: "00".repeat(32), caLeasePqPin: leasePin },
  { name: "no baked mandate pin", wire: good, nonce: NONCE, mandatePin: "", caLeasePqPin: leasePin },
  { name: "a time after the lease and the mandate end", wire: signSignedTime(NONCE, later, CA_SEED, hybrid), nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a time moved forward after signing", wire: { ...good, timeMs: T + 1 }, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a classical-only answer", wire: signSignedTime(NONCE, T, CA_SEED), nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a hybrid half over another time", wire: { ...good, pq: signSignedTime(NONCE, T + 1, CA_SEED, hybrid).pq }, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "the lease's PQ companion stripped", wire: good, nonce: NONCE, mandatePin, caLeasePqPin: leasePin, bundle: { ...bundle, pqEndorsements: [] } },
  {
    name: "a lease from before the cut-over, but no ca-track binding",
    wire: good,
    nonce: NONCE,
    mandatePin,
    caLeasePqPin: { ...leasePin, legacyLeases: [caLeaseV1Digest(theLease)!] },
    bundle: { ...bundle, pqBindings: [] },
  },
  { name: "no CA lease PQ pin", wire: good, nonce: NONCE, mandatePin, caLeasePqPin: { version: 1, keyIds: [], legacyLeases: [] } },
  { name: "a forged root mandate signature", wire: good, nonce: NONCE, mandatePin, caLeasePqPin: leasePin, bundle: { ...bundle, mandates: [forgedMandate] } },
  { name: "a forged CA signature", wire: { ...good, signature: flip(good.signature) }, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a CA statement under another holder key", wire: { ...good, pq: { ...good.pq!, caPq: { ...caPq, holderKeyId: "c".repeat(64) } } }, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "a time that is not a number", wire: { ...good, timeMs: String(T) }, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
  { name: "no answer", wire: null, nonce: NONCE, mandatePin, caLeasePqPin: leasePin },
];
for (const c of cases) c.expect = verdict(c.bundle ?? bundle, c.wire, c.nonce, c.mandatePin, c.caLeasePqPin);
if ((cases[0]!.expect as { ok: boolean }).ok !== true) throw new Error(`the good case fails: ${JSON.stringify(cases[0]!.expect)}`);

const doc = {
  about:
    "CA-signed time at boot (pq-suites.md §30, Q01 P18). `bundle` is /boot/flagship-ca-trust.json ({v:1, mandates, endorsements, pqBindings, pqEndorsements}); each case is `.com`'s POST /api/time answer, the nonce the box sent, the baked pins, and the TypeScript verdict (verifySignedTime over verifyMandateChainFromPin + gateCaLeasesPq at timeMs + authorizedCaKeys). A case's own `bundle` replaces the top-level one. `bakedPins` are the live pins every port bakes. Generated by tools/boot-ca-time-vectors.ts; do not edit.",
  bakedPins: { mandate: MAINTAINER_PINNED_MANDATE_HASH, caLeasePq: CA_LEASE_PQ_PIN },
  bundle,
  cases,
};

const text = `${JSON.stringify(doc, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error(`${OUT} is stale: run npx tsx tools/boot-ca-time-vectors.ts`);
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
