#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the hybrid tunnel hello (packages/protocol/src/tunnelHelloV3.ts, pq-suites.md §36, Q01 P34).
 * The TypeScript port GENERATES them (fixed seeds, ML-DSA rnd = 0); the Rust relay checks them too.
 *
 * Run:          npx tsx tools/tunnel-hello-vectors.ts
 * CI freshness: npx tsx tools/tunnel-hello-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { legacyPolicyState } from "../packages/protocol/src/assurancePolicy.js";
import { ed } from "../packages/protocol/src/edSync.js";
import { hybridSign, hybridSigKeygen } from "../packages/protocol/src/pqHybrid.js";
import { signPqKeyBinding } from "../packages/protocol/src/pqTrust.js";
import {
  TAG_TUNNEL_HELLO_V3,
  canonicalTunnelHelloV3,
  signTunnelHelloV3,
  tunnelBindingDigestHex,
  verifyHelloBinding,
  verifyTunnelHelloV3,
  type TunnelHelloV3,
} from "../packages/protocol/src/tunnelHelloV3.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/tunnel-hello-v3/vectors.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));
const fill = (v: number, n = 32): Uint8Array => new Uint8Array(n).fill(v);

const DOMAIN = "home.alice.flagship.services";
const NOW = 1_764_806_400_000;

function stk(seedByte: number, domain: string, mldsaByte = seedByte + 1) {
  const seed = fill(seedByte);
  const mldsaSeed = fill(mldsaByte);
  const pubHex = hex(ed.getPublicKey(seed));
  const hybridPub = hybridSigKeygen(seed, mldsaSeed).publicKey;
  const sk = new Uint8Array([...seed, ...mldsaSeed]);
  const sign = (purpose: string) => (m: Uint8Array) => hybridSign(sk, purpose, m, { deterministic: true });
  const wire = signPqKeyBinding(
    { role: "box-stk", subjectId: domain, ed25519PubHex: pubHex, mldsaPubHex: hex(hybridPub.subarray(32)), issuedAt: NOW },
    sign("flagship/pq-key-binding/v1"),
  );
  return { seedHex: hex(seed), mldsaSeedHex: hex(mldsaSeed), pubHex, mldsaPubHex: hex(hybridPub.subarray(32)), wire, sign };
}

const box = stk(0x11, DOMAIN);
const other = stk(0x21, DOMAIN);
const elsewhere = stk(0x11, "work.alice.flagship.services");
const otherMldsa = stk(0x11, DOMAIN, 0x31);
const policy = legacyPolicyState({ kind: "installation", id: DOMAIN });
const hello: TunnelHelloV3 = { serverId: DOMAIN, nonce: fill(0x51), issuedAt: NOW };
const env = signTunnelHelloV3(hello, box.pubHex, box.sign(TAG_TUNNEL_HELLO_V3));

interface Case {
  name: string;
  serverId: string;
  nonceHex: string;
  issuedAt: number;
  stkPubHex: string;
  /** What `.com` and the relay log commit to: SHA-256 of the STK's ML-DSA key. */
  digestHex: string;
  bindingWire: unknown;
  suite: string;
  signature: string;
  now: number;
  expect: string;
}
const run = (name: string, o: Partial<Case>): Case => {
  const c: Case = {
    name,
    serverId: hello.serverId,
    nonceHex: hex(hello.nonce),
    issuedAt: hello.issuedAt,
    stkPubHex: box.pubHex,
    digestHex: tunnelBindingDigestHex(box.mldsaPubHex),
    bindingWire: box.wire,
    suite: env.suite,
    signature: env.signature,
    now: NOW,
    expect: "ok",
    ...o,
  };
  let code = "ok";
  try {
    const binding = verifyHelloBinding(c.bindingWire, { serverId: c.serverId, stkEd25519PubHex: c.stkPubHex, digestHex: c.digestHex, now: NOW });
    verifyTunnelHelloV3({
      hello: { serverId: c.serverId, nonce: unhex(c.nonceHex), issuedAt: c.issuedAt },
      envelope: { suite: c.suite as "hybrid-ed25519-mldsa65/v1", signature: c.signature },
      stkEd25519PubHex: c.stkPubHex,
      binding,
      policy,
      now: c.now,
    });
  } catch (e) {
    code = (e as { code?: string }).code ?? (e as Error).message;
  }
  return { ...c, expect: code };
};

const flip = (h: string) => h.slice(0, -2) + (h.endsWith("00") ? "01" : "00");
const cases: Case[] = [
  run("valid", {}),
  run("valid at the skew edge", { now: NOW + 120_000 }),
  run("too old", { now: NOW + 120_001 }),
  run("from the future", { now: NOW - 120_001 }),
  run("another nonce under the same signature", { nonceHex: hex(fill(0x52)) }),
  run("another server name", { serverId: "work.alice.flagship.services" }),
  run("an Ed25519-only signature", { suite: "ed25519/v1", signature: hex(ed.sign(canonicalTunnelHelloV3(hello, box.pubHex), unhex(box.seedHex))) }),
  run("tampered signature", { signature: flip(env.signature) }),
  run("signed by another STK", { signature: signTunnelHelloV3(hello, box.pubHex, other.sign(TAG_TUNNEL_HELLO_V3)).signature }),
  run("claims another STK's key", { stkPubHex: other.pubHex }),
  run("binding of another server", { bindingWire: elsewhere.wire }),
  run("binding of another ML-DSA key under the same STK", { bindingWire: otherMldsa.wire }),
  run("a digest of another ML-DSA key", { digestHex: tunnelBindingDigestHex(otherMldsa.mldsaPubHex) }),
  run("signed under another purpose", { signature: signTunnelHelloV3(hello, box.pubHex, box.sign("flagship/server-join/v1")).signature }),
];
for (const c of cases) {
  const want = c.name.startsWith("valid") ? "ok" : undefined;
  if (want && c.expect !== "ok") throw new Error(`${c.name}: ${c.expect}`);
  if (!want && c.expect === "ok") throw new Error(`accepted: ${c.name}`);
}

const out = {
  note: "Hybrid tunnel hello (pq-suites.md §36), generated by tools/tunnel-hello-vectors.ts. Deterministic: fixed seeds, ML-DSA rnd = 0.",
  tag: TAG_TUNNEL_HELLO_V3,
  skewMs: 120_000,
  serverId: DOMAIN,
  stk: { seedHex: box.seedHex, mldsaSeedHex: box.mldsaSeedHex, pubHex: box.pubHex, mldsaPubHex: box.mldsaPubHex },
  digestHex: tunnelBindingDigestHex(box.mldsaPubHex),
  canonical: new TextDecoder().decode(canonicalTunnelHelloV3(hello, box.pubHex)),
  cases,
};
const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  let cur = "";
  try {
    cur = readFileSync(OUT, "utf8");
  } catch {
    // missing
  }
  if (cur !== text) {
    console.error(`${OUT} is stale: run npx tsx tools/tunnel-hello-vectors.ts`);
    process.exit(1);
  }
  console.log("tunnel-hello vectors ok");
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
