// Generator of packages/protocol/test-vectors/head-receipt (pq-suites.md §26.7, §32.3 decisions; P46).
// Run: npx tsx scripts/q01-vectors.mjs --write head-receipt   (tsx: it imports the TypeScript sources)
// Receipts, decisions and certificates are signed deterministically (ML-DSA rnd = 0^32) from the §26.6.1 fixtures:
// the receipt key fx("receipt/ed"), fx("receipt/mldsa") certified by the fixture CA fx("ca/ed"), fx("ca/mldsa").
import { sha256 } from "@noble/hashes/sha256";
import {
  crossCheck,
  equivocationProofId,
  freshness,
  receiptKeyCertStatement,
  receiptKeyId,
  receiptKeysFrom,
  signHeadReceipt,
  signReceiptKeyCert,
  signRecoveryDecision,
  verifyEquivocationProof,
  verifyHeadReceipt,
  verifyReceiptKeyCert,
  verifyRecoveryDecision,
} from "../../packages/protocol/src/headReceipt.ts";
import { hybridSigKeygen } from "../../packages/protocol/src/pqHybrid.ts";

const DAY = 86_400_000;
const MIN = 60_000;
const SKEW = 300_000;
const hex = (b) => Buffer.from(b).toString("hex");
const clone = (x) => JSON.parse(JSON.stringify(x));
const D = { deterministic: true };

export async function generate({ fixtures: F, fx, now }) {
  const accountId = F.accountId;
  const account2 = hex(fx("account-2").subarray(0, 16));
  const h = (label) => hex(sha256(new TextEncoder().encode(`head-receipt/${label}`)));
  const issuedAt = now - MIN;

  const ca = hybridSigKeygen(fx("ca/ed"), fx("ca/mldsa"));
  const strangerCa = hybridSigKeygen(fx("stranger-ca/ed"), fx("stranger-ca/mldsa"));
  const pin = { keyIds: [receiptKeyId(ca.publicKey)] };
  const rk = hybridSigKeygen(fx("receipt/ed"), fx("receipt/mldsa"));
  const rk2 = hybridSigKeygen(fx("receipt-2/ed"), fx("receipt-2/mldsa"));
  const rogue = hybridSigKeygen(fx("receipt-rogue/ed"), fx("receipt-rogue/mldsa"));
  const certOf = (pk, nb, na, caSeeds = [fx("ca/ed"), fx("ca/mldsa")]) => signReceiptKeyCert(receiptKeyCertStatement(pk, nb, na), caSeeds[0], caSeeds[1], D);
  const cert = certOf(rk.publicKey, now - 30 * DAY, now + 60 * DAY);
  const cert2 = certOf(rk2.publicKey, now - 2 * DAY, now + 88 * DAY);
  const certs = [cert, cert2];
  const keys = receiptKeysFrom(certs, pin, now);

  const receipt = (fields, sk = rk.secretKey) => signHeadReceipt({ accountId, pending: "none", issuedAt, ...fields }, sk, D);
  const decision = (fields, sk = rk.secretKey) =>
    signRecoveryDecision({ accountId, baseVersion: 3, baseHash: h("v3"), cancelBy: now - 2 * DAY, decidedAt: now - 2 * DAY + MIN, ...fields }, sk, D);

  const cases = [];

  // ── certificates ──
  const certCase = (name, c, expect, opts = {}) => {
    const at = opts.now ?? now;
    const r = verifyReceiptKeyCert(c, pin, at);
    if ((r.ok ? "ok" : r.code) !== expect) throw new Error(`${name}: got ${r.ok ? "ok" : r.code}, want ${expect}`);
    cases.push({ name, kind: "cert", input: { cert: c, ...(opts.now ? { now: at } : {}) }, expect, ...(r.ok ? { output: { keyId: r.key.keyId, notBefore: r.key.notBefore, notAfter: r.key.notAfter } } : {}) });
  };
  certCase("cert-ok", cert, "ok");
  certCase("cert-ok-rotated", cert2, "ok");
  certCase("cert-ok-just-expired-receipts-still-young", cert, "ok", { now: now + 60 * DAY + DAY - MIN });
  certCase("cert-expired", cert, "receipt-bad", { now: now + 60 * DAY + DAY + MIN });
  certCase("cert-not-yet-valid", certOf(rk.publicKey, now + DAY, now + 30 * DAY), "receipt-bad");
  certCase("cert-span-over-90-days", (() => {
    const s = { keyId: receiptKeyId(rk.publicKey), edPub: hex(rk.publicKey.subarray(0, 32)), mldsaPub: hex(rk.publicKey.subarray(32)), notBefore: now - DAY, notAfter: now - DAY + 90 * DAY + 1 };
    return signReceiptKeyCert(s, fx("ca/ed"), fx("ca/mldsa"), D);
  })(), "receipt-bad");
  certCase("cert-unpinned-ca", certOf(rk.publicKey, now - DAY, now + 30 * DAY, [fx("stranger-ca/ed"), fx("stranger-ca/mldsa")]), "receipt-bad");
  certCase("cert-ca-key-swapped", { ...clone(cert), ca: { ...clone(cert).ca, edPub: hex(strangerCa.publicKey.subarray(0, 32)) } }, "receipt-bad");
  certCase("cert-key-id-mismatch", { ...clone(cert), keyId: receiptKeyId(rk2.publicKey) }, "receipt-bad");
  certCase("cert-key-swapped", { ...clone(cert), keyId: receiptKeyId(rk2.publicKey), edPub: hex(rk2.publicKey.subarray(0, 32)), mldsaPub: hex(rk2.publicKey.subarray(32)) }, "receipt-bad");
  certCase("cert-ed-only", { ...clone(cert), ca: { ...clone(cert).ca, mldsa: "00".repeat(3309) } }, "receipt-bad");
  certCase("cert-extra-member", { ...clone(cert), note: "x" }, "bad-encoding");
  certCase("cert-v2", { ...clone(cert), v: 2 }, "unsupported-version");

  // ── receipts ──
  const receiptCase = (name, r, expect, useCerts = certs) => {
    const ks = receiptKeysFrom(useCerts, pin, now);
    const v = verifyHeadReceipt(r, ks);
    if ((v.ok ? "ok" : v.code) !== expect) throw new Error(`${name}: got ${v.ok ? "ok" : v.code}, want ${expect}`);
    cases.push({ name, kind: "receipt", input: { receipt: r, ...(useCerts === certs ? {} : { certs: useCerts }) }, expect, ...(v.ok ? { output: v.receipt } : {}) });
  };
  const r5 = receipt({ version: 5, stateHash: h("v5") });
  receiptCase("receipt-ok", r5, "ok");
  receiptCase("receipt-ok-pending", receipt({ version: 5, stateHash: h("v5"), pending: `${h("proposal")}:${now + 2 * DAY}` }), "ok");
  receiptCase("receipt-ok-rotated-key", receipt({ version: 5, stateHash: h("v5") }, rk2.secretKey), "ok");
  receiptCase("receipt-tampered-hash", { ...clone(r5), stateHash: h("v5-other") }, "receipt-bad");
  receiptCase("receipt-tampered-version", { ...clone(r5), version: 6 }, "receipt-bad");
  receiptCase("receipt-uncertified-key", receipt({ version: 5, stateHash: h("v5") }, rogue.secretKey), "receipt-bad");
  receiptCase("receipt-before-key-cert", receipt({ version: 5, stateHash: h("v5"), issuedAt: now - 3 * DAY }, rk2.secretKey), "receipt-bad");
  receiptCase("receipt-no-certs", r5, "receipt-bad", []);
  receiptCase("receipt-bad-pending", { ...clone(r5), pending: "waiting" }, "bad-encoding");
  receiptCase("receipt-pending-upper-hex", { ...clone(r5), pending: `${h("proposal").toUpperCase()}:${now}` }, "bad-encoding");
  receiptCase("receipt-pending-cancel-by-too-long", { ...clone(r5), pending: `${h("proposal")}:1${"0".repeat(15)}` }, "bad-encoding");
  receiptCase("receipt-version-zero", { ...clone(r5), version: 0 }, "bad-encoding");
  receiptCase("receipt-decision-role", { ...clone(r5), sig: { ...clone(r5).sig, role: "recovery-decision" } }, "bad-encoding");
  receiptCase("receipt-extra-member", { ...clone(r5), note: "x" }, "bad-encoding");
  receiptCase("receipt-v2", { ...clone(r5), v: 2 }, "unsupported-version");

  // ── decisions ──
  const decisionCase = (name, d, expect) => {
    const v = verifyRecoveryDecision(d, keys);
    const got = "ok" in v ? v.code : "ok";
    if (got !== expect) throw new Error(`${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "decision", input: { decision: d }, expect, ...(got === "ok" ? { output: v } : {}) });
  };
  const dEff = decision({ proposalHash: h("proposal"), outcome: "effective", cancelDigest: "none" });
  const dCan = decision({ proposalHash: h("proposal"), outcome: "cancelled", cancelDigest: h("cancel") });
  decisionCase("decision-effective", dEff, "ok");
  decisionCase("decision-cancelled", dCan, "ok");
  decisionCase("decision-outcome-flipped", { ...clone(dEff), outcome: "cancelled", cancelDigest: h("cancel") }, "receipt-bad");
  decisionCase("decision-tampered-cancel-by", { ...clone(dEff), cancelBy: dEff.cancelBy + 1 }, "receipt-bad");
  decisionCase("decision-unsigned", (() => { const { sig: _s, ...rest } = clone(dEff); return rest; })(), "receipt-bad");
  decisionCase("decision-receipt-role", { ...clone(dEff), sig: { ...clone(dEff).sig, role: "head-receipt" } }, "receipt-bad");
  decisionCase("decision-uncertified-key", decision({ proposalHash: h("proposal"), outcome: "effective", cancelDigest: "none" }, rogue.secretKey), "receipt-bad");
  decisionCase("decision-effective-with-digest", { ...clone(dEff), cancelDigest: h("cancel") }, "bad-encoding");
  decisionCase("decision-cancelled-without-digest", { ...clone(dCan), cancelDigest: "none" }, "bad-encoding");

  // ── freshness ──
  const head5 = { accountId, version: 5, stateHash: h("v5") };
  const held = (r, o = {}) => ({ receipt: r, firstVerifiedAt: o.firstVerifiedAt ?? issuedAt, firstVerifiedElapsedMs: o.firstVerifiedElapsedMs ?? 1_000_000, ...(o.verifiedThisBoot === undefined ? {} : { verifiedThisBoot: o.verifiedThisBoot }) });
  const clockAt = (o = {}) => ({ trustedNow: o.trustedNow === undefined ? now : o.trustedNow, elapsedMs: o.elapsedMs ?? 1_000_000 + MIN });
  const freshCase = (name, head, hs, clk, expect) => {
    const got = freshness(head, hs, { ...clk, keys });
    if (got !== expect) throw new Error(`${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "freshness", input: { head, held: hs, clock: clk }, expect, ...(expect === "auth-state-stale" ? {} : { output: { freshness: got } }) });
  };
  freshCase("fresh", head5, [held(r5)], clockAt(), "fresh");
  freshCase("fresh-rotated-key", head5, [held(receipt({ version: 5, stateHash: h("v5") }, rk2.secretKey))], clockAt(), "fresh");
  freshCase("fresh-among-others", head5, [held(receipt({ version: 4, stateHash: h("v4"), issuedAt: issuedAt - DAY })), held(r5)], clockAt(), "fresh");
  freshCase("needs-fetch", head5, [held(receipt({ version: 6, stateHash: h("v6") }))], clockAt(), "needs-fetch");
  freshCase("stale-no-receipt", head5, [], clockAt(), "auth-state-stale");
  freshCase("stale-older-version", head5, [held(receipt({ version: 4, stateHash: h("v4") }))], clockAt(), "auth-state-stale");
  freshCase("stale-other-hash", head5, [held(receipt({ version: 5, stateHash: h("v5-fork") }))], clockAt(), "auth-state-stale");
  freshCase("stale-elapsed-24h", head5, [held(r5)], clockAt({ elapsedMs: 1_000_000 + DAY + 1 }), "auth-state-stale");
  freshCase("fresh-exactly-24h", head5, [held(r5, { firstVerifiedAt: issuedAt })], clockAt({ elapsedMs: 1_000_000 + DAY }), "fresh");
  freshCase("stale-issued-long-before-first-verify", head5, [held(receipt({ version: 5, stateHash: h("v5"), issuedAt: now - 23 * 3_600_000 }), { firstVerifiedAt: now })], clockAt({ elapsedMs: 1_000_000 + 2 * 3_600_000 }), "auth-state-stale");
  freshCase("stale-issued-in-the-future", head5, [held(receipt({ version: 5, stateHash: h("v5"), issuedAt: now + SKEW + MIN }), { firstVerifiedAt: now + SKEW + MIN })], clockAt(), "auth-state-stale");
  freshCase("stale-before-restart", head5, [held(r5, { verifiedThisBoot: false })], clockAt(), "auth-state-stale");
  freshCase("stale-no-trusted-time", head5, [held(r5)], clockAt({ trustedNow: null }), "auth-state-stale");
  freshCase("stale-tampered", head5, [held({ ...clone(r5), issuedAt: now })], clockAt(), "auth-state-stale");
  freshCase("stale-other-account", { ...head5, accountId: account2 }, [held(r5)], clockAt(), "auth-state-stale");
  freshCase("stale-uncertified", head5, [held(receipt({ version: 5, stateHash: h("v5") }, rogue.secretKey))], clockAt(), "auth-state-stale");
  freshCase("needs-fetch-beats-fresh", head5, [held(r5), held(receipt({ version: 7, stateHash: h("v7") }))], clockAt(), "needs-fetch");

  // ── cross-check ──
  const ccCase = (name, a, b, expect, reason) => {
    const r = crossCheck(a, b, keys);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`${name}: got ${got}, want ${expect}`);
    if (reason && r.proof?.reason !== reason) throw new Error(`${name}: reason ${r.proof?.reason}, want ${reason}`);
    cases.push({ name, kind: "crosscheck", input: { a, b }, expect, ...(r.ok ? { output: { consistent: true } } : {}), ...(reason ? { reason } : {}) });
    return r;
  };
  const pend = `${h("proposal")}:${now + 2 * DAY}`;
  ccCase("cc-same", r5, r5, "ok");
  ccCase("cc-advance", r5, receipt({ version: 6, stateHash: h("v6"), issuedAt: issuedAt + MIN }), "ok");
  const ccFork = ccCase("cc-same-version-other-hash", r5, receipt({ version: 5, stateHash: h("v5-fork"), issuedAt: issuedAt + MIN }), "equivocation", "same-version");
  ccCase("cc-rollback", receipt({ version: 6, stateHash: h("v6"), issuedAt: now - 2 * 3_600_000 }), receipt({ version: 5, stateHash: h("v5") }), "equivocation", "rollback");
  ccCase("cc-older-head-within-skew", receipt({ version: 6, stateHash: h("v6"), issuedAt: issuedAt - SKEW + MIN }), r5, "ok");
  ccCase("cc-intake", r5, receipt({ version: 5, stateHash: h("v5"), pending: pend, issuedAt: issuedAt + 10 * MIN }), "ok");
  ccCase("cc-pending-vanished-at-same-head", receipt({ version: 5, stateHash: h("v5"), pending: pend, issuedAt: now - 3_600_000 }), r5, "equivocation", "hidden-pending");
  ccCase("cc-pending-vanished-within-skew", receipt({ version: 5, stateHash: h("v5"), pending: pend, issuedAt: issuedAt - MIN }), r5, "ok");
  ccCase("cc-decision-agrees", dEff, dEff, "ok");
  ccCase("cc-decisions-conflict", dEff, dCan, "equivocation", "decisions");
  ccCase("cc-decisions-other-proposals", dEff, decision({ proposalHash: h("proposal-2"), outcome: "cancelled", cancelDigest: h("cancel") }), "ok");
  const dRecent = decision({ proposalHash: h("proposal"), outcome: "effective", cancelDigest: "none", cancelBy: now - 3 * 3_600_000, decidedAt: now - 3 * 3_600_000 + MIN });
  ccCase("cc-pending-after-decision", dRecent, receipt({ version: 5, stateHash: h("v5"), pending: `${h("proposal")}:${now - 3 * 3_600_000}` }), "equivocation", "hidden-pending");
  ccCase("cc-pending-before-decision", dRecent, receipt({ version: 5, stateHash: h("v5"), pending: `${h("proposal")}:${now - 3 * 3_600_000}`, issuedAt: now - 4 * 3_600_000 }), "ok");
  ccCase("cc-other-accounts", r5, receipt({ accountId: account2, version: 5, stateHash: h("v5-fork") }), "ok");
  ccCase("cc-unverified", r5, { ...clone(r5), stateHash: h("v5-fork") }, "receipt-bad");

  // ── proofs ──
  const proofCase = (name, p, expect) => {
    const r = verifyEquivocationProof(p, keys);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "proof", input: { proof: p }, expect, ...(r.ok ? { output: { reason: r.proof.reason, id: equivocationProofId(r.proof) } } : {}) });
  };
  proofCase("proof-ok", ccFork.proof, "ok");
  proofCase("proof-wrong-reason", { ...clone(ccFork.proof), reason: "rollback" }, "receipt-bad");
  proofCase("proof-wrong-account", { ...clone(ccFork.proof), accountId: account2 }, "receipt-bad");
  proofCase("proof-consistent-pair", { v: 1, accountId, reason: "same-version", a: r5, b: r5 }, "receipt-bad");
  proofCase("proof-extra-member", { ...clone(ccFork.proof), note: "x" }, "bad-encoding");

  return {
    set: "head-receipt",
    spec: "pq-suites.md §26.7 (head receipts, the receipt key, freshness, cross-check) and §32.3 (recovery decisions), R2",
    generator: "scripts/q01-vectors/head-receipt.mjs",
    about:
      "Head receipts R2 (P46). The fixture CA (fixtures.caPin) certifies the receipt key (and a rotated second key); `keys` below are fixtures.certs verified at `now`. Kinds: cert (verifyReceiptKeyCert(input.cert, fixtures.caPin, input.now ?? now); output keyId, notBefore, notAfter); receipt (verifyHeadReceipt(input.receipt, keys from input.certs ?? fixtures.certs); output the receipt fields); decision (verifyRecoveryDecision(input.decision, keys); output the decision fields); freshness (freshness(input.head, input.held, { ...input.clock, keys }): each held receipt with the holder's firstVerifiedAt on trustedNow and firstVerifiedElapsedMs on its elapsed clock; output { freshness } for fresh / needs-fetch, auth-state-stale otherwise); crosscheck (crossCheck(input.a, input.b, keys): ok with output { consistent: true }, equivocation with the proof's `reason` on the case, receipt-bad when either statement fails to verify); proof (verifyEquivocationProof; output reason and id = SHA-256(\"flagship/equivocation-proof/v1|\" ‖ canonicalJson(proof))). Clients (webapp, Swift, Kotlin) and the box ports (Rust) check every kind; Go (boot time) checks cert and receipt only. All times are against `now`.",
    now,
    statuses: ["fresh", "needs-fetch"],
    fixtures: {
      accountId,
      account2,
      caPin: pin,
      caPub: { edPub: hex(ca.publicKey.subarray(0, 32)), mldsaPub: hex(ca.publicKey.subarray(32)) },
      receiptKey: { keyId: receiptKeyId(rk.publicKey), edSeed: hex(fx("receipt/ed")), mldsaXi: hex(fx("receipt/mldsa")) },
      receiptKey2: { keyId: receiptKeyId(rk2.publicKey), edSeed: hex(fx("receipt-2/ed")), mldsaXi: hex(fx("receipt-2/mldsa")) },
      certs,
    },
    cases,
  };
}
