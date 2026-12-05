// Generator of packages/protocol/test-vectors/disk-unlock-wrap (pq-suites.md §30.1-§30.2; P17).
// Run: npx tsx scripts/q01-vectors.mjs --write disk-unlock-wrap   (tsx: it imports the TypeScript sources)
// Readers: packages/protocol/tests/diskUnlockWrapVectors.test.ts, rust flagship-crypto tests/disk_unlock_wrap_vectors.rs
// (keyd TS and Rust make wraps with these functions). Apps opening their own wrap (P19/P20) add their readers.
import { ed25519 } from "@noble/curves/ed25519.js";
import { credentialId, recordHash } from "../../packages/protocol/src/credential.ts";
import {
  UnlockWrapError,
  bootShareId,
  needsShareRotation,
  openUnlockWrap,
  sealUnlockWrap,
  signUnlockWrapsDeposit,
  unlockHoldersFrom,
  verifyUnlockWrapsDeposit,
  xorShare,
} from "../../packages/protocol/src/diskUnlockWrap.ts";
import { hybridSealKeygen, hybridSigKeygen, mldsa65PublicKey, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const DAY = 86_400_000;

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof UnlockWrapError) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, now, caseRandom }) {
  const accountId = F.accountId;
  const cred = (n, kind) => {
    const f = F.credentials[n];
    const edPub = hex(ed25519.getPublicKey(unhex(f.edSeed)));
    const mldsaPub = hex(mldsa65PublicKey(unhex(f.mldsaXi)));
    const record = { kemUnlockPub: hex(hybridSealKeygen(unhex(f.kemUnlockSeed)).publicKey) };
    const full = { v: 1, kind, edPub, mldsaPub, kemUnlockPub: record.kemUnlockPub, custody: "hardware-wrapped", createdAt: now - 30 * DAY };
    return { id: credentialId(unhex(edPub), unhex(mldsaPub)), kind, recordHash: recordHash(full), kemUnlockSeed: f.kemUnlockSeed, kemUnlockPub: record.kemUnlockPub };
  };
  const server = (n) => {
    const s = F.servers[n];
    const stk = hybridSigKeygen(unhex(s.stkEdSeed), unhex(s.stkMldsaXi));
    return { serverId: hex(pqKeyId(0x0002, stk.publicKey)), stkPub: hex(stk.publicKey), stkSecret: stk.secretKey, P: s.P, kBoot: s.kBoot };
  };
  const home = server("home");
  const work = server("work");
  const C = {
    admin: cred("admin-phone", "phone"),
    member: cred("member-phone", "phone"),
    watch: cred("watch", "watch"),
    share: cred("share", "share"),
    browser: cred("browser", "browser"),
    surface: cred("key-surface", "key-surface"),
  };
  const cases = [];
  const add = (c) => cases.push(c);

  // §30.1 share id and S
  for (const gen of [1, 2, 9007199254740991]) {
    add({ name: `share-id-gen-${gen}`, kind: "share-id", input: { shareGen: gen, kBoot: home.kBoot }, expect: "ok", output: { shareId: bootShareId(gen, unhex(home.kBoot)) } });
  }
  add({ name: "share-id-gen-0", kind: "share-id", input: { shareGen: 0, kBoot: home.kBoot }, expect: code(() => bootShareId(0, unhex(home.kBoot))) });
  add({ name: "share-id-short-key", kind: "share-id", input: { shareGen: 1, kBoot: home.kBoot.slice(0, 126) }, expect: code(() => bootShareId(1, unhex(home.kBoot.slice(0, 126)))) });
  const S = xorShare(unhex(home.P), unhex(home.kBoot));
  add({ name: "share-xor", kind: "share", input: { P: home.P, kBoot: home.kBoot }, expect: "ok", output: { S: hex(S), PfromS: hex(xorShare(S, unhex(home.kBoot))) } });

  // §30.2 who gets a wrap: unlock:<sid>, unlock:* or lease:<sid> (member reaches work by lease only)
  const entry = (c, permissions, extra = {}) => ({ id: c.id, kind: c.kind, recordHash: c.recordHash, custody: "hardware-wrapped", permissions: [...permissions].sort(), ...extra });
  const credentials = [
    entry(C.admin, ["admin", "unlock:*"]),
    entry(C.member, [`unlock:${home.serverId}`, `lease:${work.serverId}`, "order:apps"]),
    entry(C.watch, [`unlock:${work.serverId}`]),
    entry(C.share, [`unlock:${home.serverId}`], { servers: [work.serverId] }),
    entry(C.browser, ["unlock:*"], { expiresAt: now - 1 }),
    entry(C.surface, ["admin", "restore-unlock", `lease:${home.serverId}`]),
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const records = Object.fromEntries(Object.values(C).map((c) => [c.recordHash, { kemUnlockPub: c.kemUnlockPub }]));
  const holders = (sid, at) => unlockHoldersFrom(credentials, (h) => records[h], sid, at);
  add({ name: "holders-home", kind: "holders", input: { serverId: home.serverId, now, credentials, records }, expect: "ok", output: { holders: holders(home.serverId, now) } });
  add({ name: "holders-work", kind: "holders", input: { serverId: work.serverId, now, credentials, records }, expect: "ok", output: { holders: holders(work.serverId, now) } });
  add({ name: "holders-home-before-expiry", kind: "holders", input: { serverId: home.serverId, now: now - 2, credentials, records }, expect: "ok", output: { holders: holders(home.serverId, now - 2) } });

  // §30.1 rotation
  const hk = (c) => `${c.id}:${c.recordHash}`;
  const homeHolders = holders(home.serverId, now);
  const rotate = (name, wrapped, hs) => add({ name, kind: "rotate", input: { wrapped, holders: hs }, expect: "ok", output: { rotate: needsShareRotation(wrapped, hs) } });
  rotate("rotate-same", homeHolders.map(hk), homeHolders);
  rotate("rotate-none-wrapped", [], homeHolders);
  rotate("rotate-holder-added", [hk(C.admin)], homeHolders);
  rotate("rotate-holder-removed", [...homeHolders.map(hk), hk(C.browser)].sort(), homeHolders);
  rotate("rotate-record-replaced", homeHolders.map((h) => (h.id === C.member.id ? `${h.id}:${"0".repeat(64)}` : hk(h))), homeHolders);

  // §30.2 seal and open
  const shareId = bootShareId(1, unhex(home.kBoot));
  const sealIn = (c, over = {}) => ({ accountId, serverId: home.serverId, credId: c.id, kemUnlockPub: c.kemUnlockPub, shareGen: 1, shareId, authVersion: 7, share: hex(S), issuedAt: now, ...over });
  const seal = (name, c, over = {}) => {
    const i = sealIn(c, over);
    const eseed = caseRandom(name).eseed;
    const wire = sealUnlockWrap({ ...i, holder: { id: i.credId, kemUnlockPub: i.kemUnlockPub }, share: unhex(i.share) }, unhex(eseed));
    const opened = openUnlockWrap(unhex(c.kemUnlockSeed), wire, { accountId, serverId: i.serverId, credId: c.id });
    if (hex(opened.share) !== i.share) throw new Error(`${name}: open mismatch`);
    add({ name, kind: "seal", input: { ...i, eseed, kemUnlockSeed: c.kemUnlockSeed }, expect: "ok", output: { wire } });
    return wire;
  };
  const wAdmin = seal("seal-admin", C.admin);
  const wMember = seal("seal-member", C.member);
  seal("seal-gen-2", C.admin, { shareGen: 2, shareId: bootShareId(2, unhex(home.kBoot)) });
  const open = (name, seedOf, wire, expectFor) => {
    const exp = { accountId, serverId: home.serverId, credId: expectFor.id };
    const got = code(() => openUnlockWrap(unhex(seedOf.kemUnlockSeed), wire, exp));
    add({ name, kind: "open", input: { kemUnlockSeed: seedOf.kemUnlockSeed, wire, expect: exp }, expect: got, ...(got === "ok" ? { output: { share: hex(S) } } : {}) });
    return got;
  };
  if (open("open-ok", C.admin, wAdmin, C.admin) !== "ok") throw new Error("open-ok");
  open("open-other-credentials-wrap", C.admin, wMember, C.admin);
  open("open-wrong-key", C.member, { ...clone(wAdmin), credId: C.member.id }, C.member);
  open("open-share-gen-changed", C.admin, { ...clone(wAdmin), shareGen: 2 }, C.admin);
  open("open-auth-version-changed", C.admin, { ...clone(wAdmin), authVersion: 8 }, C.admin);
  {
    const exp = { accountId, serverId: work.serverId, credId: C.admin.id };
    add({ name: "open-other-server", kind: "open", input: { kemUnlockSeed: C.admin.kemUnlockSeed, wire: wAdmin, expect: exp }, expect: code(() => openUnlockWrap(unhex(C.admin.kemUnlockSeed), wAdmin, exp)) });
  }
  open("open-v2", C.admin, { ...clone(wAdmin), v: 2 }, C.admin);
  open("open-extra-field", C.admin, { ...clone(wAdmin), note: "x" }, C.admin);
  open("open-uppercase-hex", C.admin, { ...clone(wAdmin), sealed: wAdmin.sealed.toUpperCase() }, C.admin);
  open("open-truncated", C.admin, { ...clone(wAdmin), sealed: wAdmin.sealed.slice(0, 200) }, C.admin);
  open("open-sealed-bit-flip", C.admin, { ...clone(wAdmin), sealed: wAdmin.sealed.slice(0, -2) + (wAdmin.sealed.slice(-2) === "00" ? "01" : "00") }, C.admin);

  // the deposit at .com
  const body = { v: 1, accountId, serverId: home.serverId, shareGen: 1, shareId, authVersion: 7, issuedAt: now, wraps: [wAdmin, wMember].sort((a, b) => (a.credId < b.credId ? -1 : 1)) };
  const dep = signUnlockWrapsDeposit(body, home.stkSecret, { deterministic: true });
  const deposit = (name, d, stkPub, sid) => {
    const got = code(() => verifyUnlockWrapsDeposit(d, unhex(stkPub), sid));
    add({ name, kind: "deposit", input: { deposit: d, stkPub, serverId: sid }, expect: got, ...(got === "ok" ? { output: { wraps: d.body.wraps.length } } : {}) });
    return got;
  };
  if (deposit("deposit-ok", dep, home.stkPub, home.serverId) !== "ok") throw new Error("deposit-ok");
  deposit("deposit-other-path", dep, home.stkPub, work.serverId);
  deposit("deposit-wrong-stk", dep, work.stkPub, home.serverId);
  {
    const b = clone(body);
    b.wraps.reverse();
    deposit("deposit-unsorted", signUnlockWrapsDeposit(b, home.stkSecret, { deterministic: true }), home.stkPub, home.serverId);
  }
  {
    const b = clone(body);
    b.wraps[0] = { ...b.wraps[0], shareGen: 2 };
    deposit("deposit-wrap-other-gen", signUnlockWrapsDeposit(b, home.stkSecret, { deterministic: true }), home.stkPub, home.serverId);
  }
  {
    const b = clone(body);
    b.wraps[0] = { ...b.wraps[0], serverId: work.serverId };
    deposit("deposit-wrap-other-server", signUnlockWrapsDeposit(b, home.stkSecret, { deterministic: true }), home.stkPub, home.serverId);
  }
  deposit("deposit-body-changed", { ...clone(dep), body: { ...clone(body), authVersion: 7, issuedAt: now + 1 } }, home.stkPub, home.serverId);
  deposit("deposit-v2", { ...clone(dep), body: { ...clone(body), v: 2 } }, home.stkPub, home.serverId);

  return {
    set: "disk-unlock-wrap",
    spec: "pq-suites.md §30.1-§30.2",
    generator: "scripts/q01-vectors/disk-unlock-wrap.mjs",
    about:
      "Boot share id, S = P xor K_boot, which credentials get a wrap, when K_boot rotates, the sealed wrap (deterministic eseed) and its refusals, and .com's check of the STK-signed deposit.",
    now,
    fixtures: { accountId, home: { serverId: home.serverId, stkPub: home.stkPub }, work: { serverId: work.serverId, stkPub: work.stkPub } },
    cases,
  };
}
