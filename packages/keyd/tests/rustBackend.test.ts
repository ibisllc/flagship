/**
 * The Rust backend (rust/crates/flagship-keyd) against the TS client and, where results are
 * deterministic, against the TS backend itself: same answers, same error codes and messages,
 * same state files. Skips when the binary has not been built
 * (`cargo build -p flagship-keyd` in rust/, or FLAGSHIP_KEYD_RUST_BIN).
 */
import "reflect-metadata";
import { spawn, type ChildProcess } from "node:child_process";
import { X509Certificate, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Pkcs10CertificateRequest, X509CertificateGenerator, SubjectAlternativeNameExtension, cryptoProvider } from "@peculiar/x509";
import { describe, expect, it } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha256";
import { hkdf } from "@noble/hashes/hkdf";
import {
  decryptChunk,
  deriveBackupManifestKey,
  deriveServiceSecret,
  ed,
  encryptChunk,
  openGossip,
  openLlmPayload,
  openSealedFromEd25519Recipient,
  opaqueKey,
  signBootSuspension,
  verifyBootSuspension,
  sealForEd25519Recipient,
  sealToBox,
  hybridSealKeygen,
  boxKemKeyIdHex,
  type BoxSealPurpose,
  sealGossip,
  sealLlmPayload,
  hybridSigKeygen,
  hybridVerify,
  canonicalPqKeyBinding,
  verifyPqKeyBinding,
  verifyVaultRequest,
  canonicalVaultWriteV3,
  TAG_VAULT_WRITE_V3,
  verifyVaultWriterPossessionV3,
  verifyVaultWriterReplacementV3,
} from "@flagship/protocol";
import { AcmeAccount, FrameReader, KEYD_PROTOCOL_VERSION, KeydClient, KeydServer, KeydService, KeydSyncClient, fileKeyStore, LETS_ENCRYPT_HOSTS, TlsKeys, encodeFrame, namesFor, readKeyFile, tls12ServerSignedMessage, tls13ServerSignedMessage } from "../src/index.js";
import { KeydAcmeIssuer } from "../../server-daemon/src/acme/keydAcme.js";
import { keydAcmeApi } from "../../server-daemon/src/keydAsync.js";
import { MockAcme } from "../../server-daemon/tests/helpers/mockAcme.js";
import { CGK, KEM_SEED, PAIRING_ORDER, PQ_SEED, SEED, SWK } from "./helpers.js";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const BIN = process.env.FLAGSHIP_KEYD_RUST_BIN ?? join(ROOT, "rust/target/debug/flagship-keyd");
const HAVE_BIN = existsSync(BIN);
const IDENTITY_VECTORS = (
  JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/identity-assertion/vectors.json"), "utf8")) as { cases: { msg: string }[] }
).cases.map((c) => c.msg);
if (!HAVE_BIN) console.warn(`rustBackend.test.ts: skipped, no Rust keyd at ${BIN} (run \`cargo build -p flagship-keyd\` in rust/ or set FLAGSHIP_KEYD_RUST_BIN)`);

const FQDN = "home.alice.flagship.services";
const ALLOWED = new Set(namesFor(FQDN));
const OPEN_LIMITS = { "*": { perSecond: 100000, burst: 100000 } };
const enc = (s: string) => new TextEncoder().encode(s);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: unknown) => Uint8Array.from(Buffer.from(String(s), "hex"));
const PUB = ed.getPublicKey(SEED);
const HYBRID_PUB = hybridSigKeygen(SEED, PQ_SEED).publicKey;
const MLDSA_PUB_HEX = hex(HYBRID_PUB.subarray(32));
const KEM_PUB = hybridSealKeygen(KEM_SEED).publicKey;
/** A hybrid seal to the box's receive key (boxKem.ts), as a phone makes one. */
const toBox = (pt: Uint8Array, purpose: BoxSealPurpose, domain = FQDN) => sealToBox({ boxKemPub: KEM_PUB, purpose, serverDomain: domain, plaintext: pt, issuedAt: 1 });
const SWKD = "flagship/swk-delivery/v2" as const;
const CGKD = "flagship/cgk-delivery/v2" as const;
const DISK = "flagship/disk-rekey-seal/v1" as const;
const P256_PARAMS = Uint8Array.of(3, 0x00, 0x17, 65, 4, ...new Uint8Array(64).fill(5));
const t13 = (th: Uint8Array) => ({ tls: "1.3", transcriptHash: hex(th) });
const t12 = (over: Record<string, string> = {}) => ({ tls: "1.2", clientRandom: hex(new Uint8Array(32).fill(1)), serverRandom: hex(new Uint8Array(32).fill(2)), params: hex(P256_PARAMS), ...over });

interface RustKeyd {
  dir: string;
  sock: string;
  audit: string;
  proc: ChildProcess;
  stop: () => Promise<number | null>;
}

function writeKey(dir: string, name: string, key: Uint8Array): void {
  writeFileSync(join(dir, `${name}.key`), hex(key) + "\n", { mode: 0o400 });
}

const VAULT_WRITER_SEED = new Uint8Array(32).fill(0x64);

const OWNER_SEED = new Uint8Array(32).fill(0x42);
const OWNER_PUB_HEX = Buffer.from(ed.getPublicKey(OWNER_SEED)).toString("hex");
/** An owner-signed SWK/CGK delivery as the daemon hands it to keyd. */
function delivery(which: "swk" | "cgk", sealed: Uint8Array, signer = OWNER_SEED, domain = FQDN, issuedAt: unknown = 1_760_000_000_000) {
  const msg = new TextEncoder().encode(`flagship/${which}-delivery/v2|${domain}|${Buffer.from(sealed).toString("hex")}|${issuedAt}`);
  return { sealed: Buffer.from(sealed).toString("hex"), serverDomain: domain, issuedAt, signature: Buffer.from(ed.sign(msg, signer)).toString("hex") };
}
const ceremonyToken = (dir: string) => readFileSync(join(dir, "provision-ceremony.token"), "utf8").trim();

function stateDir(opts: { swk?: boolean; cgk?: boolean; pq?: boolean; fqdn?: string | null; owner?: boolean } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "rkeyd-"));
  writeKey(dir, "identity", SEED);
  if (opts.pq !== false) writeKey(dir, "identity-mldsa", PQ_SEED);
  writeKey(dir, "identity-kem", KEM_SEED);
  writeKey(dir, "vault-writer", VAULT_WRITER_SEED);
  if (opts.swk !== false) writeKey(dir, "swk", SWK);
  if (opts.cgk !== false) writeKey(dir, "cgk", CGK);
  if (opts.fqdn !== null) writeFileSync(join(dir, "policy.json"), JSON.stringify({ serverFqdn: opts.fqdn ?? FQDN }), { mode: 0o400 });
  if (opts.owner !== false) writeFileSync(join(dir, "owner.json"), JSON.stringify({ irkPubHex: OWNER_PUB_HEX }), { mode: 0o400 });
  return dir;
}

function spawnRust(dir: string, env: Record<string, string> = {}): Promise<RustKeyd> {
  const sock = join(dir, "k.sock");
  const proc = spawn(BIN, ["serve"], {
    env: { PATH: process.env.PATH ?? "", FLAGSHIP_KEYD_STATE: dir, FLAGSHIP_KEYD_SOCKET: sock, FLAGSHIP_KEYD_RATE_LIMITS: JSON.stringify(OPEN_LIMITS), ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = new Promise<number | null>((resolve) => proc.once("exit", (code) => resolve(code)));
  let err = "";
  proc.stderr!.on("data", (d) => (err += String(d)));
  return new Promise((resolve, reject) => {
    let out = "";
    proc.stdout!.on("data", (d) => {
      out += String(d);
      if (out.includes("flagship-keyd serving")) {
        resolve({
          dir,
          sock,
          audit: join(dir, "audit.log"),
          proc,
          stop: async () => {
            if (proc.exitCode === null) proc.kill("SIGTERM");
            return exited;
          },
        });
      }
    });
    void exited.then((code) => reject(new Error(`rust keyd exited ${code}: ${err}`)));
  });
}

async function startRust(opts: Parameters<typeof stateDir>[0] = {}, env: Record<string, string> = {}): Promise<RustKeyd & { cleanup: () => Promise<void> }> {
  const k = await spawnRust(stateDir(opts), env);
  return { ...k, cleanup: async () => (await k.stop(), rmSync(k.dir, { recursive: true, force: true })) };
}

async function client(sock: string, component = "rust-test"): Promise<KeydClient> {
  const c = new KeydClient({ socketPath: sock, component });
  await c.connect();
  return c;
}

/** Raw frames on one connection; resolves with every response and whether the server closed it. */
function talk(sock: string, frames: unknown[], raw?: Buffer, waitMs = 200): Promise<{ responses: Array<Record<string, unknown>>; closed: boolean }> {
  return new Promise((resolve) => {
    const s = connect(sock);
    const reader = new FrameReader();
    const responses: Array<Record<string, unknown>> = [];
    let closed = false;
    s.on("data", (d) => responses.push(...(reader.push(d) as Array<Record<string, unknown>>)));
    s.on("error", () => {});
    s.on("end", () => (closed = true));
    s.on("close", () => resolve({ responses, closed: true }));
    s.on("connect", () => {
      for (const f of frames) s.write(encodeFrame(f));
      if (raw) s.write(raw);
      setTimeout(() => {
        if (!closed) resolve({ responses, closed: false });
        s.destroy();
      }, waitMs);
    });
  });
}

async function issueFor(csrDer: Uint8Array, opts: { names?: string[]; days?: number } = {}): Promise<string> {
  cryptoProvider.set(globalThis.crypto);
  const ca = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const caCert = await X509CertificateGenerator.createSelfSigned({
    serialNumber: "01", name: "CN=Test CA", notBefore: new Date(Date.now() - 86400_000), notAfter: new Date(Date.now() + 365 * 86400_000),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" }, keys: ca,
  });
  const csr = new Pkcs10CertificateRequest(Buffer.from(csrDer));
  expect(await csr.verify()).toBe(true);
  const sans = new SubjectAlternativeNameExtension(csr.extensions.find((e) => e.type === "2.5.29.17")!.rawData).names.items.map((n) => n.value);
  const leaf = await X509CertificateGenerator.create({
    serialNumber: "02", subject: csr.subject, issuer: caCert.subject, notBefore: new Date(Date.now() - 3600_000), notAfter: new Date(Date.now() + (opts.days ?? 90) * 86400_000),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" }, publicKey: csr.publicKey, signingKey: ca.privateKey,
    extensions: [new SubjectAlternativeNameExtension((opts.names ?? sans).map((value) => ({ type: "dns" as const, value })))],
  });
  return leaf.toString("pem") + "\n" + caCert.toString("pem") + "\n";
}

/** A TS keyd over the same seed, keys and names, for differential checks. */
async function startTs(dir: string | null = null) {
  const t = mkdtempSync(join(tmpdir(), "tkeyd-"));
  const tls = new TlsKeys(ALLOWED, dir ? join(dir, "tls") : null);
  const acme = new AcmeAccount(tls, undefined, dir ? join(dir, "acme-account.key") : null);
  const service = new KeydService({ identitySeed: SEED, pqSeed: PQ_SEED, kemSeed: KEM_SEED, swk: SWK, cgk: CGK, tls, acme, owner: { irkPubHex: OWNER_PUB_HEX, serverFqdn: FQDN } });
  const server = new KeydServer({ socketPath: join(t, "k.sock"), service, rateLimits: OPEN_LIMITS });
  await server.start();
  return { sock: join(t, "k.sock"), tls, stop: async () => (await server.stop(), rmSync(t, { recursive: true, force: true })) };
}

describe.skipIf(!HAVE_BIN)("the Rust keyd backend", () => {
  it("answers the TS client, signs what policy allows and refuses the rest", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock);
      expect(c.publicKeyHex).toBe(hex(PUB));
      const msg = enc("flagship/secret-request/v1|x");
      const sig = unhex((await c.call("sign", { msg: hex(msg) })).sig);
      expect(ed.verify(sig, msg, PUB)).toBe(true);
      expect(hex(sig)).toBe(hex(ed.sign(msg, SEED)));
      await expect(c.call("sign", { msg: hex(enc("flagship/root-entitlement/v1|x")) })).rejects.toMatchObject({ code: "forbidden" });
      await expect(c.call("sign", { msg: "zz" })).rejects.toMatchObject({ code: "bad-request" });
      await expect(c.call("sign", { msg: hex(msg), extra: 1 })).rejects.toMatchObject({ code: "bad-request" });
      for (const m of ["flagship/server-update/v1|x", "flagship/order/power-off/v1|x", "flagship/app-rank/v1|x", "no-separator", "|leading"]) {
        await expect(c.call("sign", { msg: hex(enc(m)) }), m).rejects.toMatchObject({ code: "forbidden" });
      }
      await expect(c.call("sign", { msg: hex(Uint8Array.of(0xff, 0xfe, 0x7c, 1)) })).rejects.toMatchObject({ code: "forbidden" });
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("keeps the Vault writer separate from the STK and agrees with TS", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock);
      try {
        const ts = new KeydService({ identitySeed: SEED, pqSeed: PQ_SEED, vaultWriterSeed: VAULT_WRITER_SEED });
        const { publicKey } = ts.handle({ id: 1, op: "vault.public", args: {} }).result;
        const signerPub = String(publicKey);
        expect(await c.call("vault.public", {})).toEqual({ publicKey: signerPub });
        expect(signerPub).not.toBe(hex(HYBRID_PUB));
        const args = { vaultId: "ab".repeat(16), slot: "cd".repeat(16), object: "ef".repeat(16), op: "upload-start" as const, arg: "67108864", issuedAt: 1 };
        const tsSignature = ts.handle({ id: 2, op: "vault.sign", args }).result.sig;
        const rustSignature = (await c.call("vault.sign", args)).sig;
        expect(verifyVaultRequest({ ...args, signerPub }, tsSignature)).toBe(true);
        expect(verifyVaultRequest({ ...args, signerPub }, rustSignature)).toBe(true);
        expect(verifyVaultRequest({ ...args, signerPub, arg: "1" }, rustSignature)).toBe(false);
        const scoped = String(ts.handle({ id: 10, op: "vault.public.v3", args: { vaultId: args.vaultId } }).result.publicKey);
        expect(await c.call("vault.public.v3", { vaultId: args.vaultId })).toEqual({ publicKey: scoped });
        expect(scoped).not.toBe(signerPub);
        const other = String((await c.call("vault.public.v3", { vaultId: "ac".repeat(16) })).publicKey);
        expect(other).not.toBe(scoped);
        const enrollment = { vaultId: args.vaultId, genesisDigest: "12".repeat(32), stateDigest: "13".repeat(32), grantId: "14".repeat(16), permissionsDigest: "15".repeat(32), pairingSession: "16".repeat(32), challenge: "17".repeat(32) };
        const proofTs = ts.handle({ id: 11, op: "vault.prove.v3", args: enrollment }).result.sig;
        const proofRust = (await c.call("vault.prove.v3", enrollment)).sig;
        expect(verifyVaultWriterPossessionV3({ ...enrollment, writerPub: scoped }, String(proofTs))).toBe(true);
        expect(verifyVaultWriterPossessionV3({ ...enrollment, writerPub: scoped }, String(proofRust))).toBe(true);
        expect(verifyVaultWriterPossessionV3({ ...enrollment, writerPub: other }, String(proofRust))).toBe(false);
        const write = {vaultId: args.vaultId, genesisDigest: enrollment.genesisDigest, grantId: enrollment.grantId, headDigest: enrollment.stateDigest,
          permissionsDigest: enrollment.permissionsDigest, operationId: "18".repeat(16), op: "upload-start" as const, target: "slot/object", payloadDigest: "19".repeat(32), issuedAt: 1};
        const msg = canonicalVaultWriteV3({...write, writerPub: scoped});
        for (const signature of [String(ts.handle({id: 12, op: "vault.sign.v3", args: write}).result.sig), String((await c.call("vault.sign.v3", write)).sig)]) {
          expect(() => hybridVerify(Buffer.from(scoped, "hex"), TAG_VAULT_WRITE_V3, msg, Buffer.from(signature, "hex"))).not.toThrow();
          expect(() => hybridVerify(Buffer.from(scoped, "hex"), TAG_VAULT_WRITE_V3, canonicalVaultWriteV3({...write, writerPub: scoped, grantId: "20".repeat(16)}), Buffer.from(signature, "hex"))).toThrow();
        }
        for (const bad of [{...write, target: "bad|target"}, {...write, grantId: ""}, {...write, op: "download"}, args, {...write, writerPub: scoped}]) {
          expect(() => ts.handle({id: 13, op: "vault.sign.v3", args: bad})).toThrow();
          await expect(c.call("vault.sign.v3", bad)).rejects.toMatchObject({code: "bad-request"});
        }
        await expect(c.call("vault.prove.v3", { ...enrollment, writerPub: scoped })).rejects.toMatchObject({ code: "bad-request" });
        for (const refused of [{ ...args, op: "download" }, { ...args, object: "" }, { ...args, signerPub: hex(HYBRID_PUB) }]) {
          expect(() => ts.handle({ id: 3, op: "vault.sign", args: refused })).toThrow();
          await expect(c.call("vault.sign", refused)).rejects.toMatchObject({ code: "bad-request" });
        }
      } finally {
        c.close();
      }
    } finally {
      await k.cleanup();
    }
  });

  it("shares independently prepared Vault generations across backend restart and binds replacement proofs", async () => {
    const dir = stateDir();
    let k = await spawnRust(dir), c = await client(k.sock);
    const ts = new KeydService({identitySeed: SEED, pqSeed: PQ_SEED, vaultWriterSeed: VAULT_WRITER_SEED, store: fileKeyStore(dir)});
    const vaultId = "ab".repeat(16);
    const call = (op: Parameters<KeydService["handle"]>[0]["op"], args: Record<string, unknown>) => ts.handle({id: 1, op, args}).result;
    try {
      const oldWriterPub = String((await c.call("vault.public.v3", {vaultId})).publicKey);
      await expect(c.call("vault.replacement.public.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).rejects.toMatchObject({code: "not-provisioned"});
      const prepared = call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)});
      const writerPub = String(prepared.publicKey);
      expect(await c.call("vault.replacement.public.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).toEqual(prepared);
      expect(writerPub.slice(0, 64)).not.toBe(oldWriterPub.slice(0, 64)); expect(writerPub.slice(64)).not.toBe(oldWriterPub.slice(64));
      const secretFile = join(dir, `vault-writer-v3.${vaultId}.1.${"17".repeat(32)}.key`), original = readFileSync(secretFile, "utf8");
      expect(statSync(secretFile).mode & 0o777).toBe(0o400);
      const proof = {vaultId, generation: 1, preparationId: "17".repeat(32), oldWriterPub, oldGeneration: 0, newGeneration: 1,
        genesisDigest: "12".repeat(32), stateDigest: "13".repeat(32), grantId: "14".repeat(16), permissionsDigest: "15".repeat(32), pairingSession: "16".repeat(32), challenge: "17".repeat(32)};
      for (const signature of [String(call("vault.replacement.prove.v3", proof).sig), String((await c.call("vault.replacement.prove.v3", proof)).sig)]) {
        expect(verifyVaultWriterReplacementV3({...proof, writerPub}, signature)).toBe(true);
        expect(verifyVaultWriterReplacementV3({...proof, writerPub, oldWriterPub: writerPub}, signature)).toBe(false);
        expect(verifyVaultWriterReplacementV3({...proof, writerPub, newGeneration: 2}, signature)).toBe(false);
      }
      for (const bad of [{...proof, oldGeneration: 1}, {...proof, newGeneration: 2}, {...proof, writerPub}, {...proof, generation: 0}]) {
        expect(() => call("vault.replacement.prove.v3", bad)).toThrow();
        await expect(c.call("vault.replacement.prove.v3", bad)).rejects.toMatchObject({code: "bad-request"});
      }
      const write = {vaultId, generation: 1, preparationId: "17".repeat(32), genesisDigest: proof.genesisDigest, grantId: proof.grantId, headDigest: proof.stateDigest,
        permissionsDigest: proof.permissionsDigest, operationId: "18".repeat(16), op: "delete" as const, target: "slot/object", payloadDigest: "19".repeat(32), issuedAt: 1};
      for (const signature of [String(call("vault.replacement.sign.v3", write).sig), String((await c.call("vault.replacement.sign.v3", write)).sig)])
        expect(() => hybridVerify(Buffer.from(writerPub, "hex"), TAG_VAULT_WRITE_V3, canonicalVaultWriteV3({...write, writerPub}), Buffer.from(signature, "hex"))).not.toThrow();
      const fresh = await c.call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "18".repeat(32)});
      expect(fresh.publicKey).not.toBe(writerPub);
      expect(call("vault.replacement.public.v3", {vaultId, generation: 1, preparationId: "18".repeat(32)})).toEqual(fresh);
      await expect(c.call("vault.replacement.prove.v3", {...proof, preparationId: "18".repeat(32)})).rejects.toMatchObject({code: "bad-request"});
      // Both processes may prepare concurrently: exactly one seed wins, and neither overwrites it.
      const pending = c.call("vault.prepare.v3", {vaultId, generation: 2, preparationId: "17".repeat(32)});
      const fromTs = call("vault.prepare.v3", {vaultId, generation: 2, preparationId: "17".repeat(32)});
      expect(await pending).toEqual(fromTs);
      expect(fromTs.publicKey).not.toBe(writerPub);
      c.close(); await k.stop(); k = await spawnRust(dir); c = await client(k.sock);
      expect(await c.call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).toEqual(prepared);
      expect(readFileSync(secretFile, "utf8")).toBe(original);
      expect(call("vault.replacement.public.v3", {vaultId, generation: 2, preparationId: "17".repeat(32)})).toEqual(await c.call("vault.replacement.public.v3", {vaultId, generation: 2, preparationId: "17".repeat(32)}));
      await expect(c.call("vault.prepare.v3", {vaultId: "../escape", generation: 1})).rejects.toMatchObject({code: "bad-request"});
    } finally {c.close(); ts.destroy(); await k.stop(); rmSync(dir, {recursive: true, force: true});}
  }, 30_000);

  it("serves the synchronous client behind the protocol's opaque key", async () => {
    const k = await startRust();
    const sync = new KeydSyncClient({ socketPath: k.sock, component: "sync-test" });
    try {
      expect(sync.connect().publicKey).toBe(hex(PUB));
      const key = opaqueKey({
        publicKey: PUB,
        sign: (m) => unhex(sync.call("sign", { msg: hex(m) }).sig),
        unseal: (b) => unhex(sync.call("unseal", { blob: hex(b), purpose: "pairing-order" }).plain),
      });
      const order = { serverDomain: "home.a.flagship.services", epoch: 1, seq: 1, action: "suspend" as const, reason: "dead-man", signer: "box" as const, issuedAt: 1760000000000 };
      expect(verifyBootSuspension(order, signBootSuspension(order, key), PUB)).toBe(true);
      expect(() => signBootSuspension({ ...order, signer: "owner" as const }, key)).toThrow();
      expect(openSealedFromEd25519Recipient(sealForEd25519Recipient(PAIRING_ORDER, PUB), key)).toEqual(PAIRING_ORDER);
      expect(() => openSealedFromEd25519Recipient(sealForEd25519Recipient(SWK, PUB), key)).toThrow(/not a pairing order/);
      for (let i = 0; i < 200; i++) expect(String(sync.call("swk.deriveServiceSecret", { serviceId: `alice--app${i}` }).secret)).toBe(hex(deriveServiceSecret(SWK, `alice--app${i}`)));
    } finally {
      sync.close();
      await k.cleanup();
    }
  });

  it("opens a blob sealed to the box and fails closed on a different one", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock);
      const blob = sealForEd25519Recipient(PAIRING_ORDER, PUB);
      expect(unhex((await c.call("unseal", { blob: hex(blob), purpose: "pairing-order" })).plain)).toEqual(PAIRING_ORDER);
      const other = sealForEd25519Recipient(PAIRING_ORDER, ed.getPublicKey(new Uint8Array(32).fill(9)));
      await expect(c.call("unseal", { blob: hex(other), purpose: "pairing-order" })).rejects.toMatchObject({ code: "failed" });
      await expect(c.call("unseal", { blob: hex(sealForEd25519Recipient(SWK, PUB)), purpose: "pairing-order" })).rejects.toMatchObject({ code: "forbidden", message: "the sealed message is not a pairing order" });
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("requires hello, refuses another version and unknown operations, and ends the connection on a bad frame", async () => {
    const k = await startRust();
    try {
      const first = await talk(k.sock, [{ id: 1, op: "status", args: {} }]);
      expect(first.responses[0]).toMatchObject({ id: 1, ok: false, code: "not-hello", message: "say hello first" });
      const v = await talk(k.sock, [{ id: 1, op: "hello", args: { v: 2, component: "x" } }, { id: 2, op: "status", args: {} }]);
      expect(v.responses).toEqual([{ id: 1, ok: false, code: "unsupported-version", message: "keyd speaks protocol 1 only" }]);
      expect(v.closed).toBe(true);
      const u = await talk(k.sock, [{ id: 1, op: "hello", args: { v: KEYD_PROTOCOL_VERSION, component: "x" } }, { id: 2, op: "exportKey", args: {} }, { id: 3, op: "status", args: { extra: 1 } }]);
      expect(u.responses.map((r) => r.code ?? "ok")).toEqual(["ok", "unknown-op", "bad-request"]);
      const bad = await talk(k.sock, [], Buffer.from([0xff, 0xff, 0xff, 0xff]));
      expect(bad).toEqual({ responses: [], closed: true });
      const zero = await talk(k.sock, [], Buffer.from([0, 0, 0, 0]));
      expect(zero).toEqual({ responses: [], closed: true });
      const notJson = await talk(k.sock, [], Buffer.concat([Buffer.from([0, 0, 0, 3]), Buffer.from("{{{")]));
      expect(notJson).toEqual({ responses: [], closed: true });
      // Still serving after all of that.
      const c = await client(k.sock);
      expect((await c.call("status")).publicKey).toBe(hex(PUB));
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("derives, seals and opens exactly as @flagship/protocol does", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock);
      const sealed = await c.call("swk.seal", { pt: hex(enc("secret")) });
      expect(Buffer.from(openLlmPayload({ ciphertext: unhex(sealed.ciphertext), nonce: unhex(sealed.nonce) }, SWK)).toString()).toBe("secret");
      const local = sealLlmPayload(enc("other"), SWK);
      expect(Buffer.from(unhex((await c.call("swk.open", { ciphertext: hex(local.ciphertext), nonce: hex(local.nonce) })).pt)).toString()).toBe("other");
      await expect(c.call("swk.open", { ...sealed, ciphertext: String(sealed.ciphertext).replace(/^../, "00") })).rejects.toMatchObject({ code: "failed" });
      const chunk = await c.call("swk.encryptChunk", { pt: hex(enc("chunk")) });
      expect(Buffer.from(decryptChunk({ ciphertext: unhex(chunk.ciphertext), nonce: unhex(chunk.nonce), contentHash: unhex(chunk.contentHash) }, SWK)).toString()).toBe("chunk");
      const tsChunk = encryptChunk(enc("ts chunk"), SWK);
      expect(Buffer.from(unhex((await c.call("swk.decryptChunk", { ciphertext: hex(tsChunk.ciphertext), nonce: hex(tsChunk.nonce), contentHash: hex(tsChunk.contentHash) })).pt)).toString()).toBe("ts chunk");
      expect((await c.call("swk.deriveServiceSecret", { serviceId: "alice--chess" })).secret).toBe(hex(deriveServiceSecret(SWK, "alice--chess")));
      expect((await c.call("swk.deriveBackupManifestKey")).key).toBe(hex(deriveBackupManifestKey(SWK)));
      expect((await c.call("swk.deriveTlsKey", { serverId: FQDN })).key).toBe(hex(hkdf(sha256, SWK, enc(FQDN), enc("flagship.tls.v1"), 32)));
      expect((await c.call("swk.hkdf", { salt: "", info: "flagship/peer-backup-key/v1" })).key).toBe(hex(hkdf(sha256, SWK, new Uint8Array(0), enc("flagship/peer-backup-key/v1"), 32)));
      expect((await c.call("swk.hkdf", { salt: "", info: "flagship.pb-manifest.v1" })).key).toBe(hex(deriveBackupManifestKey(SWK)));
      await expect(c.call("swk.hkdf", { salt: "", info: "flagship.app-secret.v1" })).rejects.toMatchObject({ code: "forbidden" });
      await expect(c.call("swk.hkdf", { salt: "aa", info: "flagship.pb-manifest.v1" })).rejects.toMatchObject({ code: "bad-request" });
      await expect(c.call("swk.hkdf", { salt: "", info: "" })).rejects.toMatchObject({ code: "bad-request" });
      const g = await c.call("cgk.seal", { pt: hex(enc("gossip")) });
      expect(Buffer.from(openGossip(unhex(g.blob), CGK)).toString()).toBe("gossip");
      expect(Buffer.from(unhex((await c.call("cgk.open", { blob: hex(sealGossip(enc("back"), CGK)) })).pt)).toString()).toBe("back");
      const info = enc("flagship/app-copy-env/v1|alice--chess|home");
      expect((await c.call("cgk.deriveAppCopyEnvKey", { info: hex(info) })).key).toBe(hex(hkdf(sha256, CGK, new Uint8Array(0), info, 32)));
      await expect(c.call("cgk.deriveAppCopyEnvKey", { info: hex(enc("flagship/other/v1|x")) })).rejects.toMatchObject({ code: "forbidden" });
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("provisions a key once, refuses a different one, and writes the file the TS backend reads", async () => {
    const k = await startRust({ swk: false, cgk: false });
    try {
      const c = await client(k.sock);
      const hello = await c.call("status");
      expect(hello).toMatchObject({ hasSwk: false, hasCgk: false });
      await expect(c.call("swk.seal", { pt: "00" })).rejects.toMatchObject({ code: "not-provisioned" });
      const token = ceremonyToken(k.dir);
      expect(statSync(join(k.dir, "provision-ceremony.token")).mode & 0o777).toBe(0o400);
      await expect(c.call("provision.swk", { key: hex(SWK) })).rejects.toMatchObject({ code: "bad-request", message: "ceremony must be lowercase hex" });
      await expect(c.call("provision.swk", { key: hex(SWK), ceremony: "00".repeat(32) })).rejects.toMatchObject({ code: "forbidden", message: "a raw key is let in only during the boot ceremony" });
      expect((await c.call("provision.swk", { key: hex(SWK), ceremony: token })).stored).toBe(true);
      expect((await c.call("provision.swk", { key: hex(SWK), ceremony: token })).already).toBe(true);
      await expect(c.call("provision.swk", { key: hex(new Uint8Array(32).fill(7)), ceremony: token })).rejects.toMatchObject({ code: "forbidden", message: "swk is already provisioned" });
      await expect(c.call("provision.swk", { key: "00", ceremony: token })).rejects.toMatchObject({ code: "bad-request" });
      await expect(c.call("provision.cgk", delivery("cgk", toBox(CGK, CGKD), new Uint8Array(32).fill(1)))).rejects.toMatchObject({ code: "forbidden", message: "the owner did not sign this delivery for this box" });
      expect(await c.call("provision.cgk", delivery("cgk", toBox(CGK, CGKD)))).toEqual({ stored: true });
      expect(readKeyFile(join(k.dir, "cgk.key"))).toEqual(CGK);
      c.close();
      const file = join(k.dir, "swk.key");
      expect(statSync(file).mode & 0o777).toBe(0o400);
      expect(readFileSync(file, "utf8")).toBe(hex(SWK) + "\n");
      expect(readKeyFile(file)).toEqual(SWK);
    } finally {
      await k.cleanup();
    }
  });

  it("makes the ML-DSA seed once, next to the STK, and signs hybrid under the same purpose list", async () => {
    const k = await startRust({ pq: false });
    try {
      const file = join(k.dir, "identity-mldsa.key");
      expect(statSync(file).mode & 0o777).toBe(0o400);
      const seed = readKeyFile(file)!;
      expect(seed).toHaveLength(32);
      expect(seed).not.toEqual(SEED);
      const pk = hybridSigKeygen(SEED, seed).publicKey;
      const c = await client(k.sock);
      expect(await c.call("pq.status")).toEqual({ publicKey: hex(PUB), mldsaPublicKey: hex(pk.subarray(32)), kemPublicKey: hex(KEM_PUB) });
      // The receive key's binding: Rust and TS sign it alike, and refuse another key's.
      const kemMsg = enc(`flagship/box-kem-binding/v1|${FQDN}|${hex(PUB)}|${boxKemKeyIdHex(KEM_PUB)}|1`);
      const kemSig = unhex((await c.call("sign.hybrid", { msg: hex(kemMsg) })).sig);
      expect(() => hybridVerify(pk, "flagship/box-kem-binding/v1", kemMsg, kemSig)).not.toThrow();
      const otherKem = enc(`flagship/box-kem-binding/v1|${FQDN}|${hex(PUB)}|${boxKemKeyIdHex(hybridSealKeygen(new Uint8Array(32).fill(9)).publicKey)}|1`);
      await expect(c.call("sign.hybrid", { msg: hex(otherKem) })).rejects.toMatchObject({ code: "forbidden", message: "the box vouches only for its own receive key, as the box" });
      // The TS backend reading the same file answers the same key.
      const ts = new KeydService({ identitySeed: SEED, pqSeed: seed, kemSeed: KEM_SEED });
      expect(ts.handle({ op: "pq.status", args: {} } as never).result).toEqual({ publicKey: hex(PUB), mldsaPublicKey: hex(pk.subarray(32)), kemPublicKey: hex(KEM_PUB) });
      const msg = enc("flagship/daemon-status/v1|home|x");
      for (const sig of [unhex((await c.call("sign.hybrid", { msg: hex(msg) })).sig), unhex(ts.handle({ op: "sign.hybrid", args: { msg: hex(msg) } } as never).result.sig)]) {
        expect(sig).toHaveLength(3373);
        expect(() => hybridVerify(pk, "flagship/daemon-status/v1", msg, sig)).not.toThrow();
      }
      // The box's own binding, signed by the Rust backend, verifies as a box-stk binding.
      const st = { role: "box-stk" as const, subjectId: FQDN, ed25519PubHex: hex(PUB), mldsaPubHex: hex(pk.subarray(32)), issuedAt: 1 };
      const sig = (await c.call("sign.hybrid", { msg: hex(canonicalPqKeyBinding(st)) })).sig as string;
      expect(verifyPqKeyBinding({ v: 1, ...st, signature: sig }, { role: "box-stk", subjectId: FQDN, ed25519PubHex: hex(PUB), now: 2 }).mldsaPubHex).toBe(st.mldsaPubHex);
      c.close();
      // A restart keeps the seed.
      await k.stop();
      const again = await spawnRust(k.dir);
      try {
        const c2 = await client(again.sock);
        expect((await c2.call("pq.status")).mldsaPublicKey).toBe(hex(pk.subarray(32)));
        c2.close();
      } finally {
        await again.stop();
      }
    } finally {
      rmSync(k.dir, { recursive: true, force: true });
    }
  });

  it("applies the default rate limits like the TS service", async () => {
    const k = await startRust({ cgk: false }, { FLAGSHIP_KEYD_RATE_LIMITS: JSON.stringify({ "provision.cgk": { perSecond: 0.1, burst: 3 }, "*": { perSecond: 5000, burst: 10000 } }) });
    try {
      const c = await client(k.sock);
      const results: string[] = [];
      const token = ceremonyToken(k.dir);
      for (let i = 0; i < 5; i++) results.push(await c.call("provision.cgk", { key: hex(CGK), ceremony: token }).then(() => "ok", (e) => e.code));
      // The first fills the slot and spends the ceremony; the limiter counts the calls either way.
      expect(results.map((r) => (r === "rate-limited" ? r : "passed"))).toEqual(["passed", "passed", "passed", "rate-limited", "rate-limited"]);
      expect(results[0]).toBe("ok");
      expect((await c.call("status")).publicKey).toBe(hex(PUB));
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("rate limits a flood without taking the daemon down", async () => {
    const k = await startRust({}, { FLAGSHIP_KEYD_RATE_LIMITS: JSON.stringify({ sign: { perSecond: 0.001, burst: 3 }, "*": { perSecond: 1000, burst: 1000 } }) });
    try {
      const c = await client(k.sock);
      const msg = hex(enc("flagship/secret-request/v1|x"));
      const results = await Promise.all(Array.from({ length: 6 }, () => c.call("sign", { msg }).then(() => "ok", (e) => e.code)));
      expect(results.filter((r) => r === "ok")).toHaveLength(3);
      expect(results.filter((r) => r === "rate-limited")).toHaveLength(3);
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("writes the TS audit line, never keys or messages", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock, "audit-test");
      await c.call("sign", { msg: hex(enc("flagship/secret-request/v1|top-secret-payload")) });
      await c.call("sign", { msg: hex(enc("flagship/root-entitlement/v1|x")) }).catch(() => {});
      c.close();
      await new Promise((r) => setTimeout(r, 100));
      const lines = readFileSync(k.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(lines.map((l) => Object.keys(l))).toEqual([
        ["t", "key", "op", "component", "ok"],
        ["t", "key", "op", "component", "ok", "purpose"],
        ["t", "key", "op", "component", "ok", "code"],
      ]);
      expect(lines[1]).toMatchObject({ key: hex(PUB).slice(0, 16), op: "sign", component: "audit-test", ok: true, purpose: "flagship/secret-request/v1" });
      expect(lines[2]).toMatchObject({ op: "sign", ok: false, code: "forbidden" });
      const log = readFileSync(k.audit, "utf8");
      for (const secret of ["top-secret-payload", hex(SEED), hex(SWK), hex(CGK)]) expect(log).not.toContain(secret);
    } finally {
      await k.cleanup();
    }
  });

  it("refuses a caller whose uid is not allowed, before reading anything", async () => {
    const other = String((process.getuid?.() ?? 0) + 4242);
    const k = await startRust({}, { FLAGSHIP_KEYD_ALLOW_UIDS: other, FLAGSHIP_KEYD_ALLOW_GIDS: "" });
    try {
      const r = await talk(k.sock, [{ id: 1, op: "hello", args: { v: 1, component: "x" } }]);
      expect(r).toEqual({ responses: [], closed: true });
      await expect(client(k.sock)).rejects.toThrow();
      await new Promise((r) => setTimeout(r, 50));
      expect(readFileSync(k.audit, "utf8")).toContain('"op":"connect","component":"-","ok":false,"code":"forbidden"');
    } finally {
      await k.cleanup();
    }
  });

  it("refuses to start over a live socket, and SIGTERM removes the socket", async () => {
    const k = await startRust();
    try {
      await expect(spawnRust(k.dir)).rejects.toThrow(/already running/);
      expect(await k.stop()).toBe(0);
      expect(existsSync(k.sock)).toBe(false);
      // A stale socket file from a crash is cleared on the next start.
      writeFileSync(k.sock, "");
      const again = await spawnRust(k.dir);
      expect(await again.stop()).toBe(0);
    } finally {
      await k.cleanup();
    }
  });

  it("refuses group- or world-readable key files, like readKeyFile", async () => {
    const dir = stateDir();
    try {
      rmSync(join(dir, "swk.key"));
      writeFileSync(join(dir, "swk.key"), hex(SWK) + "\n", { mode: 0o440 });
      await expect(spawnRust(dir)).rejects.toThrow(/must not be readable by group or others/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives the same answer, code and message as the TS backend for the same requests", async () => {
    const rust = await startRust();
    const ts = await startTs();
    try {
      const big = "61".repeat(256 * 1024 + 1);
      const boot = (role: string, key: string) => hex(enc(`flagship/boot-auth/v1|${role}|${FQDN}|GET|/x|${key}|aabb|1`));
      const susp = (seq: string, action = "suspend", signer = "box") => hex(enc(`flagship/boot-suspension/v1|${FQDN}|2|${seq}|${action}|r|${signer}|1`));
      const blob = (n: number) => "00".repeat(n);
      const bind = (role: string, ed: string, ml: string) => hex(enc(`flagship/pq-key-binding/v1|${role}|${FQDN}|${ed}|${ml}|1`));
      // [op, args, compare the whole result?]
      const cases: Array<[string, Record<string, unknown>, boolean]> = [
        ["status", {}, true], ["status", { extra: 1 }, true], ["status", { "2": 1, b: 1, "10": 1 }, true],
        ["sign", { msg: hex(enc("flagship/inject/v1|a|b")) }, true],
        ...IDENTITY_VECTORS.map((m): [string, Record<string, unknown>, boolean] => ["sign", { msg: hex(enc(m)) }, true]), ["sign", { msg: hex(enc("﻿flagship/inject/v1|a")) }, true],
        ["sign", { msg: "" }, true], ["sign", { msg: "0" }, true], ["sign", { msg: "AA" }, true], ["sign", {}, true], ["sign", { msg: 7 }, true],
        ["sign", { msg: big }, true], ["sign", { msg: hex(enc("flagship/root-entitlement/v1|x")) }, true], ["sign", { msg: hex(enc("x".repeat(300) + "|")) }, true],
        ["sign", { msg: susp("1") }, true], ["sign", { msg: susp("0") }, true], ["sign", { msg: susp(" 7 ") }, true], ["sign", { msg: susp("1e1") }, true], ["sign", { msg: susp("Infinity") }, true],
        ["sign", { msg: susp("1", "resume") }, true], ["sign", { msg: susp("1", "suspend", "owner") }, true],
        ["sign", { msg: boot("box", hex(PUB)) }, true], ["sign", { msg: boot("box", "00") }, true], ["sign", { msg: boot("owner", hex(PUB)) }, true],
        ["sign", { msg: hex(enc("flagship/app-release/v1|a|1")) }, true], ["sign", { msg: hex(enc("flagship/pb-checkin/v1|a|1")) }, true],
        ["sign", { msg: hex(enc("flagship/pb-root-deposit/v1|a|1")) }, true], ["sign", { msg: hex(enc("flagship/membership/v1|a")) }, true], ["sign", { msg: hex(enc("flagship/service-grant/v1|a")) }, true],
        ["pq.status", {}, true], ["pq.status", { x: 1 }, true],
        ["sign.hybrid", { msg: hex(enc("flagship/daemon-status/v1|a|b")) }, false], ["sign.hybrid", { msg: boot("box", hex(PUB)) }, false],
        ["sign.hybrid", { msg: boot("owner", hex(PUB)) }, true], ["sign.hybrid", { msg: hex(enc("pb-put|x")) }, true], ["sign.hybrid", { msg: hex(enc("pb/request-peers/v1|x")) }, true],
        ["sign.hybrid", { msg: hex(enc("flagship/root-entitlement/v1|x")) }, true], ["sign.hybrid", {}, true], ["sign.hybrid", { msg: "zz" }, true], ["sign.hybrid", { msg: big }, true],
        ["sign.hybrid", { msg: bind("box-stk", hex(PUB), MLDSA_PUB_HEX) }, false], ["sign.hybrid", { msg: bind("admin-root", hex(PUB), MLDSA_PUB_HEX) }, true],
        ["sign.hybrid", { msg: bind("box-stk", "00".repeat(32), MLDSA_PUB_HEX) }, true], ["sign.hybrid", { msg: bind("box-stk", hex(PUB), "00".repeat(1952)) }, true],
        ["sign.hybrid", { msg: bind("box-stk", hex(PUB), MLDSA_PUB_HEX) + hex(enc("|x")) }, true],
        ["sign", { msg: bind("box-stk", hex(PUB), MLDSA_PUB_HEX) }, true], ["sign", { msg: hex(enc(`flagship/boot-key-binding/v2|${FQDN}|${hex(PUB)}|1`)) }, true],
        ["sign.hybrid", { msg: hex(enc(`flagship/boot-key-binding/v2|${FQDN}|${hex(PUB)}|1`)) }, false],
        ["unseal", { blob: blob(43), purpose: "pairing-order" }, true], ["unseal", { blob: blob(44), purpose: "pairing-order" }, true], ["unseal", { blob: blob(100), purpose: "pairing-order" }, true],
        ["unseal", { blob: blob(10), x: 1 }, true], ["unseal", { blob: blob(44) }, true], ["unseal", { blob: blob(44), purpose: "swk" }, true],
        ["unseal", { blob: hex(sealForEd25519Recipient(PAIRING_ORDER, PUB)), purpose: "pairing-order" }, true], ["unseal", { blob: hex(sealForEd25519Recipient(SWK, PUB)), purpose: "pairing-order" }, true],
        ["unseal", { blob: hex(sealForEd25519Recipient(enc('{"request":{"type":"add-paired-session"},"signature":1}'), PUB)), purpose: "pairing-order" }, true],
        ["unseal", { blob: hex(sealForEd25519Recipient(enc('[{"request":{"type":"add-paired-session"},"signature":"a"}]'), PUB)), purpose: "pairing-order" }, true],
        ["unseal", { blob: hex(sealForEd25519Recipient(enc("\ufeff" + new TextDecoder().decode(PAIRING_ORDER)), PUB)), purpose: "pairing-order" }, true],
        ["unseal", { blob: hex(sealForEd25519Recipient(Uint8Array.of(0xff, 0x7b), PUB)), purpose: "pairing-order" }, true],
        ["unseal", { blob: hex(toBox(enc(`flagship/disk-rekey-key/v1|${FQDN}|2|${"ab".repeat(64)}`), DISK)), purpose: "disk-rekey-key" }, true],
        ["unseal", { blob: hex(toBox(enc(`flagship/disk-rekey-key/v1|${FQDN}|02|${"ab".repeat(64)}`), DISK)), purpose: "disk-rekey-key" }, true],
        ["unseal", { blob: hex(toBox(PAIRING_ORDER, DISK)), purpose: "disk-rekey-key" }, true], ["unseal", { blob: hex(sealForEd25519Recipient(enc(`flagship/disk-rekey-key/v1|${FQDN}|2|${"ab".repeat(64)}`), PUB)), purpose: "disk-rekey-key" }, true],
        ["swk.hkdf", { salt: "", info: "flagship/peer-backup-key/v1" }, true], ["swk.hkdf", { salt: "", info: "flagship.pb-manifest.v1" }, true], ["swk.hkdf", { salt: "aa", info: "flagship.pb-manifest.v1" }, true],
        ["swk.hkdf", { salt: "", info: "flagship.app-secret.v1" }, true], ["swk.hkdf", { salt: "", info: "flagship.chunk.v1" }, true],
        ["swk.deriveServiceSecret", { serviceId: "habit-tracker" }, true], ["swk.deriveServiceSecret", { serviceId: "a--b--c" }, true], ["swk.deriveServiceSecret", { serviceId: "a---b" }, true],
        ["swk.deriveServiceSecret", { serviceId: "Alice--chess" }, true], ["swk.deriveServiceSecret", { serviceId: "a--" }, true], ["swk.deriveServiceSecret", { serviceId: "a--b-" }, true], ["swk.deriveServiceSecret", { serviceId: "a".repeat(64) }, true],
        ["swk.hkdf", { salt: "aa", info: "flagship.llm.v1" }, true], ["swk.hkdf", { salt: "aa", info: "nope" }, true], ["swk.hkdf", { salt: "a", info: "flagship.llm.v1" }, true],
        ["swk.hkdf", { info: "flagship.llm.v1" }, true], ["swk.hkdf", { salt: blob(513), info: "flagship.llm.v1" }, true], ["swk.hkdf", { salt: "", info: "x".repeat(129) }, true],
        ["swk.open", { ciphertext: blob(16), nonce: blob(11) }, true], ["swk.open", { ciphertext: blob(15), nonce: blob(12) }, true], ["swk.open", { ciphertext: blob(16), nonce: blob(12) }, true],
        ["swk.decryptChunk", { ciphertext: blob(16), nonce: blob(12), contentHash: blob(31) }, true], ["swk.decryptChunk", { ciphertext: blob(20), nonce: blob(12), contentHash: blob(32) }, true],
        ["swk.seal", { pt: "zz" }, true], ["swk.seal", { pt: "", more: 1 }, true], ["swk.encryptChunk", {}, true],
        ["swk.deriveServiceSecret", { serviceId: "alice--chess" }, true], ["swk.deriveServiceSecret", { serviceId: "" }, true], ["swk.deriveServiceSecret", { serviceId: "x".repeat(201) }, true],
        ["swk.deriveServiceSecret", { serviceId: "a\u0001" }, true], ["swk.deriveServiceSecret", { serviceId: "\u{1F600}".repeat(100) }, true], ["swk.deriveServiceSecret", { serviceId: "\u{1F600}".repeat(101) }, true],
        ["swk.deriveTlsKey", { serverId: FQDN }, true], ["swk.deriveTlsKey", { serverId: 3 }, true], ["swk.deriveBackupManifestKey", {}, true], ["swk.deriveBackupManifestKey", { a: 1 }, true],
        ["cgk.open", { blob: blob(27) }, true], ["cgk.open", { blob: blob(28) }, true],
        ["cgk.deriveAppCopyEnvKey", { info: hex(enc("flagship/app-copy-env/v1|a")) }, true], ["cgk.deriveAppCopyEnvKey", { info: hex(enc("﻿flagship/app-copy-env/v1|a")) }, true],
        ["cgk.deriveAppCopyEnvKey", { info: "" }, true], ["cgk.deriveAppCopyEnvKey", { info: hex(enc("flagship/app-copy-env/v2|a")) }, true],
        ["cgk.gossipMac", { msg: hex(enc("flagship/gossip/v2|alice|x")) }, true], ["cgk.gossipMac", { msg: hex(enc("flagship/access-sync/v1|x")) }, true],
        ["cgk.gossipMac", { msg: "" }, true], ["cgk.gossipMac", { msg: blob(64 * 1024 + 1) }, true], ["cgk.gossipMac", { msg: "aa", x: 1 }, true],
        ["cgk.accessSyncMac", { msg: hex(enc("flagship/access-sync/v1|push|a|b")) }, true], ["cgk.accessSyncMac", { msg: hex(enc("flagship/gossip/v2|x")) }, true],
        ["tls.createKey", { names: FQDN }, true], ["tls.createKey", { names: [1] }, true], ["tls.createKey", { names: [] }, true], ["tls.createKey", { names: ["evil.example.com"] }, true],
        ["tls.createKey", { names: ["not a name"] }, true], ["tls.createKey", { names: Array(9).fill(FQDN) }, true], ["tls.createKey", { names: [`x.${FQDN}`] }, true],
        ["tls.createKey", { names: [FQDN.toUpperCase()] }, false],
        // The account's wildcard (boxCertSans with an admin's grant), and nothing wider.
        ["tls.createKey", { names: ["*.alice.flagship.services", `*.${FQDN}`] }, false], ["tls.createKey", { names: ["*.flagship.services"] }, true],
        ["tls.csr", { handle: "nope" }, true], ["tls.csr", { handle: blob(16) }, true], ["tls.csr", {}, true],
        ["tls.install", { handle: blob(16), chain: "not pem!" }, true], ["tls.install", { handle: blob(16), chain: "abc" }, true], ["tls.install", { handle: "x", chain: "abc" }, true],
        ["tls.activate", { handle: blob(16) }, true], ["tls.activate", { handle: blob(16), slot: "apps" }, true], ["tls.activate", { handle: blob(16), slot: "x" }, true],
        ["tls.activate", { handle: blob(16), slot: null }, true], ["tls.activate", { handle: "x", slot: 1 }, true], ["tls.sign", { handle: blob(16), digest: blob(31) }, true], ["tls.sign", { handle: blob(16), digest: blob(32) }, true],
        ["tls.sign", { handle: blob(16), ...t13(new Uint8Array(32)) }, true], ["tls.sign", { handle: blob(16), ...t13(new Uint8Array(33)) }, true], ["tls.sign", { handle: blob(16), ...t13(new Uint8Array(49)) }, true],
        ["tls.sign", { handle: blob(16), tls: "1.1", transcriptHash: blob(32) }, true], ["tls.sign", { handle: blob(16), ...t13(new Uint8Array(32)), clientRandom: blob(32) }, true],
        ["tls.sign", { handle: blob(16), ...t12() }, true], ["tls.sign", { handle: blob(16), ...t12({ clientRandom: blob(31) }) }, true],
        ["tls.sign", { handle: blob(16), ...t12({ params: hex(Uint8Array.of(3, 0, 0x17, 65, 2, ...new Uint8Array(64))) }) }, true],
        ["tls.sign", { handle: blob(16), ...t12({ params: hex(Uint8Array.of(3, 0, 0x1d, 32, ...new Uint8Array(32))) }) }, true],
        ["tls.sign", { handle: blob(16), ...t12({ params: hex(Uint8Array.of(3, 0, 0x1d, 32, ...new Uint8Array(33))) }) }, true],
        ["tls.sign", { handle: blob(16), ...t12({ params: hex(enc("flagship/x/v1|a")) }) }, true], ["tls.sign", { handle: blob(16), ...t12({ params: "" }) }, true],
        ["tls.sign", { handle: blob(16), tls: "1.2", transcriptHash: blob(32) }, true], ["tls.sign", { tls: "1.3", transcriptHash: blob(32) }, true],
        ["tls.remove", { handle: blob(16) }, true], ["tls.active", {}, true], ["tls.list", { x: 1 }, true],
        ["tls.directNames", { names: "game--alice.fshp.app" }, true], ["tls.directNames", { names: [1] }, true], ["tls.directNames", {}, true],
        ["tls.directNames", { names: [], x: 1 }, true], ["tls.directNames", { names: ["game--bob.fshp.app"] }, true], ["tls.directNames", { names: ["game.fshp.app"] }, true],
        ["tls.directNames", { names: ["Game--alice.fshp.app"] }, true], ["tls.directNames", { names: ["a--b--alice.fshp.app"] }, true], ["tls.directNames", { names: ["-a--alice.fshp.app"] }, true],
        ["tls.directNames", { names: ["a--alice.fshp.app.evil.com"] }, true], ["tls.directNames", { names: [`${"a".repeat(31)}--alice.fshp.app`] }, true], ["tls.directNames", { names: ["a--al.fshp.app"] }, true],
        ["tls.directNames", { names: Array.from({ length: 17 }, (_, i) => `a${i}--alice.fshp.app`) }, true],
        ["tls.createKey", { names: ["game--alice.fshp.app"] }, true],
        ["tls.directNames", { names: ["game--alice.fshp.app", "chess--alice.fshp.app", "game--alice.fshp.app"] }, true],
        ["tls.createKey", { names: ["game--alice.fshp.app", FQDN] }, true], ["tls.createKey", { names: ["game--alice.fshp.app"] }, false],
        ["tls.activate", { handle: blob(16), slot: "direct" }, true], ["tls.directNames", { names: ["chess--alice.fshp.app"] }, true], ["tls.directNames", { names: [] }, true],
        ["acme.jwk", {}, true], ["acme.sign", { kind: "newOrder" }, true], ["acme.sign", { kind: "x", url: "u", nonce: "n" }, true],
        ["acme.sign", { kind: "newOrder", url: "https://acme-v02.api.letsencrypt.org/acme/new-order", nonce: "abcdefghij", names: [FQDN] }, true],
        ["acme.sign", { kind: "postAsGet", url: "https://acme-v02.api.letsencrypt.org/acme/order/1", nonce: "abcdefghij", kid: "k" }, true],
        ["acme.sign", { kind: "revoke", url: "u", nonce: "n", kid: "k", certificate: "00" }, true], ["acme.sign", { bogus: 1 }, true],
        ["acme.importGranted", { blob: blob(43) }, true], ["acme.importGranted", { blob: blob(60) }, true],
        ["provision.swk", { key: hex(SWK) }, true], ["provision.swk", { key: blob(32) }, true], ["provision.cgk", { key: blob(31) }, true], ["provision.cgk", {}, true],
        ["provision.swk", { sealed: hex(toBox(SWK, SWKD)) }, true], ["provision.swk", { sealed: hex(toBox(CGK, SWKD)) }, true],
        ["provision.cgk", { sealed: hex(toBox(enc("x"), CGKD)) }, true], ["provision.cgk", { sealed: blob(44) }, true], ["provision.cgk", { sealed: blob(43) }, true],
        ["provision.cgk", { key: hex(CGK), sealed: blob(44) }, true], ["provision.cgk", { key: null }, true], ["provision.cgk", { sealed: "zz" }, true],
        ["provision.swk", { key: hex(SWK), ceremony: blob(32) }, true], ["provision.swk", { key: hex(SWK), ceremony: blob(31) }, true], ["provision.swk", { key: hex(SWK), ceremony: blob(32), signature: blob(64) }, true],
        ["provision.cgk", delivery("cgk", toBox(CGK, CGKD)), true], ["provision.cgk", delivery("swk", toBox(CGK, CGKD)), true],
        ["provision.cgk", delivery("cgk", toBox(CGK, CGKD), new Uint8Array(32).fill(1)), true], ["provision.cgk", delivery("cgk", toBox(CGK, CGKD), OWNER_SEED, "home.bob.flagship.services"), true],
        ["provision.cgk", delivery("cgk", toBox(CGK, CGKD), OWNER_SEED, FQDN.toUpperCase()), true],
        ["provision.cgk", delivery("cgk", toBox(SWK, CGKD)), true], ["provision.cgk", delivery("cgk", toBox(enc("x"), CGKD)), true],
        ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), issuedAt: -1 }, true], ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), issuedAt: "1" }, true],
        ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), issuedAt: 1.5 }, true], ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), serverDomain: "" }, true],
        ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), signature: blob(63) }, true], ["provision.cgk", { ...delivery("cgk", toBox(CGK, CGKD)), extra: 1 }, true],
      ];
      const frames = [{ id: 1, op: "hello", args: { v: 1, component: "diff" } }, ...cases.map(([op, args], i) => ({ id: i + 2, op, args }))];
      const strip = (r: Record<string, unknown>, whole: boolean) => (whole || r.ok === false ? r : { id: r.id, ok: r.ok });
      const a = await talk(rust.sock, frames, undefined, 8000);
      const b = await talk(ts.sock, frames, undefined, 8000);
      expect(a.responses).toHaveLength(frames.length);
      for (let i = 0; i < cases.length; i++) {
        const whole = cases[i]![2];
        expect(strip(a.responses[i + 1]!, whole), JSON.stringify(cases[i]).slice(0, 200)).toEqual(strip(b.responses[i + 1]!, whole));
      }
      // Request-level refusals answer with id 0, in both.
      const bad = [{ id: 1, op: "hello", args: { v: 1, component: "x" } }, { id: -1, op: "status" }, { id: 1.5, op: "status" }, { id: 2, op: "status", args: [] }, [], { id: 3, op: 4 }, { id: 4, op: "status", zz: 1 }];
      expect((await talk(rust.sock, bad)).responses).toEqual((await talk(ts.sock, bad)).responses);
    } finally {
      await rust.cleanup();
      await ts.stop();
    }
  });
});

describe.skipIf(!HAVE_BIN)("TLS keys in the Rust keyd", () => {
  it("works over the socket and never returns the private key", async () => {
    const k = await startRust();
    try {
      const c = await client(k.sock, "acme");
      const created = await c.call("tls.createKey", { names: [FQDN, `*.${FQDN}`] });
      const csr = unhex((await c.call("tls.csr", { handle: created.handle })).csr);
      const parsed = new Pkcs10CertificateRequest(Buffer.from(csr));
      expect(parsed.subject).toContain(FQDN);
      await expect(c.call("tls.sign", { handle: created.handle, ...t13(new Uint8Array(32)) })).rejects.toMatchObject({ code: "forbidden", message: "this key has no certificate" });
      await expect(c.call("tls.activate", { handle: created.handle })).rejects.toMatchObject({ code: "forbidden" });
      const chain = await issueFor(csr);
      const info = await c.call("tls.install", { handle: created.handle, chain });
      expect(info.names).toEqual([FQDN, `*.${FQDN}`].sort());
      await c.call("tls.activate", { handle: created.handle });
      const listed = await c.call("tls.list");
      expect(JSON.stringify(listed)).not.toMatch(/priv/i);
      // The account's wildcard too (namesFor): without it a granted box failed before its first ACME call.
      expect(listed.allowedNames).toEqual(namesFor(FQDN));
      expect((await c.call("tls.active")).active).toMatchObject({ handle: created.handle, names: [FQDN, `*.${FQDN}`].sort(), legacy: false });
      await expect(c.call("tls.createKey", { names: ["evil.example.com"] })).rejects.toMatchObject({ code: "forbidden" });
      // The bare digest form is gone: keyd signs only the TLS inputs it builds itself.
      await expect(c.call("tls.sign", { handle: created.handle, digest: hex(sha256(new Uint8Array(3))) })).rejects.toMatchObject({ code: "bad-request" });
      await expect(c.call("tls.sign", { handle: created.handle, tls: "1.3", transcriptHash: "00" })).rejects.toMatchObject({ code: "bad-request" });
      const raw = new X509Certificate(chain).publicKey.export({ type: "spki", format: "der" });
      const pub = Uint8Array.from(raw.subarray(raw.length - 65));
      for (const len of [32, 48]) {
        const th = new Uint8Array(len).fill(3);
        const sig = unhex((await c.call("tls.sign", { handle: created.handle, ...t13(th) })).sig);
        expect(p256.verify(sig, sha256(tls13ServerSignedMessage(th)), pub, { prehash: false, format: "der" })).toBe(true);
      }
      const sig12 = unhex((await c.call("tls.sign", { handle: created.handle, ...t12() })).sig);
      expect(p256.verify(sig12, sha256(tls12ServerSignedMessage(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), P256_PARAMS)), pub, { prehash: false, format: "der" })).toBe(true);
      await expect(c.call("tls.remove", { handle: created.handle })).rejects.toMatchObject({ code: "forbidden", message: "the key in service cannot be removed" });
      // A certificate for another key or for more names is refused.
      const b = await c.call("tls.createKey", { names: [FQDN] });
      await expect(c.call("tls.install", { handle: b.handle, chain })).rejects.toMatchObject({ code: "forbidden", message: "the certificate is not for this key" });
      const bCsr = unhex((await c.call("tls.csr", { handle: b.handle })).csr);
      await expect(c.call("tls.install", { handle: b.handle, chain: await issueFor(bCsr, { names: [FQDN, "evil.example.com"] }) })).rejects.toMatchObject({ message: "the certificate names more than this key was made for" });
      await expect(c.call("tls.install", { handle: b.handle, chain: await issueFor(bCsr, { days: -2 }) })).rejects.toMatchObject({ message: "the certificate is not valid now" });
      expect((await c.call("tls.remove", { handle: b.handle })).removed).toBe(true);
      c.close();
    } finally {
      await k.cleanup();
    }
  });

  it("shares its TLS state files with the TS backend, both ways, with identical CSRs and signatures", async () => {
    const dir = stateDir();
    try {
      // TS makes and activates a key; Rust serves it.
      const tsTls = new TlsKeys(ALLOWED, join(dir, "tls"));
      const { handle } = tsTls.createKey([FQDN]);
      tsTls.install(handle, await issueFor(tsTls.csr(handle)));
      tsTls.activate(handle);
      const k = await spawnRust(dir);
      const c = await client(k.sock);
      expect(((await c.call("tls.active")).active as { handle: string }).handle).toBe(handle);
      const th = sha256(enc("transcript"));
      expect((await c.call("tls.sign", { handle, ...t13(th) })).sig).toBe(hex(tsTls.signHandshake(handle, tls13ServerSignedMessage(th))));
      expect((await c.call("tls.csr", { handle })).csr).toBe(hex(tsTls.csr(handle)));
      // Rust makes and activates a new one; TS loads it.
      const r = await c.call("tls.createKey", { names: [FQDN, `*.${FQDN}`] });
      const rh = String(r.handle);
      await c.call("tls.install", { handle: rh, chain: await issueFor(unhex((await c.call("tls.csr", { handle: rh })).csr)) });
      await c.call("tls.activate", { handle: rh });
      const keyFile = join(dir, "tls", `${rh}.json`);
      expect(statSync(keyFile).mode & 0o777).toBe(0o400);
      expect(Object.keys(JSON.parse(readFileSync(keyFile, "utf8")))).toEqual(["names", "privHex", "spkiHex", "createdAt", "chainPem", "notBefore", "notAfter"]);
      const again = new TlsKeys(ALLOWED, join(dir, "tls"));
      expect(again.active()?.handle).toBe(rh);
      expect(hex(again.signHandshake(rh, tls13ServerSignedMessage(th)))).toBe((await c.call("tls.sign", { handle: rh, ...t13(th) })).sig);
      expect(hex(again.signHandshake(rh, tls12ServerSignedMessage(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), P256_PARAMS)))).toBe((await c.call("tls.sign", { handle: rh, ...t12() })).sig);
      expect(hex(again.csr(rh))).toBe((await c.call("tls.csr", { handle: rh })).csr);
      expect(again.list().find((x) => x.handle === rh)?.spkiHex).toBe(r.spki);
      // Slots (control and apps side by side): Rust writes them, TS reads them, and tls.active agrees.
      await c.call("tls.activate", { handle, slot: "control" });
      await c.call("tls.activate", { handle: rh, slot: "apps" });
      const served = (await c.call("tls.active")).serving as Array<{ slot: string; handle: string }>;
      expect(served.map((x) => [x.slot, x.handle])).toEqual([["control", handle], ["apps", rh], ["default", rh]]);
      const withSlots = new TlsKeys(ALLOWED, join(dir, "tls"));
      expect(withSlots.servingCerts()).toEqual(served);
      await expect(c.call("tls.remove", { handle })).rejects.toMatchObject({ message: "the key in service cannot be removed" });
      await c.call("tls.activate", { handle: rh });
      expect(((await c.call("tls.active")).serving as unknown[]).length).toBe(1);
      expect(new TlsKeys(ALLOWED, join(dir, "tls")).servingCerts().map((x) => x.slot)).toEqual(["default"]);
      // Direct names: TS sets them and serves one, Rust reads both; Rust drops a name, TS sees its keys gone.
      c.close();
      await k.stop();
      const DIRECT = "game--alice.fshp.app";
      const OTHER = "chess--alice.fshp.app";
      const withDirect = new TlsKeys(ALLOWED, join(dir, "tls"));
      withDirect.setDirectNames([DIRECT, OTHER]);
      const dh = withDirect.createKey([DIRECT]).handle;
      withDirect.install(dh, await issueFor(withDirect.csr(dh)));
      withDirect.activate(dh, "direct");
      const k2 = await spawnRust(dir);
      const c2 = await client(k2.sock);
      expect((await c2.call("tls.list")).directNames).toEqual([OTHER, DIRECT]);
      const served2 = (await c2.call("tls.active")).serving as Array<{ slot: string; handle: string }>;
      expect(served2.map((x) => [x.slot, x.handle])).toEqual([["direct", dh], ["default", rh]]);
      expect(withDirect.servingCerts()).toEqual(served2);
      expect((await c2.call("tls.sign", { handle: dh, ...t13(th) })).sig).toBe(hex(withDirect.signHandshake(dh, tls13ServerSignedMessage(th))));
      const oh = String((await c2.call("tls.createKey", { names: [OTHER] })).handle);
      await c2.call("tls.install", { handle: oh, chain: await issueFor(unhex((await c2.call("tls.csr", { handle: oh })).csr)) });
      await c2.call("tls.activate", { handle: oh, slot: "direct" });
      expect(new TlsKeys(ALLOWED, join(dir, "tls")).servingCerts().map((x) => [x.slot, x.handle])).toEqual([["direct", oh], ["direct", dh], ["default", rh]]);
      expect(await c2.call("tls.directNames", { names: [OTHER] })).toEqual({ names: [OTHER], removed: 1 });
      expect(existsSync(join(dir, "tls", `${dh}.json`))).toBe(false);
      const after = new TlsKeys(ALLOWED, join(dir, "tls"));
      expect(after.directNames()).toEqual([OTHER]);
      expect(after.servingCerts().map((x) => [x.slot, x.handle])).toEqual([["direct", oh], ["default", rh]]);
      c2.close();
      await k2.stop();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

const STAGING = "acme-staging-v02.api.letsencrypt.org";

async function acmeHarness() {
  const k = await startRust();
  const c = await client(k.sock, "acme");
  const mock = new MockAcme();
  (mock as unknown as { host: string }).host = STAGING;
  const issuer = new KeydAcmeIssuer({
    keyd: keydAcmeApi(c),
    directoryUrl: `https://${STAGING}/directory`,
    email: "ops@example.com",
    dns: {
      publishTxt: async (host, value) => {
        (mock.txt.get(host) ?? mock.txt.set(host, new Set()).get(host)!).add(value);
        return async () => {
          mock.txt.get(host)?.delete(value);
          if (mock.txt.get(host)?.size === 0) mock.txt.delete(host);
        };
      },
    },
    fetchImpl: mock.fetch,
    dns01PropagationDelayMs: 0,
    pollIntervalMs: 1,
  });
  return { k, c, mock, issuer, close: async () => (c.close(), await k.cleanup()) };
}

describe.skipIf(!HAVE_BIN)("ACME through the Rust keyd", () => {
  it("runs the whole order with the TS issuer: account, order, DNS-01, finalize, install, revoke", async () => {
    const h = await acmeHarness();
    try {
      const out = await h.issuer.issue([FQDN, `*.${FQDN}`]);
      const leaf = new X509Certificate(out.chainPem);
      expect((leaf.subjectAltName ?? "").split(", ").map((s) => s.replace("DNS:", "")).sort()).toEqual([FQDN, `*.${FQDN}`].sort());
      await h.c.call("tls.activate", { handle: out.handle });
      const kinds = h.mock.log.requests.map((r) => r.kind).filter(Boolean);
      expect(kinds[0]).toBe("newAccount");
      expect(kinds).toContain("finalize");
      expect(h.mock.txt.size).toBe(0);
      await h.issuer.issue([FQDN]);
      expect(h.mock.log.requests.filter((r) => r.kind === "newAccount")).toHaveLength(1);
      await h.issuer.revoke(leaf.raw, 1);
      expect(h.mock.revoked).toHaveLength(1);
      expect(statSync(join(h.k.dir, "acme-account.key")).mode & 0o777).toBe(0o400);
      const seen = JSON.stringify([await h.c.call("acme.jwk"), await h.c.call("tls.list")]);
      expect(seen).not.toMatch(/"d"|priv/i);
      await expect(h.issuer.issue(["evil.example.com"])).rejects.toMatchObject({ code: "forbidden" });
    } finally {
      await h.close();
    }
  });

  it("refuses requests of any shape but the known ones, or to hosts it does not talk to", async () => {
    const h = await acmeHarness();
    try {
      await h.issuer.issue([FQDN]);
      const kid = `https://${STAGING}/acme/acct/acct1`;
      const bad: Array<Record<string, unknown>> = [
        { kind: "newOrder", url: "https://evil.example/acme/new-order", nonce: "abcdefghij", kid, names: [FQDN] },
        { kind: "newOrder", url: `http://${STAGING}/acme/new-order`, nonce: "abcdefghij", kid, names: [FQDN] },
        { kind: "newOrder", url: `https://${STAGING}:8443/acme/new-order`, nonce: "abcdefghij", kid, names: [FQDN] },
        { kind: "newOrder", url: `https://${STAGING}/acme/new-order`, nonce: "abcdefghij", kid: `https://${STAGING}/other`, names: [FQDN] },
        { kind: "newOrder", url: `https://${STAGING}/acme/new-order`, nonce: "abcdefghij", kid, names: ["evil.example.com"] },
        { kind: "finalize", url: `https://${STAGING}/acme/new-order`, nonce: "abcdefghij", kid, handle: "00".repeat(16) },
        { kind: "newAccount", url: `https://${STAGING}/acme/new-acct`, nonce: "abcdefghij", contact: "mailto:a@b.c\nmailto:x@y.z" },
        { kind: "newAccount", url: `https://${STAGING}/acme/new-acct`, nonce: "x", contact: "mailto:a@example.com" },
        { kind: "revoke", url: `https://${STAGING}/acme/revoke-cert`, nonce: "abcdefghij", kid, certificate: "00".repeat(64), reason: 3 },
        { kind: "anything", url: `https://${STAGING}/x`, nonce: "abcdefghij" },
      ];
      for (const args of bad) await expect(h.c.call("acme.sign", args), JSON.stringify(args)).rejects.toThrow();
    } finally {
      await h.close();
    }
  });

  it("signs byte-identical JWS to the TS backend for the same granted account key", async () => {
    const pem = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }) as string;
    const blob = hex(sealForEd25519Recipient(enc(pem), PUB));
    const rust = await startRust();
    const ts = await startTs();
    try {
      const rc = await client(rust.sock);
      const tc = await client(ts.sock);
      const rj = await rc.call("acme.importGranted", { blob });
      expect(rj).toEqual(await tc.call("acme.importGranted", { blob }));
      await expect(rc.call("acme.importGranted", { blob })).rejects.toMatchObject({ code: "forbidden" });
      expect(await rc.call("acme.jwk")).toEqual(await tc.call("acme.jwk"));
      const LE = `https://${LETS_ENCRYPT_HOSTS[0]}`;
      const kid = `${LE}/acme/acct/123`;
      const reqs: Array<Record<string, unknown>> = [
        { kind: "newAccount", url: `${LE}/acme/new-acct`, nonce: "abcdefghij", contact: "mailto:ops@example.com" },
        { kind: "newOrder", url: `${LE}/acme/new-order`, nonce: "abcdefghij", kid, names: [FQDN.toUpperCase(), `*.${FQDN}`, FQDN] },
        { kind: "postAsGet", url: `${LE}/acme/order/1/2`, nonce: "abcdefghij", kid },
        { kind: "challenge", url: `${LE}/acme/chall-v3/1/x`, nonce: "abcdefghij", kid },
        { kind: "newOrder", url: `${LE}/acme/new-order`, nonce: "abcdefghij", kid, names: ["evil.example.com"] },
        { kind: "newAccount", url: `${LE}/acme/new-acct`, nonce: "abcdefghij", contact: "ops@example.com" },
        { kind: "challenge", url: `${LE}/acme/order/1`, nonce: "abcdefghij", kid },
        { kind: "postAsGet", url: `${LE}/acme/order/1`, nonce: "abcdefghij", kid: `${LE}/acme/new-acct` },
      ];
      for (const r of reqs) {
        const a = await rc.call("acme.sign", r).catch((e) => ({ code: e.code, message: e.message }));
        const b = await tc.call("acme.sign", r).catch((e) => ({ code: e.code, message: e.message }));
        expect(a, JSON.stringify(r)).toEqual(b);
      }
      // Refused when not P-256 or not sealed to this box.
      const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }) as string;
      const fresh = await startRust();
      const fc = await client(fresh.sock);
      await expect(fc.call("acme.importGranted", { blob: hex(sealForEd25519Recipient(enc(rsa), PUB)) })).rejects.toMatchObject({ code: "bad-request" });
      await expect(fc.call("acme.importGranted", { blob: hex(sealForEd25519Recipient(enc(pem), ed.getPublicKey(new Uint8Array(32).fill(1)))) })).rejects.toMatchObject({ code: "failed" });
      const sec1 = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "sec1", format: "pem" }) as string;
      expect(((await fc.call("acme.importGranted", { blob: hex(sealForEd25519Recipient(enc(sec1), PUB)) })).jwk as { crv: string }).crv).toBe("P-256");
      fc.close();
      await fresh.cleanup();
      rc.close();
      tc.close();
    } finally {
      await rust.cleanup();
      await ts.stop();
    }
  });

  it("is absent when keyd has no policy (no TLS names)", async () => {
    const k = await startRust({ fqdn: null });
    try {
      const c = await client(k.sock);
      await expect(c.call("tls.list")).rejects.toMatchObject({ code: "not-provisioned", message: "this keyd serves no TLS keys" });
      await expect(c.call("acme.jwk")).rejects.toMatchObject({ code: "not-provisioned", message: "this keyd serves no ACME account" });
      c.close();
    } finally {
      await k.cleanup();
    }
  });
});

describe.skipIf(!HAVE_BIN)("master evidence in the Rust keyd", () => {
  it("signs master only with the owner's evidence, with the TS keyd's answers", async () => {
    const { KeydService } = await import("../src/service.js");
    const { deriveServiceMemberStableId, deriveServiceSecret } = await import("@flagship/protocol");
    const root = new Uint8Array(32).fill(0x24);
    const rootHex = Buffer.from(ed.getPublicKey(root)).toString("hex");
    const dev = Buffer.from(ed.getPublicKey(new Uint8Array(32).fill(0x25))).toString("hex");
    const app = "alice--chess";
    const me = deriveServiceMemberStableId(deriveServiceSecret(SWK, app), Buffer.from(dev, "hex"));
    const grant = `flagship/device-capability-grant/v2|0b6f2d3e-0000-4000-8000-000000000001|alice|dev-1|${dev}|admin,apps|1|${Date.now() + 86_400_000}`;
    const ev = { appId: app, identityPubHex: dev, statement: grant, signatureHex: Buffer.from(ed.sign(new TextEncoder().encode(grant), root)).toString("hex") };
    const dir = stateDir({ owner: false });
    writeFileSync(join(dir, "owner.json"), JSON.stringify({ irkPubHex: OWNER_PUB_HEX, adminRootPubHex: rootHex }), { mode: 0o400 });
    // Root's CA keys for keyd, in both state directories: master needs a recent `.com` list.
    const { signDeviceRevocationList } = await import("@flagship/protocol");
    const caSeed = new Uint8Array(32).fill(0x27);
    const caKeys = JSON.stringify({ v: 1, keys: [Buffer.from(ed.getPublicKey(caSeed)).toString("hex")], validFrom: Date.now() - 86_400_000, validUntil: Date.now() + 86_400_000 });
    writeFileSync(join(dir, "ca-keys.json"), caKeys);
    const k = await spawnRust(dir);
    const tsDir = mkdtempSync(join(tmpdir(), "tkeyd-held-"));
    writeFileSync(join(tsDir, "ca-keys.json"), caKeys);
    const ts = new KeydService({
      identitySeed: SEED, swk: SWK, owner: { irkPubHex: OWNER_PUB_HEX, serverFqdn: FQDN, adminRootPubHex: rootHex }, revocationsPath: join(tsDir, "revocations.json"),
      caKeysPath: join(tsDir, "ca-keys.json"), revocationListPath: join(tsDir, "revocation-list.json"),
    });
    try {
      const c = await client(k.sock);
      const listOf = (ids: string[], at: number, key = caSeed, irk = OWNER_PUB_HEX) => ({ list: signDeviceRevocationList({ irkPubHex: irk, issuedAt: at, grantIds: ids }, key) });
      for (const [op, args] of [
        ["sign.identity", { msg: hex(enc(`flagship/inject/v1|${app}|${me}|master|${Date.now()}`)), ...ev }],
        ["evidence.list", listOf([], Date.now() - 5000, new Uint8Array(32).fill(0x28))],
        ["evidence.list", listOf([], Date.now() - 5000, caSeed, rootHex)],
        ["evidence.list", { list: { ...listOf(["grant-0000-0001"], Date.now() - 5000).list, grantIds: [] } }],
        ["evidence.list", { list: 1 }],
        ["evidence.list", listOf(["grant-0000-0009"], Date.now() - 5000)],
        ["evidence.list", listOf([], Date.now() - 6000)],
      ] as const) {
        const tsA = (() => {
          try {
            return { ok: ts.handle({ op, args } as never).result };
          } catch (e) {
            return { err: (e as Error).message };
          }
        })();
        let rsA: unknown;
        try {
          rsA = { ok: await c.call(op, args as Record<string, unknown>) };
        } catch (e) {
          rsA = { err: (e as Error).message };
        }
        expect(rsA, `${op} ${JSON.stringify(args).slice(0, 80)}`).toEqual(tsA);
      }
      expect(readFileSync(join(dir, "revocation-list.json"), "utf8")).toBe(readFileSync(join(tsDir, "revocation-list.json"), "utf8"));
      const msgOk = hex(enc(`flagship/inject/v1|${app}|${me}|master|${Date.now()}`));
      const other = hex(enc(`flagship/inject/v1|${app}|${"0".repeat(32)}|master|1`));
      const tsAnswer = (op: string, args: Record<string, unknown>) => {
        try {
          return { ok: ts.handle({ op, args } as never).result };
        } catch (e) {
          return { err: (e as Error).message };
        }
      };
      const rsAnswer = async (op: string, args: Record<string, unknown>) => {
        try {
          return { ok: await c.call(op, args) };
        } catch (e) {
          return { err: (e as Error).message };
        }
      };
      for (const [op, args] of [
        ["sign.identity", { msg: msgOk, ...ev }],
        ["sign.identity", { msg: other, ...ev }],
        ["sign.identity", { msg: msgOk, ...ev, signatureHex: "00".repeat(64) }],
        ["sign", { msg: msgOk }],
        ["sign.identity", { msg: hex(enc(`flagship/inject/v1|${app}|${me}|manager|1`)), ...ev }],
      ] as const) {
        expect(await rsAnswer(op, args), `${op} ${JSON.stringify(args).slice(0, 60)}`).toEqual(tsAnswer(op, args));
      }
      expect((await rsAnswer("sign.identity", { msg: msgOk, ...ev })).ok).toBeDefined();

      // The owner later demotes the device in this app, then revokes it: both backends keep the
      // same thing on their own disk and refuse the old evidence with the same answer.
      const signed = (st: string, key = root) => ({ statement: st, signatureHex: Buffer.from(ed.sign(enc(st), key)).toString("hex") });
      const demote = signed(`flagship/app-rank/v1|${app}|device:${dev}|member|${Date.now() - 1000}`);
      const revoke = signed(`flagship/revoke-device-capability-grant/v1|0b6f2d3e-0000-4000-8000-000000000001|alice|lost|${Date.now() - 1000}`);
      const steps: Array<[string, Record<string, unknown>]> = [
        ["evidence.note", signed(`flagship/app-rank/v1|${app}|device:${dev}|member|${Date.now() - 1000}`, new Uint8Array(32).fill(0x26))],
        ["evidence.note", { ...demote, extra: 1 }],
        ["evidence.note", { statement: "flagship/other/v1|x", signatureHex: demote.signatureHex }],
        ["sign.identity", { msg: msgOk, ...ev }],
        ["evidence.note", demote],
        ["evidence.note", demote],
        ["sign.identity", { msg: msgOk, ...ev }],
        ["evidence.note", { ...revoke, grantStatement: grant, grantSignatureHex: ev.signatureHex }],
        ["sign.identity", { msg: msgOk, ...ev }],
      ];
      for (const [op, args] of steps) {
        expect(await rsAnswer(op, args), `${op} ${JSON.stringify(args).slice(0, 80)}`).toEqual(tsAnswer(op, args));
      }
      expect(tsAnswer("sign.identity", { msg: msgOk, ...ev }).err).toContain("(revoked)");
      expect(readFileSync(join(dir, "revocations.json"), "utf8")).toBe(readFileSync(join(tsDir, "revocations.json"), "utf8"));
      expect(statSync(join(dir, "revocations.json")).mode & 0o777).toBe(0o600);
    } finally {
      await k.stop();
      rmSync(dir, { recursive: true, force: true });
      rmSync(tsDir, { recursive: true, force: true });
    }
  });
});


describe.skipIf(!HAVE_BIN)("server-archive keys in the Rust keyd (plan G6)", () => {
  it("gives the TS backend's answers, codes and messages, and identical frames", async () => {
    const k = await startRust();
    const t = mkdtempSync(join(tmpdir(), "tkeyd-archive-"));
    const service = new KeydService({ identitySeed: SEED, swk: SWK, cgk: CGK, kemSeed: new Uint8Array(32).fill(0x61) });
    const server = new KeydServer({ socketPath: join(t, "k.sock"), service, rateLimits: OPEN_LIMITS });
    await server.start();
    try {
      const rc = await client(k.sock);
      const tc = await client(join(t, "k.sock"));
      const both = async (op: string, args: Record<string, unknown>) => {
        const run = async (c: KeydClient) => {
          try {
            return { ok: true as const, r: await c.call(op as never, args) };
          } catch (e) {
            const err = e as { code?: string; message?: string };
            return { ok: false as const, code: err.code, message: err.message };
          }
        };
        return [await run(rc), await run(tc)] as const;
      };
      const id = "00112233445566778899aabbccddeeff";
      const acc = "ab".repeat(16);
      const sid = "51".repeat(32);
      const ids = { archiveId: id, accountId: acc, serverId: sid };
      const key = "40".repeat(32);
      for (const [op, args] of [
        ["archive.import", { ...ids, archiveId: "XY", key }],
        ["archive.import", { ...ids, accountId: "zz", key }],
        ["archive.import", { ...ids, serverId: "00", key }],
        ["archive.import", { ...ids, key: "00" }],
        ["archive.import", { ...ids, key, extra: 1 }],
        ["archive.pool.add", { keys: [] }],
        ["archive.create", { ...ids, issuedAt: 1, recipients: [] }],
        ["archive.create", { ...ids, issuedAt: -1, recipients: [] }],
        ["archive.create", { ...ids, issuedAt: 1, recipients: [{ role: "admin", recipientId: sid, pub: "00".repeat(1216) }] }],
        ["archive.create", { ...ids, issuedAt: 1, recipients: [{ role: "credential", recipientId: sid, pub: "00".repeat(1216) }] }],
        ["archive.create", { ...ids, issuedAt: 1, recipients: [{ role: "account", recipientId: sid, pub: "00".repeat(1216) }] }],
        ["archive.passcodeSlot", { handle: "nope", passcode: "x" }],
        ["archive.restoreOpen", { ...ids, archiveDigest: "00", keyEnvelopeDigest: sid, envelope: "00" }],
        ["archive.sealFrame", { handle: "nope", index: 0, last: true, plain: "" }],
        ["archive.openBody", { handle: "nope", nonce: "00", sealed: "00" }],
        ["archive.close", { handle: "nope" }],
      ] as const) {
        const [r, s] = await both(op, args as Record<string, unknown>);
        expect(r, `${op} ${JSON.stringify(args)}`).toEqual(s);
      }
      // The same key and frame index give the same frame from either backend.
      const [hr, ht] = await both("archive.import", { ...ids, key });
      expect(hr.ok && ht.ok).toBe(true);
      const fr = await rc.call("archive.sealFrame" as never, { handle: (hr as { r: { handle: string } }).r.handle, index: 0, last: true, plain: hex(enc("one frame")) });
      const ft = await tc.call("archive.sealFrame" as never, { handle: (ht as { r: { handle: string } }).r.handle, index: 0, last: true, plain: hex(enc("one frame")) });
      expect(fr.frame).toBe(ft.frame);
      // And the body opens across backends.
      const body = await rc.call("archive.sealBody" as never, { handle: (hr as { r: { handle: string } }).r.handle, body: hex(enc("one body")) });
      const back = await tc.call("archive.openBody" as never, { handle: (ht as { r: { handle: string } }).r.handle, nonce: body.nonce, sealed: body.sealed });
      expect(back.body).toBe(hex(enc("one body")));
      const again = await both("archive.sealFrame", { handle: "x", index: 0, last: true, plain: "" });
      expect(again[0]).toEqual(again[1]);
      // A new backup from either backend has the same wrap shape, and a refused passcode in each.
      const pair = hybridSealKeygen(new Uint8Array(32).fill(0x24));
      const recipients = [{ role: "account", recipientId: "ab".repeat(32), pub: hex(pair.publicKey) }];
      const [cr, ct] = await both("archive.create", { ...ids, issuedAt: 1_790_000_000_000, recipients });
      expect(cr.ok && ct.ok).toBe(true);
      const shape = (x: unknown) => Object.keys(((x as { r: { wraps: object[] } }).r.wraps[0]) as object);
      expect(shape(cr)).toEqual(shape(ct));
      for (const [c, r] of [[rc, cr], [tc, ct]] as const) {
        const slot = await c.call("archive.passcodeSlot" as never, { handle: (r as { r: { handle: string } }).r.handle, passcode: "k7qm-2xhd-9twp-4frn-6cyb" });
        expect(Object.keys(slot.slot as object)).toEqual(["kind", "kdf", "nonceHex", "wrappedHex"]);
      }
      rc.close();
      tc.close();
    } finally {
      await server.stop();
      rmSync(t, { recursive: true, force: true });
      await k.cleanup();
    }
  });
});

describe.skipIf(!HAVE_BIN)("an account-key change in the Rust keyd", () => {
  it("follows the lane under the admin root and replaces the CGK and SWK as the TS backend does", async () => {
    const { buildCgkRekey, buildSwkRekey, canonicalAccountKeyRotation, deriveServiceSecret: dss } = await import("@flagship/protocol");
    const root = new Uint8Array(32).fill(0x61);
    const rootHex = hex(ed.getPublicKey(root));
    const newIrk = hex(ed.getPublicKey(new Uint8Array(32).fill(0x64)));
    const z = "00".repeat(32);
    const bytes = canonicalAccountKeyRotation({
      username: "alice", fromEpoch: 0, toEpoch: 1, oldIrkPubHex: OWNER_PUB_HEX, newIrkPubHex: newIrk, newIrkScheme: "web",
      oldAidPubHex: z.replace(/^00/, "11"), newAidPubHex: z.replace(/^00/, "22"), adminRootPubHex: rootHex, removedDeviceIds: [],
      keptDevicesDigestHex: z, recoveryRecordDigestHex: null, nonceHex: "ab".repeat(16), issuedAt: 1000,
    });
    const event = { kind: "account-key-rotation", canonical: new TextDecoder().decode(bytes), signatureHex: hex(ed.sign(bytes, root)) };
    const k = await startRust({ owner: false });
    writeFileSync(join(k.dir, "owner.json"), JSON.stringify({ irkPubHex: OWNER_PUB_HEX, adminRootPubHex: rootHex }), { mode: 0o400 });
    await k.stop();
    const r = await spawnRust(k.dir);
    try {
      const c = await client(r.sock);
      expect(await c.call("owner.rotate", { events: [event] })).toEqual({ irkPubHex: newIrk, adminRootPubHex: rootHex, epoch: 1, moved: true });
      const signer = (m: Uint8Array) => ed.sign(m, root);
      const cgk = buildCgkRekey({ serverDomain: FQDN, toEpoch: 1, cgk: new Uint8Array(32).fill(0x71), boxKemPub: KEM_PUB, issuedAt: 5, adminRoot: signer });
      expect(await c.call("rekey.cgk", { serverDomain: FQDN, toEpoch: 1, sealed: cgk.rekey.sealedHex, issuedAt: 5, signature: cgk.signatureHex })).toEqual({ stored: true });
      const before = sealLlmPayload(enc("old"), SWK);
      const swk = buildSwkRekey({ serverDomain: FQDN, toEpoch: 1, oldSwk: SWK, newSwk: new Uint8Array(32).fill(0x72), boxKemPub: KEM_PUB, issuedAt: 6, adminRoot: signer });
      const swkArgs = swk.kind === "swk-rekey" ? { serverDomain: FQDN, toEpoch: 1, oldSwkCommit: swk.rekey.oldSwkCommitHex, sealed: swk.rekey.sealedHex, issuedAt: 6, signature: swk.signatureHex } : {};
      expect(await c.call("rekey.swk", swkArgs)).toEqual({ stored: true });
      expect(await c.call("rekey.swk", swkArgs)).toEqual({ stored: false, already: true });
      const opened = (await c.call("swk.open", { ciphertext: hex(before.ciphertext), nonce: hex(before.nonce) })) as { pt: string };
      expect(new TextDecoder().decode(unhex(opened.pt))).toBe("old");
      expect(await c.call("swk.deriveServiceSecret", { serviceId: "notes" })).toEqual({ secret: hex(dss(SWK, "notes")) });
      c.close();
      expect(JSON.parse(readFileSync(join(k.dir, "owner-key.json"), "utf8"))).toEqual({ irkPubHex: newIrk, adminRootPubHex: rootHex, epoch: 1, slots: { cgk: 1, swk: 1 } });
      expect(readFileSync(join(k.dir, "swk-retired.key"), "utf8").trim()).toBe(hex(SWK));
    } finally {
      await r.stop();
    }
    // After a restart the followed key stands: a delivery signed by the old account key is refused.
    const again = await spawnRust(k.dir);
    try {
      const c = await client(again.sock);
      expect(await c.call("owner.rotate", { events: [event] })).toMatchObject({ moved: false, epoch: 1 });
      c.close();
    } finally {
      await again.stop();
      rmSync(k.dir, { recursive: true, force: true });
    }
  });
});
