// The generated initramfs premount (packages/boot-chain/src/unlockPremount.ts), run for real: /bin/sh, the real curl
// over TLS, the real openssl, the built Go unseal helper and a boot worker speaking unlock v3 (pq-suites.md §30.4-§30.9)
// behind a local HTTPS server, with its box reads checked by the real boot-core gate. Only the system tools that need a
// real disk, network or TPM (cryptsetup, blkid, mount, ip, lvm, reboot, tpm2-tools) are stubs. The cryptsetup stub
// writes what it read on stdin to a file so the test can compare it: on a box the key only ever passes through the pipe.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";
import { accessSync, chmodSync, constants, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  TAG_UNLOCK_AUTHORITY,
  buildBootReplyV3,
  canonicalJsonBytes,
  credentialId,
  encodeOhttpKeyConfig,
  hybridSealKeygen,
  hybridSigKeygen,
  hybridSign,
  mldsa65PublicKey,
  ohttpGatewayKey,
  sealLeaseV4,
  sigKeyId,
  signCredential,
  verifySecretRequestV3,
  type SecretRequestV3,
} from "@flagship/protocol";
import { InMemoryNonceStore, routeBoot, type BootRouteDeps, type DirectoryClient, type UnlockV3Port } from "@flagship/boot-core";
import { ed25519 } from "@noble/curves/ed25519.js";
import { buildUnlockPremountScript } from "../../../packages/boot-chain/src/unlockPremount.js";
import { handleOhttpGateway } from "../../../packages/control-plane/src/ohttpGateway.js";

const RELAY_HOST = "relay.example.net";
const GATEWAY_KEY = ohttpGatewayKey(1, new Uint8Array(32).fill(0x42));
const GATEWAY_KEY_HEX = Buffer.from(encodeOhttpKeyConfig(GATEWAY_KEY)).toString("hex");
let relayMode: "forward" | "down" | "garbage" = "forward";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));
const rnd = (n: number): Uint8Array => Uint8Array.from(randomBytes(n));
const DOMAIN = "home.alice.flagship.services";

function findTool(names: string[]): string {
  for (const c of names) {
    const abs = c.includes("/")
      ? c
      : (process.env.PATH ?? "").split(":").map((d) => join(d, c)).find((p) => {
          try {
            accessSync(p, constants.X_OK);
            return true;
          } catch {
            return false;
          }
        });
    if (!abs) continue;
    try {
      execFileSync(abs, ["version"], { stdio: "ignore" });
      return abs;
    } catch {
      /* next */
    }
  }
  throw new Error(`none of ${names.join(", ")} found`);
}

/** Every Go source of the helper (its packages included), for the build cache key. */
function goSources(dir: string, out: string[] = []): string[] {
  for (const f of readdirSync(dir).sort()) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) goSources(p, out);
    else if (/\.(go|mod|sum)$/.test(f)) out.push(p);
  }
  return out;
}

/**
 * The Go helper, built once per source tree: the build is the slow part of this file's setup
 * (tens of seconds on a loaded machine), and its output depends only on the helper's sources.
 */
function cachedHelper(go: string, into: string): void {
  const src = join(repoRoot, "installer", "unseal-helper");
  const h = createHash("sha256");
  for (const f of goSources(src)) h.update(relative(src, f)).update(readFileSync(f));
  h.update(execFileSync(go, ["version"], { encoding: "utf8" }));
  const dir = join(repoRoot, "node_modules", ".cache", "flagship-unseal-test");
  const cached = join(dir, h.digest("hex").slice(0, 24));
  if (!existsSync(cached)) {
    mkdirSync(dir, { recursive: true });
    execFileSync(go, ["build", "-o", `${cached}.tmp`, "."], { cwd: src, stdio: "pipe", env: { ...process.env, CGO_ENABLED: "0" } });
    renameSync(`${cached}.tmp`, cached);
  }
  copyFileSync(cached, into);
  chmodSync(into, 0o755);
}

function pkcs8Pem(seed: Uint8Array): string {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed)]);
  return `-----BEGIN PRIVATE KEY-----\n${der.toString("base64")}\n-----END PRIVATE KEY-----\n`;
}

function credential() {
  const edSeed = rnd(32);
  const mldsaSeed = rnd(32);
  const edPub = hex(ed25519.getPublicKey(edSeed));
  const mldsaPub = hex(mldsa65PublicKey(mldsaSeed));
  return {
    id: credentialId(unhex(edPub), unhex(mldsaPub)),
    edPub,
    mldsaPub,
    sign: (purpose: string, payload: Uint8Array) => signCredential({ edSeed, mldsaSeed }, purpose, payload),
  };
}

/** One box from fresh keys: its STK, boot key, K_boot, disk key P, the phone (unlock) and a lease holder. */
function newBox(unlockMode: "approve" | "lease") {
  const stk = hybridSigKeygen(rnd(32), rnd(32));
  const bootEd = rnd(32);
  const bootMl = rnd(32);
  const kBoot = rnd(64);
  const P = rnd(64);
  const phone = credential();
  const surface = credential();
  const unlockers = [
    { id: phone.id, edPub: phone.edPub, mldsaPub: phone.mldsaPub, perm: "unlock" as const },
    { id: surface.id, edPub: surface.edPub, mldsaPub: surface.mldsaPub, perm: "lease" as const },
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const body = {
    v: 1,
    accountId: hex(rnd(16)),
    serverId: sigKeyId(stk.publicKey),
    version: 3,
    stateHash: hex(rnd(32)),
    shareGen: 2,
    shareId: hex(rnd(16)),
    issuedAt: Date.now() - 1000,
    unlockMode,
    unlockers,
    recoveryAuthorities: [],
  };
  const projection = { body, sig: hex(hybridSign(stk.secretKey, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body))) };
  return {
    stk,
    bootEd,
    bootMl,
    bootEdPub: hex(ed25519.getPublicKey(bootEd)),
    bootHybridPub: hybridSigKeygen(bootEd, bootMl).publicKey,
    leaseSeed: rnd(32),
    kBoot,
    P,
    share: P.map((b, i) => b ^ kBoot[i]!),
    phone,
    surface,
    body,
    projection,
  };
}
type Box = ReturnType<typeof newBox>;

let work: string;
let helperBin: string;
let opensslBin: string;
let certPem: string;
let keyPem: string;
let server: Server;
let port: number;
let box: Box;
let nonces: InMemoryNonceStore;
let requests: Array<{ method: string; path: string; via?: "direct" | "relay"; fallback?: string | null; body?: string; auth: string | null }>;
let relayed = 0;
/** The CA-signed time asks (POST /api/time), kept apart from the boot-worker calls. */
let timeAsks: Array<{ via: "direct" | "relay"; auth: string | null; nonce: string }>;
/** How the boot host answers them: a well-formed answer (no key the baked pins know) or a refusal. */
let timeMode: "answer" | "down";
/** What the phone answers each request with, in order (then nothing). */
let replies: Array<"good" | "stranger">;
let pending: Map<string, SecretRequestV3>;
let lease: unknown;

const directory = (): DirectoryClient => ({
  async boxStkForDomain(d) { return d === DOMAIN ? hex(box.stk.publicKey.subarray(0, 32)) : null; },
  async ownerIrkForDomain() { return null; },
  async activeBootDelegatesForDomain() { return []; },
  async usernameForDomain(d) { return d === DOMAIN ? "alice" : null; },
  async boxBootKeyForDomain(d) { return d === DOMAIN ? box.bootEdPub : null; },
});

/**
 * The boot worker's side of §30.4-§30.9 through the real `routeBoot`: its routing and box-auth gate are the production
 * ones; the port stands in for the control plane (the request is checked under the box's boot key, the phone answers
 * from `replies`, the lease is whatever `lease` holds). The mailbox itself is tested in control-plane.
 */
async function bootWorker(method: string, path: string, auth: string | null, raw: string): Promise<{ status: number; body: string }> {
  const nf = { status: 404, body: { error: "not found" } };
  const port: UnlockV3Port = {
    async postRequest(b) {
      let wire: SecretRequestV3;
      try {
        wire = verifySecretRequestV3((b as { request: unknown }).request, box.bootHybridPub, Date.now());
      } catch (e) {
        return { status: 403, body: { error: (e as Error).message } };
      }
      pending.set(wire.nonce, wire);
      return { status: 200, body: { ok: true, nonce: wire.nonce } };
    },
    async postReply() { return nf; },
    async getReply(_d, nonce) {
      const wire = pending.get(nonce);
      const kind = wire ? replies.shift() : undefined;
      if (!wire || !kind) return { status: 404, body: { error: "no reply ready" } };
      const signer = kind === "good" ? box.phone : credential();
      return {
        status: 200,
        body: buildBootReplyV3(
          { kind: "unlock", accountId: box.body.accountId, serverId: box.body.serverId, request: wire, signer: signer.id, secret: box.share, issuedAt: Date.now() },
          signer.sign,
        ),
      };
    },
    async putLease() { return nf; },
    async getLeases() { return lease ? { status: 200, body: lease } : { status: 404, body: { error: "no lease" } }; },
    async deleteLeases() { return nf; },
  };
  let body: unknown = null;
  try {
    body = raw ? JSON.parse(raw) : null;
  } catch {
    body = null;
  }
  const r = await routeBoot({ unlockV3: port, gate: { directory: directory(), nonces } } as unknown as BootRouteDeps, method, path, auth, body);
  return { status: r?.status ?? 404, body: JSON.stringify(r?.body ?? nf.body) };
}

function depositLease(over: { maxUses?: number } = {}): string {
  const leaseId = hex(rnd(16));
  const now = Date.now();
  lease = sealLeaseV4(
    {
      accountId: box.body.accountId,
      serverId: box.body.serverId,
      leaseKemPub: hex(hybridSealKeygen(box.leaseSeed).publicKey),
      leaseId,
      shareGen: box.body.shareGen,
      credId: box.surface.id,
      authVersion: box.body.version,
      projHash: box.body.stateHash,
      share: box.share,
      issuedAt: now - 1000,
      expiresAt: now + 86_400_000,
      maxUses: over.maxUses ?? 3,
    },
    box.surface.sign,
  );
  return leaseId;
}

beforeAll(async () => {
  const go = findTool(["go", "/opt/homebrew/bin/go", "/usr/local/go/bin/go"]);
  opensslBin = findTool(["/opt/homebrew/opt/openssl@3/bin/openssl", "openssl"]);
  work = mkdtempSync(join(tmpdir(), "flagship-premount-"));
  helperBin = join(work, "flagship-unseal.real");
  cachedHelper(go, helperBin);
  const certDir = join(work, "tls");
  mkdirSync(certDir);
  execFileSync(opensslBin, [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
    "-subj", "/CN=boot.flagshipserver.com", "-addext", `subjectAltName=DNS:boot.flagshipserver.com,DNS:${RELAY_HOST}`,
    "-keyout", join(certDir, "key.pem"), "-out", join(certDir, "cert.pem"),
  ], { stdio: "pipe" });
  certPem = readFileSync(join(certDir, "cert.pem"), "utf8");
  keyPem = readFileSync(join(certDir, "key.pem"), "utf8");
  const dispatch = async (method: string, path: string, auth: string | null, raw: string, via: "direct" | "relay", fallback: string | null) => {
    if (method === "POST" && path === "/api/time") {
      const nonce = String((JSON.parse(raw || "{}") as { nonce?: unknown }).nonce ?? "");
      timeAsks.push({ via, auth, nonce });
      if (timeMode === "down") return { status: 503, body: "{}" };
      return { status: 200, body: JSON.stringify({ nonce, timeMs: Date.now(), keyHex: "ab".repeat(32), signature: "cd".repeat(64) }) };
    }
    requests.push({ method, path, via, fallback, body: raw, auth });
    return bootWorker(method, path, auth, raw);
  };
  server = createServer({ cert: certPem, key: keyPem }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", async () => {
      const raw = Buffer.concat(chunks);
      const path = (req.url ?? "/").split("?")[0]!;
      if ((req.headers.host ?? "").startsWith(RELAY_HOST)) {
        relayed++;
        if (relayMode === "down") {
          res.writeHead(503);
          res.end("relay down");
          return;
        }
        if (relayMode === "garbage") {
          res.writeHead(200, { "content-type": "message/ohttp-res" });
          res.end(Buffer.alloc(64, 7));
          return;
        }
        const g = await handleOhttpGateway(
          new Request("https://flagshipserver.com/api/ohttp/gateway", { method: "POST", headers: { "content-type": String(req.headers["content-type"] ?? "") }, body: raw }),
          {
            keys: [GATEWAY_KEY],
            apexHost: "flagshipserver.com",
            bootHost: "boot.flagshipserver.com",
            dispatch: async (inner) => {
              const u = new URL(inner.url);
              const o = await dispatch(inner.method, u.pathname, inner.headers.get("authorization"), await inner.text(), "relay", null);
              return new Response(o.body, { status: o.status, headers: { "content-type": "application/json" } });
            },
          },
        );
        res.writeHead(g.status, { "content-type": g.headers.get("content-type") ?? "application/octet-stream" });
        res.end(Buffer.from(await g.arrayBuffer()));
        return;
      }
      const fb = req.headers["x-flagship-relay-fallback"];
      const o = await dispatch(req.method ?? "GET", path, (req.headers.authorization as string) ?? null, raw.toString("utf8"), "direct", typeof fb === "string" ? fb : null);
      res.writeHead(o.status, { "content-type": "application/json" });
      res.end(o.body);
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  port = (server.address() as { port: number }).port;
}, 180_000);

afterAll(() => {
  server?.close();
});

interface Setup {
  mode?: string;
  bootHost?: string;
  caBundle?: boolean;
  /**
   * The disks blkid sees (bootFsMount.ts pins both by the UUIDs the hook recorded): "pinned" = exactly
   * one LUKS volume with the recorded UUID; "missing" = no UUID recorded in the initrd; "duplicate" =
   * two devices claim it; "wrong-type" = the UUID is an ext4 filesystem. `bootFs` also pins and
   * "mounts" FLAGSHIP_BOOT (the mount stub succeeds; the mount point stays the scratch directory),
   * which then holds the live /boot files the helper reads.
   */
  luks?: "pinned" | "missing" | "duplicate" | "wrong-type";
  bootFs?: boolean;
  /** /proc/cmdline (a boot-chain trial carries flagship.bootchain=<token>). */
  cmdline?: string;
  /** /boot/flagship-ohttp: the private relay (written on the live partition when `bootFs`). */
  ohttp?: string;
  /**
   * TPM custody: the projection counter (`counter` − `base`, or "fail" when the TPM won't answer), K_boot and the
   * lease key as sealed objects, released only while `pcrOk`.
   */
  tpm?: { counter?: { counter: bigint; base: bigint } | "fail"; kBoot?: boolean; leaseKey?: boolean; pcrOk?: boolean };
  /** Lease uses already counted on the live partition. */
  uses?: { id: string; n: number };
  /** Break the projection's signature. */
  badProjection?: boolean;
}

const LUKS_UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const BOOT_UUID = "11112222-3333-4444-5555-666677778888";

function u64be(n: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n);
  return b;
}

function stage(s: Setup): string {
  const R = mkdtempSync(join(work, "root-"));
  for (const d of ["boot", "bin", "run", "stub", "etc/ssl/certs", "cryptroot"]) mkdirSync(join(R, d), { recursive: true });
  const live = join(R, "run/flagship-lockmnt");
  // The v3 files the daemon keeps on /boot: in the initrd copy, and on the live partition when it mounts.
  const dirs = s.bootFs ? [join(R, "boot"), live] : [join(R, "boot")];
  const sig = s.badProjection ? `${box.projection.sig.slice(0, -2)}00` : box.projection.sig;
  for (const d of dirs) {
    mkdirSync(d, { recursive: true });
    const put = (name: string, text: string | Uint8Array) => writeFileSync(join(d, name), text, { mode: 0o600 });
    put("flagship-boot-key.pem", pkcs8Pem(box.bootEd));
    put("flagship-boot-mldsa.key", `${hex(box.bootMl)}\n`);
    put("flagship-stk-hybrid.pub", `${hex(box.stk.publicKey)}\n`);
    put("flagship-unlock-authority", JSON.stringify({ body: box.body, sig }));
    put("flagship-unlock-authority.floor", "3\n");
    if (!s.tpm?.kBoot) put("flagship-boot-share.key", JSON.stringify({ v: 1, shares: [{ gen: box.body.shareGen, key: hex(box.kBoot) }] }));
    if (!s.tpm?.leaseKey) put("flagship-lease-kem.key", `${hex(box.leaseSeed)}\n`);
    if (s.tpm?.counter) put("flagship-unlock-authority.tpm", JSON.stringify({ v: 1, index: "0x01000f50", baseIndex: "0x01000f51", base: "1" }));
    const sealed = (dir: string, what: string) => {
      mkdirSync(join(d, dir), { recursive: true });
      put(`${dir}/seal.pub`, what);
      put(`${dir}/seal.priv`, "blob");
      put(`${dir}/pcrs`, "sha256:0,7\n");
    };
    if (s.tpm?.kBoot) sealed(`flagship-boot-share.tpm/${box.body.shareGen}`, "kboot");
    if (s.tpm?.leaseKey) sealed("flagship-lease-kem.tpm", "lease");
  }
  if (s.uses) {
    mkdirSync(join(live, "flagship-lease-uses"), { recursive: true });
    writeFileSync(join(live, "flagship-lease-uses", s.uses.id), `${s.uses.n}\n`);
  }
  writeFileSync(join(R, "boot/server-domain"), `${DOMAIN}\n`);
  writeFileSync(join(R, "boot/flagship-boot-host"), `${s.bootHost ?? "https://boot.flagshipserver.com"}\n`);
  writeFileSync(join(R, "boot/flagship-boot-unlock-mode"), s.mode ?? "auto\n");
  if (s.caBundle !== false) writeFileSync(join(R, "etc/ssl/certs/ca-certificates.crt"), certPem);
  writeFileSync(join(R, "etc/resolv.conf"), "nameserver 127.0.0.1\n");
  writeFileSync(join(R, "cryptroot/crypttab"), "sda4_crypt UUID=x none luks\n");
  const stub = (name: string, body: string) => {
    writeFileSync(join(R, "stub", name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(R, "stub", name), 0o755);
  };
  // Logs the helper's argv so the test can prove no key material was on it.
  writeFileSync(join(R, "bin/flagship-unseal"), `#!/bin/sh\necho "$@" >> "${R}/run/helper-argv.log"\nexec "${helperBin}" "$@"\n`);
  chmodSync(join(R, "bin/flagship-unseal"), 0o755);
  stub("curl", `echo "$@" >> "${R}/run/curl-argv.log"\nfirst="$1"; shift\nexec /usr/bin/curl "$first" --connect-to boot.flagshipserver.com:443:127.0.0.1:${port} --connect-to ${RELAY_HOST}:443:127.0.0.1:${port} "$@"`);
  stub("openssl", `exec "${opensslBin}" "$@"`);
  stub("cryptsetup", `cat > "${R}/run/cryptsetup-stdin"\necho "$@" > "${R}/run/cryptsetup-argv"\ncmp -s "${R}/run/cryptsetup-stdin" "${R}/run/expected-key" || exit 2`);
  const luks = s.luks ?? "pinned";
  if (luks !== "missing") writeFileSync(join(R, "boot/flagship-luks-uuid"), `${LUKS_UUID}\n`);
  if (s.bootFs) writeFileSync(join(R, "boot/flagship-boot-fs-uuid"), `${BOOT_UUID}\n`);
  // Any other query (a label, TYPE=crypto_LUKS) finds a stranger's disk: the premount must never ask it.
  stub(
    "blkid",
    [
      `echo "$@" >> "${R}/run/blkid-argv.log"`,
      'case "$*" in',
      `  "-t UUID=${LUKS_UUID} -o device") echo /dev/fake4${luks === "duplicate" ? "; echo /dev/sdz2" : ""};;`,
      `  "-s TYPE -o value /dev/fake4") echo ${luks === "wrong-type" ? "ext4" : "crypto_LUKS"};;`,
      `  "-t UUID=${BOOT_UUID} -o device") echo /dev/fake2;;`,
      '  "-s TYPE -o value /dev/fake2") echo ext4;;',
      "  *) echo /dev/sdz1;;",
      "esac",
    ].join("\n"),
  );
  stub("mount", s.bootFs ? `echo "$@" >> "${R}/run/mount-argv.log"` : "exit 1");
  stub("modprobe", "exit 0");
  if (s.tpm) {
    const c = s.tpm.counter;
    if (c && c !== "fail") {
      writeFileSync(join(R, "run/nv-counter"), u64be(c.counter));
      writeFileSync(join(R, "run/nv-base"), u64be(c.base));
    }
    stub(
      "tpm2_nvread",
      [
        `echo "$@" >> "${R}/run/tpm-argv.log"`,
        c === undefined || c === "fail" ? "exit 1" : `case "$1" in 0x01000f50) cat "${R}/run/nv-counter";; 0x01000f51) cat "${R}/run/nv-base";; *) exit 1;; esac`,
      ].join("\n"),
    );
    // tpm2_load copies which object it loaded into the context file; tpm2_unseal releases it only under the PCR policy.
    stub("tpm2_createprimary", `echo "$@" >> "${R}/run/tpm-argv.log"`);
    stub("tpm2_load", `echo "$@" >> "${R}/run/tpm-argv.log"\nwhile [ $# -gt 0 ]; do case "$1" in -u) pub="$2"; shift;; -c) ctx="$2"; shift;; esac; shift; done\ncat "$pub" > "$ctx"`);
    stub("tpm2_flushcontext", "exit 0");
    stub(
      "tpm2_unseal",
      [
        `echo "$@" >> "${R}/run/tpm-argv.log"`,
        `[ -f "${R}/run/pcr-ok" ] || { echo "ERROR: policy check failed" >&2; exit 1; }`,
        'while [ $# -gt 0 ]; do case "$1" in -c) ctx="$2"; shift;; esac; shift; done',
        `case "$(cat "$ctx")" in kboot) echo ${hex(box.kBoot)};; lease) echo ${hex(box.leaseSeed)};; *) exit 1;; esac`,
      ].join("\n"),
    );
    if (s.tpm.pcrOk !== false) writeFileSync(join(R, "run/pcr-ok"), "");
  }
  if (s.ohttp !== undefined) {
    const dir = s.bootFs ? live : join(R, "boot");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "flagship-ohttp"), s.ohttp);
  }
  if (s.cmdline !== undefined) {
    mkdirSync(join(R, "proc"), { recursive: true });
    writeFileSync(join(R, "proc/cmdline"), `${s.cmdline}\n`);
  }
  stub("umount", "exit 0");
  stub("ip", "echo 'default via 10.0.0.1 dev eth0'");
  stub("lvm", "exit 0");
  stub("reboot", `touch "${R}/run/rebooted"`);
  stub("sleep", `echo "$1" >> "${R}/run/sleeps"\nexec /bin/sleep 1`);
  writeFileSync(join(R, "run/expected-key"), box.P);
  writeFileSync(join(R, "premount.sh"), buildUnlockPremountScript());
  return R;
}

function run(R: string, env: Record<string, string> = {}): Promise<{ code: number; out: string }> {
  return new Promise((ok) => {
    const p = spawn("/bin/sh", [join(R, "premount.sh")], {
      env: { PATH: `${join(R, "stub")}:/usr/bin:/bin:/usr/sbin:/sbin`, FLAGSHIP_PREMOUNT_TEST_ROOT: R, FLAGSHIP_BOOT_WAIT_SECS: "0", ...env },
    });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (out += d));
    p.on("close", (code) => ok({ code: code ?? -1, out }));
  });
}

/** No key seed or disk key on any argv, and no reply key left in the run dir. */
function noSecretsLeft(R: string): void {
  const argv = existsSync(join(R, "run/helper-argv.log")) ? readFileSync(join(R, "run/helper-argv.log"), "utf8") : "";
  for (const secret of [box.bootEd, box.bootMl, box.P, box.kBoot, box.leaseSeed]) expect(argv).not.toContain(hex(secret));
  expect(argv).not.toContain("--identity-priv-hex");
  const runDir = join(R, "run/flagship-boot");
  const left = existsSync(runDir) ? readdirSync(runDir) : [];
  expect(left.filter((f) => f.endsWith(".key") || f.includes(".claimed.") || f.endsWith(".pipe"))).toEqual([]);
}

function reset(unlockMode: "approve" | "lease" = "lease"): void {
  box = newBox(unlockMode);
  nonces = new InMemoryNonceStore();
  requests = [];
  timeAsks = [];
  timeMode = "answer";
  replies = ["good"];
  pending = new Map();
  lease = undefined;
  relayMode = "forward";
  relayed = 0;
}

const shape = () => requests.map((q) => `${q.method} ${q.path.split("/").slice(0, 5).join("/")}`);

describe("the generated premount, end to end (unlock v3)", () => {
  it("auto: opens the lease into cryptsetup after counting its use on the boot partition; no secret in argv or a file", async () => {
    reset();
    const id = depositLease();
    const R = stage({ bootFs: true });
    const r = await run(R, { https_proxy: "http://127.0.0.1:9", HTTPS_PROXY: "http://127.0.0.1:9", ALL_PROXY: "http://127.0.0.1:9" });
    expect(r.out).toContain("unlocked from the unattended lease");
    expect(r.code).toBe(0);
    expect(readFileSync(join(R, "run/cryptsetup-argv"), "utf8").trim()).toBe("luksOpen --key-file - /dev/fake4 sda4_crypt");
    expect(shape()).toEqual(["GET /api/boot/unlock/lease"]);
    expect(readFileSync(join(R, "run/flagship-lockmnt/flagship-lease-uses", id), "utf8").trim()).toBe("1");
    expect(readFileSync(join(R, "run/curl-argv.log"), "utf8")).toContain("-q --proto =https --noproxy *");
    noSecretsLeft(R);
  }, 60_000);

  it("auto without the boot partition: a use can't be counted, so it asks the phone and never reads the lease", async () => {
    reset();
    depositLease();
    const R = stage({});
    const r = await run(R);
    expect(r.out).toContain("a lease's use cannot be counted; asking the phone");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
    expect(shape()).toEqual(["POST /api/boot/unlock/request", "GET /api/boot/unlock/reply"]);
  }, 60_000);

  it("auto on a box whose projection is attended: never reads the lease", async () => {
    reset("approve");
    depositLease();
    const R = stage({ bootFs: true });
    const r = await run(R);
    expect(r.out).toContain("does not allow unattended start-up; asking the phone");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(requests.some((q) => q.path.startsWith("/api/boot/unlock/lease"))).toBe(false);
  }, 60_000);

  it("an exhausted lease is refused before it opens, and the phone is asked", async () => {
    reset();
    const id = depositLease({ maxUses: 2 });
    const R = stage({ bootFs: true, uses: { id, n: 2 } });
    const r = await run(R);
    expect(r.out).toContain("boot-unlock-v3: lease-exhausted");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(readFileSync(join(R, "run/flagship-lockmnt/flagship-lease-uses", id), "utf8").trim()).toBe("2");
  }, 60_000);

  it("approve: the request goes unsigned (its own hybrid signature), the polls carry the boot key's envelope, the reply opens once", async () => {
    reset("approve");
    const R = stage({ mode: "approve\n", bootFs: true });
    const r = await run(R);
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
    expect(shape()).toEqual(["POST /api/boot/unlock/request", "GET /api/boot/unlock/reply"]);
    expect(requests[0]!.auth).toBeNull();
    expect(requests[1]!.auth).toMatch(/^Flagship-Boot-v1 /);
    const nonce = [...pending.keys()][0]!;
    expect(readdirSync(join(R, "run/flagship-boot")).sort()).toEqual([`${nonce}.req`, `${nonce}.used`]);
    noSecretsLeft(R);
  }, 60_000);

  it("a reply from a credential the projection does not hold is refused without spending the request; the real one then opens", async () => {
    reset("approve");
    replies = ["stranger", "good"];
    const R = stage({ mode: "approve\n" });
    const r = await run(R);
    expect(r.out).toContain("a reply was refused, the request stays open: flagship-unseal: boot-unlock-v3: signer-unknown");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
    expect(requests.filter((q) => q.method === "POST")).toHaveLength(1);
  }, 60_000);

  it("refuses to go on with a projection that does not verify, before any request", async () => {
    reset();
    const R = stage({ badProjection: true, bootFs: true });
    const r = await run(R);
    expect(r.code).toBe(1);
    expect(r.out).toContain("FATAL: the unlock projection on /boot is not usable: flagship-unseal: boot-unlock-v3: bad-signature");
    expect(requests).toEqual([]);
  }, 30_000);

  it("refuses a projection older than the TPM counter (counter − base, both from the TPM)", async () => {
    reset();
    const R = stage({ bootFs: true, tpm: { counter: { counter: 1004n, base: 1000n } } });
    const r = await run(R);
    expect(r.code).toBe(1);
    expect(r.out).toContain("boot-unlock-v3: unlock-below-floor");
    expect(readFileSync(join(R, "run/tpm-argv.log"), "utf8")).toContain("0x01000f51 -C o -s 8");
  }, 30_000);

  it("with the TPM counter in step, opens the lease with the lease key and K_boot both released by the TPM", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true, tpm: { counter: { counter: 1003n, base: 1000n }, kBoot: true, leaseKey: true } });
    const r = await run(R);
    expect(r.out).toContain("unlock projection");
    expect(r.out).toContain("(TPM counter: read)");
    expect(r.out).toContain("unlocked from the unattended lease");
    expect(r.code).toBe(0);
    expect(readFileSync(join(R, "run/helper-argv.log"), "utf8")).toContain("--tpm-floor 3");
    noSecretsLeft(R);
  }, 60_000);

  it("an unreadable TPM counter refuses unattended start-up; the phone still opens it", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true, tpm: { counter: "fail" } });
    const r = await run(R);
    expect(r.out).toContain("the TPM counter could not be read; asking the phone");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(requests.some((q) => q.path.startsWith("/api/boot/unlock/lease"))).toBe(false);
  }, 60_000);

  it("a changed boot chain (PCR mismatch) keeps the lease key in the TPM, and the phone is asked", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true, tpm: { leaseKey: true, pcrOk: false } });
    const r = await run(R);
    expect(r.out).toContain("lease refused or did not open the disk");
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
  }, 60_000);

  it("approve with K_boot in the TPM: the phone's share is combined with it through a pipe", async () => {
    reset("approve");
    const R = stage({ mode: "approve\n", bootFs: true, tpm: { kBoot: true } });
    const r = await run(R);
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
    expect(readFileSync(join(R, "run/helper-argv.log"), "utf8")).toContain("--k-boot-file");
    noSecretsLeft(R);
  }, 60_000);

  const OHTTP = `relay=https://${RELAY_HOST}/ohttp\nkey=${GATEWAY_KEY_HEX}\n`;

  it("private relay: the lease comes through the relay; the boot worker never sees a direct call", async () => {
    reset();
    depositLease();
    const R = stage({ ohttp: OHTTP, bootFs: true });
    const r = await run(R);
    expect(r.out).toContain("unlocked from the unattended lease");
    expect(r.code).toBe(0);
    expect(requests.map((q) => `${q.via} ${q.path}`)).toEqual([`relay /api/boot/unlock/lease/${DOMAIN}`]);
    expect(existsSync(join(R, "run/flagship-lockmnt/flagship-ohttp-fallback"))).toBe(false);
    noSecretsLeft(R);
  }, 60_000);

  it("private relay: the phone request (unsigned) and its reply polls go through the relay", async () => {
    reset("approve");
    const R = stage({ mode: "approve\n", ohttp: OHTTP, bootFs: true });
    const r = await run(R);
    expect(r.out).toContain("unlocked with the phone's reply");
    expect(r.code).toBe(0);
    expect(requests.every((q) => q.via === "relay")).toBe(true);
    expect(shape()).toEqual(["POST /api/boot/unlock/request", "GET /api/boot/unlock/reply"]);
    expect(requests[0]!.auth).toBeNull();
    expect(requests[0]!.body).not.toContain("privateRelay");
  }, 60_000);

  for (const [mode, reason] of [["down", "relay-http-503"], ["garbage", "undecryptable"]] as const) {
    it(`private relay ${mode}: the box still unlocks directly, marks why, and leaves a note for the owner`, async () => {
      reset("approve");
      relayMode = mode;
      const R = stage({ mode: "approve\n", ohttp: OHTTP, bootFs: true });
      const r = await run(R);
      expect(r.code).toBe(0);
      expect(r.out).toContain("unlocked with the phone's reply");
      expect(r.out).toContain(`private relay unavailable (${reason})`);
      const direct = requests.filter((q) => q.via === "direct");
      expect(direct.length).toBeGreaterThan(0);
      expect(direct.every((q) => q.fallback === reason)).toBe(true);
      // The phone's approval card learns the request came without the relay (outside the signed request).
      const post = direct.find((q) => q.method === "POST")!;
      expect(JSON.parse(post.body!).deviceInfo).toEqual({ privateRelay: "unavailable", privateRelayReason: reason });
      expect(readFileSync(join(R, "run/flagship-lockmnt/flagship-ohttp-fallback"), "utf8")).toMatch(new RegExp(`^\\d+ ${reason}\\n$`));
      // A failed relay is not retried on every poll.
      expect(relayed).toBe(1);
    }, 60_000);
  }

  it("private relay: unreadable settings go direct with a reason instead of failing the boot", async () => {
    reset();
    depositLease();
    const R = stage({ ohttp: "relay=http://plain.example/\nkey=zz\n", bootFs: true });
    const r = await run(R);
    expect(r.code).toBe(0);
    expect(r.out).toContain("unlocked from the unattended lease");
    expect(requests.map((q) => `${q.via} ${q.fallback}`)).toEqual(["direct settings-unreadable"]);
    expect(readFileSync(join(R, "run/flagship-lockmnt/flagship-ohttp-fallback"), "utf8")).toContain("settings-unreadable");
  }, 60_000);

  it("no private relay set: the calls go direct with no relay header", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true });
    expect((await run(R)).code).toBe(0);
    expect(requests.map((q) => `${q.via} ${q.fallback}`)).toEqual(["direct null"]);
    expect(relayed).toBe(0);
  }, 60_000);

  it("CA-signed time: asked anonymously with a fresh nonce and handed to the helper, which falls back when it does not verify", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true });
    const r = await run(R);
    expect(r.code).toBe(0);
    expect(timeAsks).toHaveLength(1);
    expect(timeAsks[0]!.auth).toBeNull();
    expect(timeAsks[0]!.nonce).toMatch(/^[0-9a-f]{64}$/);
    expect(r.out).toContain("CA-signed time fetched");
    const lease = readFileSync(join(R, "run/helper-argv.log"), "utf8").split("\n").find((l) => l.startsWith("lease "))!;
    expect(lease).toContain(`--time-nonce ${timeAsks[0]!.nonce}`);
    expect(lease).toMatch(/--signed-time \S+signed-time\.json/);
    expect(lease).toMatch(/--signed-time-uptime-ms \d+/);
  }, 60_000);

  it("CA-signed time unavailable: the helper reads expiry on the clock raised to the floor, and the box still unlocks", async () => {
    reset();
    depositLease();
    timeMode = "down";
    const R = stage({ bootFs: true });
    const r = await run(R);
    expect(r.code).toBe(0);
    expect(r.out).toContain("no CA-signed time (HTTP 503)");
    expect(readFileSync(join(R, "run/helper-argv.log"), "utf8")).not.toContain("--signed-time");
  }, 60_000);

  for (const mode of ["", "Approve\n", "garbage", "auto approve\n"]) {
    it(`a damaged mode file (${JSON.stringify(mode)}) asks the phone and never reads the lease`, async () => {
      reset();
      depositLease();
      const R = stage({ mode, bootFs: true });
      const r = await run(R);
      expect(r.out).toContain("asking the phone");
      expect(r.code).toBe(0);
      expect(requests.some((q) => q.path.startsWith("/api/boot/unlock/lease"))).toBe(false);
    }, 60_000);
  }

  for (const bootHost of ["http://boot.flagshipserver.com", "https://boot.evil.example", "https://boot.flagshipserver.com:8443", "https://boot.flagshipserver.com/x", ""]) {
    it(`refuses the boot host ${JSON.stringify(bootHost)} before any request`, async () => {
      reset();
      const R = stage({ bootHost });
      const r = await run(R);
      expect(r.code).toBe(1);
      expect(r.out).toContain("is not https on an approved host");
      expect(requests).toEqual([]);
    }, 30_000);
  }

  it("opens only the LUKS volume whose UUID the hook recorded, and mounts FLAGSHIP_BOOT by its UUID", async () => {
    reset();
    depositLease();
    const R = stage({ bootFs: true });
    const r = await run(R);
    expect(r.out).toContain("unlocked from the unattended lease");
    expect(readFileSync(join(R, "run/cryptsetup-argv"), "utf8").trim()).toBe("luksOpen --key-file - /dev/fake4 sda4_crypt");
    expect(readFileSync(join(R, "run/mount-argv.log"), "utf8").trim()).toBe(`-t ext4 /dev/fake2 ${R}/run/flagship-lockmnt`);
    const asked = readFileSync(join(R, "run/blkid-argv.log"), "utf8");
    expect(asked).not.toContain("TYPE=crypto_LUKS");
    expect(asked).not.toContain("LABEL");
  }, 60_000);

  for (const [luks, why] of [
    ["missing", "the initramfs has no recorded LUKS UUID"],
    ["duplicate", "more than one disk claims the encrypted root's UUID"],
    ["wrong-type", "the device with UUID 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 is not a LUKS volume"],
  ] as const) {
    it(`refuses to open any disk when the pinned LUKS volume is ${luks}`, async () => {
      reset();
      depositLease();
      const R = stage({ luks });
      const r = await run(R);
      expect(r.code).toBe(1);
      expect(r.out).toContain(`FATAL: ${why}`);
      expect(existsSync(join(R, "run/cryptsetup-argv"))).toBe(false);
    }, 30_000);
  }

  it("a start-up check (trial) boot of an auto box the lease can't open asks the phone for a bounded time, then restarts and says nobody answered", async () => {
    reset();
    replies = [];
    const R = stage({ bootFs: true, cmdline: "BOOT_IMAGE=/vmlinuz root=/dev/mapper/x ro panic=30 flagship.bootchain=0a1b2c3d4e5f" });
    const r = await run(R, { FLAGSHIP_TRIAL_RELAY_SECS: "3", FLAGSHIP_RELAY_REQUEST_SECS: "2" });
    expect(r.out).toContain("start-up check boot (trial 0a1b2c3d4e5f)");
    expect(r.out).toContain("asking the phone for at most 3s");
    expect(r.out).toContain("no phone reply within 3s");
    expect(existsSync(join(R, "run/rebooted"))).toBe(true);
    expect(readFileSync(join(R, "run/flagship-lockmnt/flagship-trial-unanswered"), "utf8").trim()).toBe("0a1b2c3d4e5f");
    // An ordinary boot (and an approve box's trial) still waits the full window.
    expect(buildUnlockPremountScript()).toContain('if [ -n "$TRIAL_TOKEN" ] && [ "$EFFECTIVE_MODE" = "auto" ]');
  }, 60_000);

  it("fails loudly without the CA bundle", async () => {
    reset();
    const R = stage({ caBundle: false });
    const r = await run(R);
    expect(r.code).toBe(1);
    expect(r.out).toContain("FATAL: missing the CA bundle");
  }, 30_000);

  it("bounds the relay: abandons each request (key erased, nonce spent) for a fresh one, then restarts when the window ends", async () => {
    reset("approve");
    replies = [];
    const R = stage({ mode: "approve\n" });
    const r = await run(R, { FLAGSHIP_RELAY_WINDOW_SECS: "8", FLAGSHIP_RELAY_REQUEST_SECS: "2" });
    expect(r.out).toContain("no phone reply within 8s");
    expect(existsSync(join(R, "run/rebooted"))).toBe(true);
    const posts = requests.filter((q) => q.path === "/api/boot/unlock/request").length;
    expect(posts).toBeGreaterThan(1);
    const left = readdirSync(join(R, "run/flagship-boot")).sort();
    expect(left).toEqual([...pending.keys()].map((n) => `${n}.used`).sort());
    // Every wait went through sleep (no console on a production burn).
    expect(readFileSync(join(R, "run/sleeps"), "utf8").trim().length).toBeGreaterThan(0);
    noSecretsLeft(R);
  }, 60_000);

  it("clamps an oversized relay window to seven days", () => {
    const s = buildUnlockPremountScript();
    expect(s).toContain("RELAY_MAX_SECS=604800");
    expect(s).toContain('RELAY_WINDOW_SECS="$(bounded "${FLAGSHIP_RELAY_WINDOW_SECS:-}" "$RELAY_MAX_SECS" 1 "$RELAY_MAX_SECS")"');
  });

  it("offers the 'manual' console fallback only on a debug burn, and still waits when the console is closed", async () => {
    const s = buildUnlockPremountScript();
    expect(s).toContain('[ -f "$R/boot/flagship-debug-mode" ] && DEBUG_BURN=yes');
    expect(s.indexOf("read -t")).toBeGreaterThan(s.indexOf('if [ "$DEBUG_BURN" = yes ]; then'));
    reset("approve");
    replies = [];
    const R = stage({ mode: "approve\n" });
    writeFileSync(join(R, "boot/flagship-debug-mode"), "1\n");
    const t0 = Date.now();
    const r = await run(R, { FLAGSHIP_RELAY_WINDOW_SECS: "4" });
    // No console here: read fails at once, and the wait still takes its time.
    expect(Date.now() - t0).toBeGreaterThanOrEqual(3_000);
    expect(r.out).toContain("no phone reply within 4s");
  }, 60_000);

  it("ships no v1 or v2 path: no classical request signature, owner key, unlock policy or old helper flags", () => {
    const s = buildUnlockPremountScript();
    for (const gone of ["secret-request/v1", "flagship-owner-key.pub", "flagship-owner-pq.pub", "flagship-unlock-policy", "--identity-pem", "--v2-request", "--owner-pub-hex", "--reply-kem-key"]) {
      expect(s, gone).not.toContain(gone);
    }
  });
});
