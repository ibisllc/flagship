/**
 * Install-time crypto helper. Invoked by `installer/install.sh` (which
 * runs from the live Alpine USB, where Node + the freshly-cloned repo
 * are available) for operations that the steady-state boot stage can't
 * do on its own (Ed25519 keypair generation, PKCS8 PEM emission, signing
 * `PutSealedLuksKey` for upload).
 *
 * Subcommands:
 *   gen-identity --out-priv <p> --out-pub <p> --out-pem <p>
 *   mint-wildcard-grant --priv <hex> --pod-pub <hex> --username <u> --server-domain <d> --out <p>
 *       Generate a fresh server identity Ed25519 keypair. Writes:
 *         out-priv  — 32-byte hex (FLAGSHIP_IDENTITY_PRIV_HEX form)
 *         out-pub   — 32-byte hex
 *         out-pem   — PKCS8 PEM the boot stage feeds to openssl pkeyutl
 *
 *   keyd-public-key --keyd-socket <path>
 *       The box key flagship-keyd holds, hex: a retail box's first boot keeps it.
 *
 *   gen-boot-key --out-pem <p> --out-pub <p>
 *       Generate the box boot key (packages/protocol/src/bootKey.ts): the only
 *       key kept on the unencrypted /boot. PKCS8 PEM for the initramfs, pub hex.
 *
 *   sign-boot-key-binding --priv-hex <stk hex> --server-domain <fqdn>
 *                         --boot-key-pub <hex> --issued-at <ms> > body.json
 *       The STK-signed binding for PUT /api/server/:host/boot-key.
 *
 *   provision-pq (--priv-hex <stk hex> | --keyd-socket <path>) --server-domain <fqdn> --username <u>
 *                --irk-pub <hex> --control-plane <https base> [--boot-dir /boot] [--data-dir /var/flagship]
 *       Strict from genesis (0.5 PQ gate B-1; server-daemon installPq.ts): before the first reboot, bind the
 *       STK's ML-DSA key on .com, make and send the boot key's v2 material, write the owner's hybrid key and
 *       `strict` to /boot. Prints a JSON summary; exits non-zero on any refusal.
 *
 *   gen-boot-share --passphrase-file <p> [--keyd-socket <path>] [--ceremony-file <p>] [--boot-dir /boot]
 *                  [--data-dir /var/flagship]
 *       Unlock v3 (pq-suites.md §30.1; Q01 P17): flagship-keyd keeps the LUKS passphrase and makes the first boot
 *       share, which goes to /boot (0600). Without a running keyd the passphrase is left on the encrypted root for
 *       the daemon to hand keyd at its first start. The unlock wraps follow at the first auth-state head (the
 *       recipe carries no chain yet). The account backup copy of the passphrase is P23.
 *
 *   pkcs8-from-hex --priv-hex <hex> > out.pem
 *       Stand-alone PKCS8 PEM emission from an existing raw priv hex.
 *
 *   seal-disk-backup (--priv-hex <hex> | --keyd-socket <path>) --control-plane <base> --username <u>
 *                    --server-domain <fqdn> --blob <install-blob.json> --in <path> > backup.json
 *       The account's disk-key backup v3, sealed to the recipe-pinned account's verified recipient.
 *
 *   join-server (--priv-hex <stk hex> | --keyd-socket <path>) --control-plane <base> --username <u>
 *                  --server-domain <fqdn> --blob <install-blob.json> [--secret-file <p>] [--boot-dir /boot]
 *                  [--data-dir /var/flagship] [--wait-ms <ms>]
 *       The server join (pq-suites.md §28.12): fill the slot the owner reserved in the account history with this box's
 *       keys (STK + ML-DSA, boot key, receive key), signed by the recipe's enrolment key and the STK, and wait until the
 *       history lists exactly them. Fails for good when the slot is gone (used, revoked or expired).
 *
 *   sign-sealed-key (--priv <hex-priv> | --keyd-socket <path>) --server-id <fqdn> --backup <copy.json: {backup, manifest}>
 *                    --issued-at <ms> > body.json
 *       Build the STK-signed body for POST /api/server/:host/sealed-luks-key.
 *
 *   ohttp-post --url <https url> --data <json | @file> [--method POST|GET]
 *       Send one setup call through the private relay (OHTTP), falling back
 *       to a direct, marked request when the relay fails
 *       (docs/outbound-proxy.md). Prints the response body; exits 0 on 2xx,
 *       22 otherwise (like curl -f). Used only by boxes with an outbound proxy.
 *
 * Run:
 *   npx tsx scripts/install-helper.ts <subcommand> [args]
 */

import { writeFileSync, chmodSync, readFileSync } from "node:fs";
import {
  bootKeyBindingToWire,
  DEFAULT_OHTTP_RELAY,
  ohttpRelayFrom,
  sendPrivately,
  ed,
  signBootKeyBinding,
  mintDevEntitlements,
  opaqueKey,
  parseDiskBackup,
  parseDiskBackupManifest,
  signPutSealedLuksKey,
  signServerRegister,
  signServerWildcardGrant,
  canonicalOrgServerRegister,
  orgServerCodeSha256,
  signOrgServerEnrolment,
  type OrgServerCode,
  type AuthCode,
  type Keypair,
  type PutSealedLuksKey,
  type ServerRegisterRequest,
} from "@flagship/protocol";

function optArg(argv: string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
}

/** The box identity: the raw key when given one (install time), else keyd's opaque stand-in. */
async function identityFor(argv: string[], privHex: string | undefined): Promise<Keypair> {
  if (privHex) {
    const priv = hexToBytes(privHex);
    return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
  }
  const socketPath = optArg(argv, "--keyd-socket");
  if (!socketPath) throw new Error("give --priv-hex or --keyd-socket");
  const { KeydSyncClient } = await import("@flagship/keyd");
  const client = new KeydSyncClient({ socketPath, component: "install-helper" });
  const hello = client.connect();
  const publicKey = hexToBytes(hello.publicKey);
  return {
    publicKey,
    privateKey: opaqueKey({ publicKey, sign: (m) => hexToBytes(String(client.call("sign", { msg: bytesToHex(m) }).sig)) }),
  };
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0) throw new Error("hex must have even length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Wrap a 32-byte raw Ed25519 private key in PKCS8 PEM. The DER prefix
 * is constant for Ed25519 OneAsymmetricKey:
 *   30 2e        SEQUENCE (46 bytes)
 *     02 01 00       INTEGER version=0
 *     30 05          AlgorithmIdentifier SEQUENCE
 *       06 03 2b65 70    OID 1.3.101.112 (Ed25519)
 *     04 22          OCTET STRING (34 bytes)
 *       04 20          OCTET STRING (32 bytes — the raw key)
 *       <32 bytes>
 */
function pkcs8PemFromRaw(raw32: Uint8Array): string {
  if (raw32.length !== 32) throw new Error("Ed25519 priv must be exactly 32 bytes");
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20,
  ]);
  const der = new Uint8Array(prefix.length + 32);
  der.set(prefix, 0);
  der.set(raw32, prefix.length);
  const b64 = Buffer.from(der).toString("base64");
  const wrapped = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----\n`;
}

function arg(argv: string[], name: string): string {
  const i = argv.indexOf(name);
  if (i < 0 || i + 1 >= argv.length) {
    throw new Error(`missing required arg ${name}`);
  }
  return argv[i + 1]!;
}

function genIdentity(argv: string[]): void {
  const outPriv = arg(argv, "--out-priv");
  const outPub = arg(argv, "--out-pub");
  const outPem = arg(argv, "--out-pem");
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  const pub = ed.getPublicKey(priv);
  writeFileSync(outPriv, bytesToHex(priv) + "\n");
  chmodSync(outPriv, 0o600);
  writeFileSync(outPub, bytesToHex(pub) + "\n");
  chmodSync(outPub, 0o644);
  writeFileSync(outPem, pkcs8PemFromRaw(priv));
  chmodSync(outPem, 0o600);
  console.error(`[install-helper] wrote priv=${outPriv} pub=${outPub} pem=${outPem}`);
}

function genBootKey(argv: string[]): void {
  const outPem = arg(argv, "--out-pem");
  const outPub = arg(argv, "--out-pub");
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  writeFileSync(outPem, pkcs8PemFromRaw(priv), { mode: 0o600 });
  chmodSync(outPem, 0o600);
  writeFileSync(outPub, bytesToHex(ed.getPublicKey(priv)) + "\n", { mode: 0o644 });
  chmodSync(outPub, 0o644);
  priv.fill(0);
  console.error(`[install-helper] wrote boot key pem=${outPem} pub=${outPub}`);
}

/** A retail box's first boot: the box key keyd already holds, hex, so the bootstrap keeps it. */
async function keydPublicKey(argv: string[]): Promise<void> {
  if (!optArg(argv, "--keyd-socket")) throw new Error("give --keyd-socket");
  const identity = await identityFor(argv, undefined);
  process.stdout.write(bytesToHex(identity.publicKey) + "\n");
}

async function signBootKeyBindingCmd(argv: string[]): Promise<void> {
  const serverDomain = arg(argv, "--server-domain");
  const bootKeyPub = hexToBytes(arg(argv, "--boot-key-pub"));
  const issuedAt = parseInt(arg(argv, "--issued-at"), 10);
  if (!Number.isSafeInteger(issuedAt)) throw new Error("--issued-at must be a number");
  if (bootKeyPub.length !== 32) throw new Error("--boot-key-pub must be 32 bytes hex");
  const identity = await identityFor(argv, optArg(argv, "--priv-hex"));
  const binding = { serverDomain, bootPubHex: bytesToHex(bootKeyPub), issuedAt };
  const sig = signBootKeyBinding(binding, identity);
  process.stdout.write(JSON.stringify(bootKeyBindingToWire(binding, sig)) + "\n");
}

function pkcs8FromHex(argv: string[]): void {
  const privHex = arg(argv, "--priv-hex");
  process.stdout.write(pkcs8PemFromRaw(hexToBytes(privHex)));
}

/**
 * An org server registers with its server code (docs/enterprise-accounts.md "Org servers"):
 * `flagship/org-server-register/v1` over the code's hash, signed with the box's STK, posted to
 * the recipe's registrationUrl (`/api/orgs/<orgId>/servers/register`), and signed again with the
 * enrolment key whose seed only the recipe carries (the code names its public key).
 */
async function signOrgRegister(argv: string[], blob: { orgId: string; serverDomain: string; code: OrgServerCode; enrolmentSeedHex?: string }, privHex: string | undefined): Promise<void> {
  if (typeof blob.enrolmentSeedHex !== "string") throw new Error("the org recipe carries no enrolment key");
  const identity = await identityFor(argv, privHex);
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  const request = {
    orgId: blob.orgId,
    serial: blob.code.serial,
    serverDomain: blob.serverDomain,
    codeSha256: orgServerCodeSha256(blob.code),
    serverIdentityPubKeyHex: bytesToHex(identity.publicKey),
    issuedAt: Date.now(),
    nonceHex: bytesToHex(nonce),
  };
  const signature = bytesToHex(ed.sign(canonicalOrgServerRegister(request), identity.privateKey));
  const enrolmentSignature = signOrgServerEnrolment(request, blob.code, blob.enrolmentSeedHex);
  process.stdout.write(JSON.stringify({ request, signature, enrolmentSignature }));
}

async function signRegister(argv: string[]): Promise<void> {
  const privHex = optArg(argv, "--priv-hex");
  const blobPath = arg(argv, "--auth-code-blob");
  const raw = JSON.parse(readFileSync(blobPath, "utf8")) as { kind?: string };
  if (raw.kind === "org") return signOrgRegister(argv, raw as never, privHex);
  const blob = JSON.parse(readFileSync(blobPath, "utf8")) as {
    authCode: {
      version: 1;
      serial: string;
      username: string;
      serverName: string;
      serverDomain: string;
      delegatedPubKey: string;
      userPubKey: string;
      issuedAt: number;
      expiresAt: number;
      adminRootPubKey?: string;
    };
    authCodeUserSignature: string;
  };
  const ac: AuthCode = {
    version: blob.authCode.version,
    serial: blob.authCode.serial,
    username: blob.authCode.username,
    serverName: blob.authCode.serverName,
    serverDomain: blob.authCode.serverDomain,
    delegatedPubKey: hexToBytes(blob.authCode.delegatedPubKey),
    userPubKey: hexToBytes(blob.authCode.userPubKey),
    issuedAt: blob.authCode.issuedAt,
    expiresAt: blob.authCode.expiresAt,
    ...(blob.authCode.adminRootPubKey
      ? { adminRootPubKey: hexToBytes(blob.authCode.adminRootPubKey) }
      : {}),
  };
  const userSig = hexToBytes(blob.authCodeUserSignature);

  // After the first boot the identity key lives in flagship-keyd; this signs through it.
  const identity = await identityFor(argv, privHex);
  const issuedAt = Date.now();
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  const req: ServerRegisterRequest = {
    authCode: ac,
    authCodeUserSignature: userSig,
    serverIdentityPubKey: identity.publicKey,
    issuedAt,
    nonce,
  };
  const sig = signServerRegister(req, identity);
  process.stdout.write(
    JSON.stringify({
      request: {
        authCode: {
          version: ac.version,
          serial: ac.serial,
          username: ac.username,
          serverName: ac.serverName,
          serverDomain: ac.serverDomain,
          delegatedPubKey: bytesToHex(ac.delegatedPubKey),
          userPubKey: bytesToHex(ac.userPubKey),
          issuedAt: ac.issuedAt,
          expiresAt: ac.expiresAt,
          ...(ac.adminRootPubKey
            ? { adminRootPubKey: bytesToHex(ac.adminRootPubKey) }
            : {}),
        },
        authCodeUserSignature: bytesToHex(userSig),
        serverIdentityPubKey: bytesToHex(identity.publicKey),
        issuedAt,
        nonce: bytesToHex(nonce),
      },
      signature: bytesToHex(sig),
    }) + "\n",
  );
}

async function signSealedKey(argv: string[]): Promise<void> {
  const privHex = optArg(argv, "--priv");
  const serverId = arg(argv, "--server-id");
  const copy = JSON.parse(readFileSync(arg(argv, "--backup"), "utf8")) as { backup?: unknown; manifest?: unknown };
  const backup = parseDiskBackup(copy.backup);
  const manifest = parseDiskBackupManifest(copy.manifest);
  const issuedAt = parseInt(arg(argv, "--issued-at"), 10);
  if (!Number.isFinite(issuedAt)) throw new Error("--issued-at must be a number");
  const identity = await identityFor(argv, privHex);
  const claim: PutSealedLuksKey = { serverId, sealedKey: hexToBytes(backup.sealed), issuedAt };
  const sig = signPutSealedLuksKey(claim, identity);
  process.stdout.write(
    JSON.stringify({
      request: { serverId, backup, manifest, issuedAt },
      signature: bytesToHex(sig),
    }) + "\n",
  );
}

/**
 * seal-disk-backup (--priv-hex <stk hex> | --keyd-socket <path>) --control-plane <base> --username <u>
 *                  --server-domain <fqdn> --blob <install-blob.json> --in <path> [--data-dir /var/flagship]
 *                  [--wait-ms <ms>] > backup.json
 *
 * The account's copy of the disk passphrase at `--in` (64 bytes), `flagship/disk-backup/v3` (pq-suites.md §31.2):
 * the recipe pins the account (`accountId`, `genesisHash`, `headVersion`, `headHash`, §28.5); the box mints its read
 * token, fetches the authorization chain, verifies it from the pinned genesis up to at least the recipe's head, and
 * seals to the head's `accountBackupRecipient` (server-daemon installDiskBackup.ts). `.com` serves the chain but
 * cannot choose the key. Before sealing, the passphrase is tested against the root's LUKS volume; the output is
 * `{ backup, manifest }`, the manifest signed by keyd (`disk.backup.sign`) or, with `--priv-hex`, by the STK seeds
 * here, at keyslot generation 1 (§31.2 R2). Retries until `--wait-ms` (default 20 minutes), then fails, leaving the
 * install-time key.
 */
async function sealDiskBackupCmd(argv: string[]): Promise<void> {
  const base = arg(argv, "--control-plane").replace(/\/+$/, "");
  const username = arg(argv, "--username").toLowerCase();
  const serverDomain = arg(argv, "--server-domain").toLowerCase();
  const blob = JSON.parse(readFileSync(arg(argv, "--blob"), "utf8")) as Record<string, unknown>;
  const passphrase = new Uint8Array(readFileSync(arg(argv, "--in")));
  const waitMs = Number(optArg(argv, "--wait-ms") ?? 20 * 60_000);
  const pin = recipeAuthPin(blob);
  if (!pin) throw new Error("the recipe pins no account authorization state (accountId, genesisHash); recreate it from the Flagship app");
  const { pqKeyId } = await import("@flagship/protocol");
  const { luksTestPassphrase, sealInstallDiskBackup } = await import("../packages/server-daemon/src/installDiskBackup.js");
  const { diskBackupManifestFields, signDiskBackupManifest } = await import("@flagship/protocol");
  const privHex = optArg(argv, "--priv-hex");
  let stkPub: Uint8Array;
  let signAsBox: (m: Uint8Array) => Uint8Array;
  let mldsaPubHex: string;
  let signManifest: (b: Parameters<typeof diskBackupManifestFields>[0]) => Promise<ReturnType<typeof signDiskBackupManifest>>;
  if (privHex) {
    const seed = hexToBytes(privHex);
    stkPub = ed.getPublicKey(seed);
    signAsBox = (m) => ed.sign(m, seed);
    const { rawStkHybridSigner, stkMldsaSeed } = await import("../packages/server-daemon/src/installPq.js");
    const dataDir = optArg(argv, "--data-dir") ?? "/var/flagship";
    const { seedHex } = await stkMldsaSeed({ identityDir: `${dataDir}/identity`, keydStateDir: optArg(argv, "--keyd-state") ?? "/var/lib/flagship-keyd" });
    ({ mldsaPubHex } = rawStkHybridSigner(seed, seedHex));
    signManifest = async (b) => signDiskBackupManifest(diskBackupManifestFields(b, 1, passphrase, Date.now()), new Uint8Array([...seed, ...hexToBytes(seedHex)]));
  } else {
    const socketPath = arg(argv, "--keyd-socket");
    const { KeydSyncClient } = await import("@flagship/keyd");
    const client = new KeydSyncClient({ socketPath, component: "install-helper" });
    stkPub = hexToBytes(String(client.connect().publicKey));
    signAsBox = (m) => hexToBytes(String(client.call("sign", { msg: bytesToHex(m) }).sig));
    mldsaPubHex = String(client.call("pq.status", {}).mldsaPublicKey ?? "").toLowerCase();
    if (!/^[0-9a-f]+$/.test(mldsaPubHex)) throw new Error("seal-disk-backup: flagship-keyd holds no ML-DSA key");
    signManifest = async (b) => parseDiskBackupManifest((client.call("disk.backup.sign", { backup: b }) as { manifest: unknown }).manifest);
  }
  const serverId = bytesToHex(pqKeyId(0x0002, new Uint8Array([...stkPub, ...hexToBytes(mldsaPubHex)])));
  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      const copy = await sealInstallDiskBackup({
        controlOrigin: base,
        username,
        serverDomain,
        pin,
        authPin: blob.authPin,
        serial: String((blob.authCode as { serial?: unknown } | undefined)?.serial ?? ""),
        stkPub,
        serverId,
        signAsBox,
        passphrase,
        testPassphrase: luksTestPassphrase,
        signManifest,
      });
      process.stdout.write(JSON.stringify(copy) + "\n");
      return;
    } catch (e) {
      process.stderr.write(`[seal-disk-backup] not sealed yet: ${(e as Error).message}\n`);
      if (Date.now() >= deadline) throw e;
    }
    await new Promise((r) => setTimeout(r, 15_000));
  }
}

async function joinServerCmd(argv: string[]): Promise<void> {
  const base = arg(argv, "--control-plane").replace(/\/+$/, "");
  const username = arg(argv, "--username").toLowerCase();
  const serverDomain = arg(argv, "--server-domain").toLowerCase();
  const blob = JSON.parse(readFileSync(arg(argv, "--blob"), "utf8")) as Record<string, unknown>;
  const pin = recipeAuthPin(blob);
  if (!pin) throw new Error("the recipe pins no account authorization state (accountId, genesisHash); recreate it from the Flagship app");
  const secretFile = optArg(argv, "--secret-file");
  const secretHex = (secretFile ? readFileSync(secretFile, "utf8") : String(blob.enrollmentKeyHex ?? "")).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(secretHex)) throw new Error("join-server: the recipe's enrolment secret is missing; recreate it from the Flagship app");
  const bootDir = optArg(argv, "--boot-dir") ?? "/boot";
  const dataDir = optArg(argv, "--data-dir") ?? "/var/flagship";
  const keydStateDir = optArg(argv, "--keyd-state") ?? "/var/lib/flagship-keyd";
  const { bootKeyIdOf, boxKemIdOfPublic, boxKemIdOfSeed, installAuthorityAlreadyPinned, installBoxKemSeed, joinAccount, persistInstallAuthorityPin, serverIdOf } = await import("../packages/server-daemon/src/installJoin.js");
  const privHex = optArg(argv, "--priv-hex");
  let stkPub: Uint8Array;
  let signAsBox: (m: Uint8Array) => Uint8Array;
  let signJoin: (m: Uint8Array) => Uint8Array;
  let mldsaPubHex: string;
  let boxKemId: string;
  let pinAuthority = (verified: typeof pin) => persistInstallAuthorityPin(keydStateDir, verified);
  if (privHex) {
    const seed = hexToBytes(privHex);
    stkPub = ed.getPublicKey(seed);
    signAsBox = (m) => ed.sign(m, seed);
    const { rawStkHybridSigner, stkMldsaSeed } = await import("../packages/server-daemon/src/installPq.js");
    const identityDir = `${dataDir}/identity`;
    const { seedHex } = await stkMldsaSeed({ identityDir, keydStateDir });
    const k = rawStkHybridSigner(seed, seedHex);
    mldsaPubHex = k.mldsaPubHex;
    signJoin = k.signer;
    boxKemId = boxKemIdOfSeed(await installBoxKemSeed({ identityDir, keydStateDir }));
  } else {
    const socketPath = arg(argv, "--keyd-socket");
    const { KeydSyncClient } = await import("@flagship/keyd");
    const client = new KeydSyncClient({ socketPath, component: "install-helper" });
    stkPub = hexToBytes(String(client.connect().publicKey));
    signAsBox = (m) => hexToBytes(String(client.call("sign", { msg: bytesToHex(m) }).sig));
    signJoin = (m) => hexToBytes(String(client.call("sign.hybrid", { msg: bytesToHex(m) }).sig));
    const status = client.call("pq.status", {});
    mldsaPubHex = String(status.mldsaPublicKey ?? "").toLowerCase();
    const kemPubHex = String(status.kemPublicKey ?? "").toLowerCase();
    if (!/^[0-9a-f]+$/.test(mldsaPubHex) || !/^[0-9a-f]+$/.test(kemPubHex)) throw new Error("join-server: flagship-keyd holds no ML-DSA or receive key");
    boxKemId = boxKemIdOfPublic(kemPubHex);
    pinAuthority = async (verified) => {
      if (await installAuthorityAlreadyPinned(keydStateDir, verified)) return;
      const ceremony = readFileSync(optArg(argv, "--ceremony-file") ?? `${keydStateDir}/provision-ceremony.token`, "utf8").trim();
      client.call("authority.pin", { ...verified, ceremony });
    };
  }
  const stkEd = bytesToHex(stkPub);
  const r = await joinAccount({
    controlOrigin: base,
    username,
    serverDomain,
    pin,
    authPin: blob.authPin,
    serial: String((blob.authCode as { serial?: unknown } | undefined)?.serial ?? ""),
    enrolmentSecret: hexToBytes(secretHex),
    keys: { serverId: serverIdOf(stkEd, mldsaPubHex), domain: serverDomain, stkEd, stkMldsa: mldsaPubHex, bootKeyId: await bootKeyIdOf(bootDir), boxKemId, custody: "software" },
    stkPub,
    signAsBox,
    signJoin,
    pinAuthority,
    waitMs: Number(optArg(argv, "--wait-ms") ?? 10 * 60_000),
    log: (m) => process.stderr.write(`${m}\n`),
  });
  process.stdout.write(`${JSON.stringify(r)}\n`);
}

/** The recipe's account pin (§28.5), or null when it carries none. Its signature (`authPin`) is checked on the chain. */
export function recipeAuthPin(blob: Record<string, unknown>): { accountId: string; genesisHash: string; headVersion?: number; headHash?: string } | null {
  const { accountId, genesisHash, headVersion, headHash } = blob;
  if (typeof accountId !== "string" || !/^[0-9a-f]{32}$/.test(accountId)) return null;
  if (typeof genesisHash !== "string" || !/^[0-9a-f]{64}$/.test(genesisHash)) return null;
  const head = typeof headVersion === "number" && Number.isSafeInteger(headVersion) && headVersion >= 1 && typeof headHash === "string" && /^[0-9a-f]{64}$/.test(headHash);
  return { accountId, genesisHash, ...(head ? { headVersion: headVersion as number, headHash: headHash as string } : {}) };
}

/**
 * mint-entitlements --irk-priv <hex> --pod-pub <hex> --username <u>
 *                   --pod-canonical <fqdn> [--service-canonicals a,b,c]
 *                   --out <path>
 *
 * Mint the IRK-signed entitlement bundle the daemon presents on every
 * tunnel HELLO (N12b). The RootEntitlement binds the server's identity
 * pubkey (`--pod-pub`, the STK) to its canonical FQDN, signed by the
 * user's IRK private key. Writes the bundle JSON (the
 * `EntitlementBundleFile` shape parsed by
 * server-daemon/entitlementBundleStore.ts) to `--out`, 0600.
 *
 * This runs on-box because the STK is generated on-box; the IRK private
 * key is supplied by the provisioner. On the demo cloud-init path the
 * deterministic-from-KEK demo IRK priv is shipped in the cloud-init
 * write_files and shredded after this step.
 */
/**
 * Demo and gym boxes only: the account's own key (held for the demo by the bootstrap) signs the
 * admin's once-per-server grant for `*.<user>`, the step an admin device does for a real account.
 */
function mintWildcardGrant(argv: string[]): void {
  const priv = hexToBytes(arg(argv, "--priv"));
  const issuedAt = Date.now();
  const sig = signServerWildcardGrant(
    { username: arg(argv, "--username"), serverDomain: arg(argv, "--server-domain"), stkPubHex: arg(argv, "--pod-pub").toLowerCase(), issuedAt },
    (m) => ed.sign(m, priv),
  );
  writeFileSync(arg(argv, "--out"), JSON.stringify({ issuedAt, signatureHex: bytesToHex(sig) }));
  chmodSync(arg(argv, "--out"), 0o600);
}

function mintEntitlements(argv: string[]): void {
  const irkPrivHex = arg(argv, "--irk-priv");
  const podPubHex = arg(argv, "--pod-pub");
  const username = arg(argv, "--username");
  const podCanonical = arg(argv, "--pod-canonical");
  const outPath = arg(argv, "--out");
  const scIdx = argv.indexOf("--service-canonicals");
  const serviceCanonicals =
    scIdx >= 0 && argv[scIdx + 1]
      ? argv[scIdx + 1]!
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter((s) => s.length > 0)
      : [];

  const irkPriv = hexToBytes(irkPrivHex);
  const irk: Keypair = { privateKey: irkPriv, publicKey: ed.getPublicKey(irkPriv) };
  const podPubKey = hexToBytes(podPubHex);

  const bundle = mintDevEntitlements({
    irk,
    podPubKey,
    username,
    podCanonical,
    ...(serviceCanonicals.length > 0 ? { serviceCanonicals } : {}),
  });

  const file = {
    rootEntitlement: {
      username: bundle.rootEntitlement.username,
      podPubKey: bytesToHex(bundle.rootEntitlement.podPubKey),
      podCanonical: bundle.rootEntitlement.podCanonical,
      issuedAt: bundle.rootEntitlement.issuedAt,
    },
    rootEntitlementSig: bytesToHex(bundle.rootEntitlementSig),
    serviceEntitlement: bundle.serviceEntitlement
      ? {
          username: bundle.serviceEntitlement.username,
          podPubKey: bytesToHex(bundle.serviceEntitlement.podPubKey),
          canonicals: bundle.serviceEntitlement.canonicals,
          issuedAt: bundle.serviceEntitlement.issuedAt,
          expiresAt: bundle.serviceEntitlement.expiresAt,
        }
      : null,
    serviceEntitlementSig: bundle.serviceEntitlementSig
      ? bytesToHex(bundle.serviceEntitlementSig)
      : null,
  };
  writeFileSync(outPath, JSON.stringify(file, null, 2) + "\n", { mode: 0o600 });
  chmodSync(outPath, 0o600);
  console.error(`[install-helper] wrote entitlement bundle to ${outPath}`);
}

async function ohttpPost(argv: string[]): Promise<void> {
  const url = arg(argv, "--url");
  const data = arg(argv, "--data");
  const mi = argv.indexOf("--method");
  const method = mi >= 0 ? (argv[mi + 1] ?? "POST").toUpperCase() : "POST";
  const body = data.startsWith("@") ? readFileSync(data.slice(1)) : Buffer.from(data, "utf8");
  const relay =
    ohttpRelayFrom(process.env.FLAGSHIP_OHTTP_RELAY_URL, process.env.FLAGSHIP_OHTTP_KEY_CONFIG) ??
    (DEFAULT_OHTTP_RELAY ? ohttpRelayFrom(DEFAULT_OHTTP_RELAY.relayUrl, DEFAULT_OHTTP_RELAY.keyConfigHex) : null);
  const res = await sendPrivately(
    { url, method, headers: method === "GET" ? [] : [["content-type", "application/json"]], body: new Uint8Array(body) },
    { relay, timeoutMs: 20_000 },
  );
  console.error(
    res.path === "ohttp"
      ? `[ohttp] ${method} ${new URL(url).pathname} via the private relay: ${res.status}`
      : `[ohttp] ${method} ${new URL(url).pathname} sent directly (${res.fallbackReason}): ${res.status}`,
  );
  process.stdout.write(Buffer.from(res.body));
  process.exitCode = res.status >= 200 && res.status < 300 ? 0 : 22;
}

async function provisionPq(argv: string[]): Promise<void> {
  const need = (n: string) => {
    const v = optArg(argv, n);
    if (!v) throw new Error(`provision-pq: ${n} is required`);
    return v;
  };
  const serverDomain = need("--server-domain").toLowerCase();
  const { provisionInstallPq, rawStkHybridSigner, stkMldsaSeed } = await import("../packages/server-daemon/src/installPq.js");
  const { bootPqPaths } = await import("../packages/server-daemon/src/bootPq.js");
  const dataDir = optArg(argv, "--data-dir") ?? "/var/flagship";
  const privHex = optArg(argv, "--priv-hex");
  let stkPubHex: string;
  let stk: (m: Uint8Array) => Uint8Array;
  let stkHybrid: (m: Uint8Array) => Uint8Array;
  let mldsaPubHex: string;
  let signManifest: (b: Parameters<typeof diskBackupManifestFields>[0]) => Promise<ReturnType<typeof signDiskBackupManifest>>;
  if (privHex) {
    const seed = hexToBytes(privHex);
    stkPubHex = bytesToHex(ed.getPublicKey(seed));
    stk = (m) => ed.sign(m, seed);
    const { seedHex } = await stkMldsaSeed({ identityDir: `${dataDir}/identity`, keydStateDir: optArg(argv, "--keyd-state") ?? "/var/lib/flagship-keyd" });
    ({ signer: stkHybrid, mldsaPubHex } = rawStkHybridSigner(seed, seedHex));
  } else {
    // keyd already holds the STK and its ML-DSA key: it signs both bindings itself.
    const socketPath = need("--keyd-socket");
    const { KeydSyncClient } = await import("@flagship/keyd");
    const client = new KeydSyncClient({ socketPath, component: "install-helper" });
    stkPubHex = String(client.connect().publicKey).toLowerCase();
    stk = (m) => hexToBytes(String(client.call("sign", { msg: bytesToHex(m) }).sig));
    stkHybrid = (m) => hexToBytes(String(client.call("sign.hybrid", { msg: bytesToHex(m) }).sig));
    mldsaPubHex = String(client.call("pq.status", {}).mldsaPublicKey ?? "");
    if (!/^[0-9a-f]+$/.test(mldsaPubHex)) throw new Error("provision-pq: flagship-keyd holds no ML-DSA key");
  }
  const r = await provisionInstallPq({
    serverDomain,
    username: need("--username"),
    irkPubHex: need("--irk-pub"),
    stkPubHex,
    stk,
    stkHybrid,
    mldsaPubHex,
    controlPlaneBaseUrl: need("--control-plane"),
    paths: bootPqPaths(dataDir, optArg(argv, "--boot-dir") ?? "/boot"),
    log: (m) => console.error(m),
  });
  process.stdout.write(`${JSON.stringify(r)}\n`);
}

async function genBootShare(argv: string[]): Promise<void> {
  const file = optArg(argv, "--passphrase-file");
  if (!file) throw new Error("gen-boot-share: --passphrase-file is required");
  const P = new Uint8Array(readFileSync(file));
  if (P.length !== 64) throw new Error("gen-boot-share: the passphrase file must hold 64 bytes");
  const bootDir = optArg(argv, "--boot-dir") ?? "/boot";
  const dataDir = optArg(argv, "--data-dir") ?? "/var/flagship";
  const { FileBootShareCustody, stageDiskPassphrase } = await import("../packages/server-daemon/src/authState/bootShare.js");
  const socketPath = optArg(argv, "--keyd-socket");
  try {
    if (!socketPath) {
      await stageDiskPassphrase(dataDir, P);
      process.stdout.write(`${JSON.stringify({ staged: true })}\n`);
      return;
    }
    const ceremony = readFileSync(optArg(argv, "--ceremony-file") ?? "/var/lib/flagship-keyd/provision-ceremony.token", "utf8").trim();
    const { KeydSyncClient } = await import("@flagship/keyd");
    const client = new KeydSyncClient({ socketPath, component: "install-helper" });
    client.connect();
    const g = client.call("disk.provision", { passphrase: bytesToHex(P), ceremony }) as { shareGen: number; shareId: string; kBoot: string };
    await new FileBootShareCustody(bootDir).put(g);
    process.stdout.write(`${JSON.stringify({ shareGen: g.shareGen, shareId: g.shareId })}\n`);
  } finally {
    P.fill(0);
  }
}

async function main(): Promise<void> {
  const [, , cmd, ...rest] = process.argv;
  switch (cmd) {
    case "mint-wildcard-grant":
      return mintWildcardGrant(rest);
    case "ohttp-post":
      ohttpPost(rest).catch((e) => {
        console.error(`[ohttp] failed: ${(e as Error).message}`);
        process.exit(7);
      });
      return;
    case "gen-identity":
      return genIdentity(rest);
    case "keyd-public-key":
      return void (await keydPublicKey(rest));
    case "gen-boot-key":
      return genBootKey(rest);
    case "sign-boot-key-binding":
      return void (await signBootKeyBindingCmd(rest));
    case "gen-boot-share":
      return void (await genBootShare(rest));
    case "provision-pq":
      return void (await provisionPq(rest));
    case "pkcs8-from-hex":
      return pkcs8FromHex(rest);
    case "sign-server-register":
      return void (await signRegister(rest));
    case "sign-sealed-key":
      return void (await signSealedKey(rest));
    case "join-server":
      return void (await joinServerCmd(rest));
    case "seal-disk-backup":
      return sealDiskBackupCmd(rest);
    case "mint-entitlements":
      return mintEntitlements(rest);
    default:
      console.error(
        "usage: install-helper <gen-identity|keyd-public-key|gen-boot-key|gen-boot-share|sign-boot-key-binding|provision-pq|pkcs8-from-hex|sign-server-register|sign-sealed-key|seal-disk-backup|join-server|mint-entitlements|ohttp-post> [args]",
      );
      process.exit(2);
  }
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
