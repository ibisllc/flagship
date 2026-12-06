// Changing the account key against a `.com` (docs/account-key-rotation.md), with the webapp's own rotator (planRotation,
// buildRotationRequest, openDeliveryForHop from apps/web/public/webapp/lib/accountKeyChange.js) so the harness builds
// exactly what a browser sends. An account with three devices of its own (this admin device, a phone that stays, a
// device that is lost): the hop with the lost one removed, `.com` swaps the keys and revokes it, a replay applies
// nothing, the phone fetches its delivery with a device-signed request, opens the new account key and acknowledges,
// and the lost device gets nothing. Offline twin: tests/keyRotation.test.ts.
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  signAccountDirectoryRequest,
  signDeviceCapabilityGrant,
  signRolloverKeyAttestationRequest,
  type AccountKeyAttestation,
  type DeviceCapabilityGrant,
  type Keypair,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const kp = (seed: Uint8Array): Keypair => ({ privateKey: seed, publicKey: ed25519.getPublicKey(seed) });
const devId = () => randomBytes(16).toString("hex");

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let webapp: Promise<Any> | null = null;
/** The webapp's rotator, loaded once (plain browser ES modules; they run in node). */
export function webappRotator(): Promise<Any> {
  webapp ??= import(new URL("../../../apps/web/public/webapp/lib/accountKeyChange.js", import.meta.url).href);
  return webapp;
}

export interface KeyRotationFlowOptions {
  control: string;
  controlApex: string;
  username: string;
  umk: Uint8Array;
  irk: Keypair;
  aid: Keypair;
  adminRoot: Keypair;
  /** Read headers minted with a given account key (the key changes during the flow). */
  readHeaders: (irk: Keypair) => Promise<Record<string, string>>;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

interface Device {
  deviceId: string;
  key: Keypair;
  scopes: string[];
  signerRoot: "admin-root" | "membership";
  grantId: string;
  createdAt: number;
}

type Json = { status: number; body: any };

export function keyRotationFlow(o: KeyRotationFlowOptions) {
  const f = o.fetchImpl ?? ((...a) => fetch(...a));
  const now = o.now ?? (() => Date.now());
  const base = o.control.replace(/\/+$/, "");
  const u = o.username.toLowerCase();
  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Json> => {
    const r = await f(`${base}${path}`, { method, headers: { "content-type": "application/json", ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(30_000) });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: r.status, body: parsed };
  };
  const want = (r: Json, status: number, what: string) => {
    if (r.status !== status) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 220)}`);
    return r;
  };
  /** A request signed by a device's key (the directory scheme: `flagship/account-directory-request`). */
  const deviceCall = (d: Device, method: string, path: string, body?: unknown) => {
    const request = { accountId: u, deviceId: d.deviceId, signerPubHex: hex(d.key.publicKey), method, path, requestId: hex(randomBytes(16)), issuedAt: now() };
    return call(method, path, body, {
      "x-flagship-device-id": d.deviceId,
      "x-flagship-device-pub": request.signerPubHex,
      "x-flagship-request-id": request.requestId,
      "x-flagship-issued-at": String(request.issuedAt),
      "x-flagship-signature": signAccountDirectoryRequest(request as never, d.key),
    });
  };
  const devices: Record<"self" | "phone" | "lost", Device | null> = { self: null, phone: null, lost: null };
  let newUmk: Uint8Array | null = null;
  let newIrk: Keypair | null = null;
  let hopBody: unknown = null;
  let toEpoch = 0;
  // The escrow the admin-key recovery put on file, and how to ask again with the passkey's proof.

  async function addDevice(name: "self" | "phone" | "lost", scopes: string[], signer: "admin-root" | "membership"): Promise<Device> {
    const at = now();
    const d: Device = { deviceId: devId(), key: kp(new Uint8Array(randomBytes(32))), scopes, signerRoot: signer, grantId: hex(randomBytes(16)), createdAt: at };
    const g: DeviceCapabilityGrant = { grantId: d.grantId, username: u, deviceId: d.deviceId, devicePubKey: d.key.publicKey, scopes: scopes as DeviceCapabilityGrant["scopes"], issuedAt: at, expiresAt: at + 7 * 86_400_000 };
    want(await call("POST", `/api/users/${u}/device-grants`, { grant: { ...g, devicePubKey: hex(d.key.publicKey) }, signature: hex(signDeviceCapabilityGrant(g, signer === "admin-root" ? o.adminRoot : o.irk)) }), 200, `the ${name} device's grant`);
    devices[name] = d;
    return d;
  }

  return {
    get newUmk() {
      return newUmk;
    },
    get newIrk() {
      return newIrk;
    },
    get toEpoch() {
      return toEpoch;
    },

    /** This admin device (random key, admin grant by the admin root), a phone and a device to lose (member grants). */
    async addDevices(): Promise<string> {
      await addDevice("self", ["admin", "view-directory", "browse"], "admin-root");
      await addDevice("phone", ["view-directory", "browse"], "membership");
      await addDevice("lost", ["view-directory", "browse"], "membership");
      return "three devices granted";
    },

    /** `.com`'s word on a rollover key, asked by the kept phone (current after the change), as a device signs it. */
    async attestRolloverKey(keyPubHex: string): Promise<AccountKeyAttestation> {
      const phone = devices.phone!;
      const request = { username: u, deviceId: phone.deviceId, keyPubHex, issuedAt: now() };
      const r = want(
        await deviceCall(phone, "POST", `/api/accounts/${u}/devices/${phone.deviceId}/rollover-key-attestation`, { request, signature: hex(signRolloverKeyAttestationRequest(request, phone.key)) }),
        200,
        "the rollover key's attestation",
      );
      return r.body.attestation as AccountKeyAttestation;
    },

    /** The hop with the lost device removed, built by the webapp's rotator; `.com` applies it once. */
    async rotate(): Promise<string> {
      const C = await webappRotator();
      const acct = want(await call("GET", `/api/username/${u}`), 200, "the account");
      const keyEpoch = typeof acct.body?.keyEpoch === "number" ? acct.body.keyEpoch : 0;
      const live = Object.values(devices).filter((d): d is Device => !!d);
      const directory = {
        accountId: u,
        accountProfile: null,
        devices: live.map((d) => ({
          deviceId: d.deviceId,
          devicePubHex: hex(d.key.publicKey),
          platformClass: "web",
          createdAt: d.createdAt,
          revokedAt: null,
          grant: { grantId: d.grantId, deviceId: d.deviceId, devicePubHex: hex(d.key.publicKey), scopesJson: JSON.stringify(d.scopes), signerRoot: d.signerRoot, revokedAt: null },
        })),
        selfProfiles: [],
        managedProfiles: [],
        receiveKeys: [],
      };
      const plan = C.planRotation({ username: u, directory, removedDeviceId: devices.lost!.deviceId, selfDeviceId: devices.self!.deviceId, umk: o.umk });
      const account = { username: u, keyEpoch, irkPubHex: hex(o.irk.publicKey), aidPubHex: hex(o.aid.publicKey) };
      newUmk = new Uint8Array(randomBytes(32));
      const out = await C.buildRotationRequest({ plan, account, adminRootSeed: o.adminRoot.privateKey, directory, now: now(), newUmk });
      hopBody = out.body;
      toEpoch = out.toEpoch;
      const R: Any = await import(new URL("../../../apps/web/public/webapp/lib/accountKeyRotation.js", import.meta.url).href);
      newIrk = kp(R.deriveIrkSeedInScheme(newUmk, "web", 1));
      const r = want(await call("POST", `/api/users/${u}/account-key-rotation`, out.body), 200, "the hop");
      if (r.body?.applied === false) throw new Error("the first hop answered applied:false");
      const after = want(await call("GET", `/api/username/${u}`), 200, "the account after the hop");
      if (after.body?.keyEpoch !== toEpoch || String(after.body?.irkPub).toLowerCase() !== out.body.rotation.newIrkPubHex) throw new Error(`after the hop: epoch ${after.body?.keyEpoch}, irk ${after.body?.irkPub}`);
      const replay = want(await call("POST", `/api/users/${u}/account-key-rotation`, out.body), 200, "the same hop again");
      if (replay.body?.applied !== false) throw new Error(`the replay: ${JSON.stringify(replay.body)}`);
      return `epoch ${keyEpoch} → ${toEpoch}, ${plan.kept.length} kept, ${out.body.rotation.removedDeviceIds.length} removed; the replay applied:false`;
    },

    /** The kept phone fetches its delivery (device-signed), opens the new account key and acknowledges. */
    async keptFollows(): Promise<string> {
      const C = await webappRotator();
      const phone = devices.phone!;
      const path = `/api/accounts/${u}/devices/${phone.deviceId}/umk-rotation`;
      const r = want(await deviceCall(phone, "GET", path), 200, "the phone's deliveries");
      const deliveries = (r.body?.deliveries ?? []) as Any[];
      const rotation = (hopBody as Any).rotation;
      const opened = C.openDeliveryForHop({ rotation, deliveries, self: { deviceId: phone.deviceId, devicePubHex: hex(phone.key.publicKey) }, secrets: { deviceSeed: phone.key.privateKey } });
      if (hex(opened.umk) !== hex(newUmk!)) throw new Error("the phone opened another account key");
      want(await deviceCall(phone, "POST", `${path}/ack`, { toEpoch }), 200, "the phone's ack");
      return `${deliveries.length} delivery(ies); opened the new account key; acknowledged epoch ${toEpoch}`;
    },

    /** The lost device: revoked on `.com`, refused its deliveries. */
    async lostCutOut(): Promise<string> {
      const lost = devices.lost!;
      const r = await deviceCall(lost, "GET", `/api/accounts/${u}/devices/${lost.deviceId}/umk-rotation`);
      if (r.status === 200 && (r.body?.deliveries ?? []).length) throw new Error("the lost device got a delivery");
      if (r.status === 200) throw new Error("the lost device still reads its deliveries");
      const grants = want(await call("GET", `/api/users/${u}/device-grants`, undefined, await o.readHeaders(newIrk!)), 200, "the grants under the new key");
      const live = ((grants.body?.grants ?? []) as Any[]).filter((g) => g.deviceId === lost.deviceId && !g.revokedAt);
      if (live.length) throw new Error("the lost device still holds a live grant");
      return `its deliveries ${r.status}; no live grant`;
    },
  };
}
