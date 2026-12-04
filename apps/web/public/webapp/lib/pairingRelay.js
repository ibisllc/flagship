// Phase 3b — relay transport adapters for cross-device pairing.
//
// These wrap the QrRelay v2 WebSocket protocol (apps/com/src/buildRelay.ts)
// into the
// `relay` contract that lib/crossDevicePairing.js drives. The pure
// orchestration + vouch crypto live there; this module is the live-
// transport seam (NOT unit-gated — it needs a real WebSocket + the relay
// DO). Keeping it isolated lets the orchestrators be tested with a fake
// relay object.
//
// The pairing carries TWO payloads:
//   incoming device pubkey   (incoming → admin, so the admin can bind it
//                             in the DeviceAdmit)
//   sealed { umkSeed, admit, admitSig }   (admin → incoming)
//
// Both rendezvous on the AEAD channel keyed by the X25519 ECDH of the two
// ephemeral keys (the admin's is in the QR; the incoming mints its own),
// HKDF'd with the v2 labels over the incoming device's X-Wing pairing key, so
// the code commits to it. The bundle inside is hybrid-sealed (X-Wing) to that
// key: a recorded relay transcript needs X25519 AND ML-KEM-768 broken
// (pq-suites.md §22). The relay DO never sees a plaintext payload or the SAS.
//
// NOTE (server dependency): the unmodified relay DO is one-directional
// (phone → browser deliver only; "browser sends nothing") AND single-shot
// (it marks the session consumed + tears down BOTH sockets the instant the
// phone delivers its first frame — see apps/com/src/buildRelay.ts
// onPhoneMessage). So the admin (role=browser) CANNOT send the sealed
// bundle on leg-1: the DO rejects a browser-role inbound frame ("browser
// sends nothing"), and even a phone-role frame would arrive on a leg the
// incoming's pubkey-deliver already consumed.
//
// The admin → incoming seal therefore rides a SECOND relay leg with the
// roles SWAPPED, exactly as this header always promised but the code never
// implemented (proven live against the deployed DO in
// tools/live-e2e/device-add-relay-probe.ts):
//
//   leg-1  sid_A (from the QR):  admin = browser, incoming = phone.
//          The incoming's ONE allowed `deliver` carries, sealed under the
//          SAS-verified leg-1 key, BOTH its device pubkey AND the
//          coordinates of the return leg it has just opened:
//          { devicePubHex, returnSid, returnPkB64u }.
//   leg-2  sid_B (minted by the incoming): incoming = browser (LISTENER,
//          opened before it sends the leg-1 frame so it is ready), admin =
//          phone (SENDER). The admin opens sid_B as phone, hellos, and
//          delivers the sealed { umkSeed, admit, admitSig } — sealed under
//          the SAME SAS-verified leg-1 key, so leg-2's own ECDH is not a
//          trust input and the bundle's confidentiality + authenticity are
//          still anchored to the code the human compared.
//
// This module encapsulates that choreography so the orchestrators
// (lib/crossDevicePairing.js) stay transport-agnostic — the `relay`
// contract they drive is unchanged.

import { controlHost } from "./apex.js";
import { hkdf, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import {
  HYBRID_SEAL_PUBLIC_KEY_LEN,
  SUITE_HYBRID_SEAL_V1,
  hybridOpen,
  hybridSeal,
  hybridSealKeygen,
  parseHybridSealPublicKey,
  pqKeyId,
} from "./voiciCore.js";

import { tr } from "./i18n.js";
const RELAY_HOST = controlHost();

function wsProto() {
  return (typeof location !== "undefined" && location.protocol === "https:") ? "wss" : "ws";
}

/* ── base64url + HKDF helpers shared with the native pairing clients ── */
function b64urlEncode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function deriveMaterial(mySk, peerPkB64u) {
  const peerPkBytes = b64urlDecode(peerPkB64u);
  if (peerPkBytes.length !== 32) throw new Error("peerPk must be 32 bytes");
  const peerPk = await crypto.subtle.importKey("raw", peerPkBytes, { name: "X25519" }, false, []);
  const sharedBits = await crypto.subtle.deriveBits({ name: "X25519", public: peerPk }, mySk, 256);
  const base = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveBits"]);
  const expand = async (infoStr, bits) =>
    new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("flagship/qr/v1"), info: new TextEncoder().encode(infoStr) },
      base,
      bits,
    ));
  const kEncBytes = await expand("flagship/qr/enc/v1", 256);
  const sasBytes = await expand("flagship/qr/sas/v1", 32);
  const u32 = (sasBytes[0] << 24 | sasBytes[1] << 16 | sasBytes[2] << 8 | sasBytes[3]) >>> 0;
  const sas = (u32 % 1_000_000).toString().padStart(6, "0");
  const kEncEncrypt = await crypto.subtle.importKey("raw", kEncBytes, "AES-GCM", false, ["encrypt"]);
  const kEncDecrypt = await crypto.subtle.importKey("raw", kEncBytes, "AES-GCM", false, ["decrypt"]);
  return { sas, kEncEncrypt, kEncDecrypt };
}

/* ── Device pairing v2 (pq-suites.md §22; packages/protocol/src/devicePairingPq.ts) ──
 * The incoming device's hello key is its X25519 handshake key followed by an X-Wing key made for this
 * pairing; the leg key and the code commit to that X-Wing key, and the bundle (the account root) is
 * hybrid-sealed to it inside the leg key. A 32-byte (v1) hello is refused. */
export const TAG_DEVICE_PAIRING_BUNDLE_V2 = "flagship/device-pairing-bundle/v2";
const PAIRING_HELLO_KEY_LEN = 32 + HYBRID_SEAL_PUBLIC_KEY_LEN;
const enc8 = (s) => new TextEncoder().encode(s);
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

export function splitPairingHelloKey(helloKey) {
  if (!(helloKey instanceof Uint8Array) || helloKey.length !== PAIRING_HELLO_KEY_LEN) throw new Error("bad-hello-key");
  const kem = helloKey.slice(32);
  try { parseHybridSealPublicKey(kem); } catch { throw new Error("bad-hello-key"); }
  return { x25519: helloKey.slice(0, 32), kem };
}

export function pairingMaterialV2(sharedSecret, kemPub) {
  if (sharedSecret.length !== 32 || sharedSecret.every((b) => b === 0)) throw new Error("bad-shared-secret");
  const kid = pqKeyId(SUITE_HYBRID_SEAL_V1, parseHybridSealPublicKey(kemPub));
  const kEncBytes = hkdf(sha256, sharedSecret, enc8("flagship/qr/v2"), cat(enc8("flagship/qr/enc/v2"), kid), 32);
  const s = hkdf(sha256, sharedSecret, enc8("flagship/qr/v2"), cat(enc8("flagship/qr/sas/v2"), kid), 4);
  const u32 = ((s[0] << 24) | (s[1] << 16) | (s[2] << 8) | s[3]) >>> 0;
  return { kEncBytes, sas: String(u32 % 1_000_000).padStart(6, "0") };
}

function pairingContext(adminX25519Pub, incomingX25519Pub, deviceIdHex) {
  if (!/^[0-9a-f]{32}$/.test(deviceIdHex)) throw new Error("bad-device-id");
  return [adminX25519Pub, incomingX25519Pub, enc8(deviceIdHex)];
}

export function sealPairingBundle({ kemPub, adminX25519Pub, incomingX25519Pub, deviceIdHex, bundle, issuedAt }) {
  return hybridSeal(
    kemPub,
    { purpose: TAG_DEVICE_PAIRING_BUNDLE_V2, senderKeyId: sha256(adminX25519Pub), issuedAt },
    pairingContext(adminX25519Pub, incomingX25519Pub, deviceIdHex),
    bundle,
  );
}

export function openPairingBundle({ kemSeed, adminX25519Pub, incomingX25519Pub, deviceIdHex, sealed }) {
  return hybridOpen(kemSeed, TAG_DEVICE_PAIRING_BUNDLE_V2, pairingContext(adminX25519Pub, incomingX25519Pub, deviceIdHex), sealed).plaintext;
}

/** The v2 leg material from a WebCrypto X25519 private key and the peer's raw X25519 key. */
export async function deriveMaterialV2(mySk, peerX25519Pub, kemPub) {
  const peerPk = await crypto.subtle.importKey("raw", peerX25519Pub, { name: "X25519" }, false, []);
  const ss = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peerPk }, mySk, 256));
  const { kEncBytes, sas } = pairingMaterialV2(ss, kemPub);
  ss.fill(0);
  const kEncEncrypt = await crypto.subtle.importKey("raw", kEncBytes, "AES-GCM", false, ["encrypt"]);
  const kEncDecrypt = await crypto.subtle.importKey("raw", kEncBytes, "AES-GCM", false, ["decrypt"]);
  kEncBytes.fill(0);
  return { sas, kEncEncrypt, kEncDecrypt };
}

async function aeadSeal(kEnc, plaintextBytes) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, kEnc, plaintextBytes));
  return { ciphertext: b64urlEncode(ct), nonce: b64urlEncode(nonce) };
}
export async function aeadOpen(kEnc, ciphertextB64u, nonceB64u) {
  const ct = b64urlDecode(ciphertextB64u);
  const nonce = b64urlDecode(nonceB64u);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, kEnc, ct);
  return new Uint8Array(plain);
}

export function freshSid() {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

export async function freshKeypair() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { sk: kp.privateKey, pkB64u: b64urlEncode(pkRaw) };
}

/**
 * ADMIN relay (the QR generator + bundle sender). Returns the `relay`
 * object lib/crossDevicePairing.runAdminAddDevice drives:
 *   open(): { sid, pkB64u }   — opens the browser-role session
 *   awaitConfirm(): Promise<boolean> — resolves when the host confirms SAS
 *   receivePeerPub(): Promise<string> — the incoming device's pubkey hex
 *   seal(plaintextBytes): Promise<void> — AEAD-seal + deliver the bundle
 *   close()
 *
 * `onSas(sas)` fires when the incoming connects + the SAS is derived; the
 * host shows it + arms its Confirm button (whose click resolves the
 * promise the admin view passes to `confirm()`).
 */
export function makeAdminRelay(opts = {}) {
  let ws = null;            // leg-1 (browser)
  let leg2Ws = null;        // leg-2 (phone — bundle sender)
  let kEncEncrypt = null;   // SAS-verified leg-1 key (used for BOTH legs)
  let kEncDecrypt = null;
  let sasResolved = null;
  let confirmResolve = null;
  let peerPubResolve = null;
  // The return-leg coordinates the incoming shares inside its leg-1 frame.
  let returnSid = null;
  let returnPkB64u = null;
  // v2: the admin's own X25519 key, the incoming's X25519 and X-Wing keys, and the device id the bundle is for.
  let adminX25519 = null;
  let incomingX25519 = null;
  let incomingKem = null;
  let incomingDeviceId = null;
  const peerPubPromise = new Promise((res) => { peerPubResolve = res; });

  const relay = {
    async open() {
      const sid = freshSid();
      const { sk, pkB64u } = await freshKeypair();
      adminX25519 = b64urlDecode(pkB64u);
      const url = `${wsProto()}://${RELAY_HOST}/qr-pipe/${encodeURIComponent(sid)}?role=browser`;
      ws = new WebSocket(url);
      ws.addEventListener("message", async (ev) => {
        let m;
        try { m = JSON.parse(ev.data); } catch { return; }
        if (!m || typeof m.kind !== "string") return;
        if (m.kind === "peer-hello") {
          let hello;
          try { hello = splitPairingHelloKey(b64urlDecode(String(m.phonePk || ""))); } catch { return; }
          const mat = await deriveMaterialV2(sk, hello.x25519, hello.kem);
          incomingX25519 = hello.x25519;
          incomingKem = hello.kem;
          kEncEncrypt = mat.kEncEncrypt;
          kEncDecrypt = mat.kEncDecrypt;
          sasResolved = mat.sas;
          if (typeof opts.onSas === "function") opts.onSas(mat.sas);
        } else if (m.kind === "peer-deliver") {
          // The incoming device's ONE allowed leg-1 frame carries, sealed
          // under the SAS-verified key, its device pubkey hex AND the
          // return-leg coordinates ({ devicePubHex, returnSid, returnPkB64u }).
          try {
            const plain = await aeadOpen(kEncDecrypt, m.ciphertext, m.nonce);
            const text = new TextDecoder().decode(plain).trim();
            const obj = JSON.parse(text);
            const pub = String(obj.devicePubHex || "").trim().toLowerCase();
            const deviceId = String(obj.deviceId || "").trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(pub) || !/^[0-9a-f]{32}$/.test(deviceId)) return;
            returnSid = obj.returnSid || null;
            returnPkB64u = obj.returnPkB64u || null;
            incomingDeviceId = deviceId;
            peerPubResolve({ devicePubHex: pub, deviceId });
          } catch { /* tag failure — ignore, host can restart */ }
        } else if (m.kind === "accepted") {
          if (typeof opts.onPeerWaiting === "function") opts.onPeerWaiting();
        }
      });
      return { sid, pkB64u };
    },
    onSas(cb) { if (sasResolved != null) cb(sasResolved); opts.onSas = cb; },
    awaitConfirm() {
      return new Promise((res) => { confirmResolve = res; });
    },
    // The view calls this from its Confirm button click.
    _confirm(ok) { confirmResolve?.(ok); },
    receivePeerPub() { return peerPubPromise; },
    // Seal the bundle on LEG-2 (roles swapped): the admin connects the
    // incoming's return sid as the PHONE (sender) and delivers the bundle.
    // The bundle is hybrid-sealed (X-Wing) to the incoming device's pairing key, then AEAD-sealed
    // under the SAS-verified leg-1 key, so the human-compared code still anchors its authenticity.
    async seal(plaintextBytes) {
      if (!kEncEncrypt || !incomingKem || !incomingDeviceId) throw new Error("relay not ready to seal (no SAS-verified key)");
      if (!returnSid || !returnPkB64u) {
        throw new Error("the other device didn't open a return channel — ask it to reopen the pairing link");
      }
      const inner = sealPairingBundle({
        kemPub: incomingKem,
        adminX25519Pub: adminX25519,
        incomingX25519Pub: incomingX25519,
        deviceIdHex: incomingDeviceId,
        bundle: plaintextBytes,
        issuedAt: Date.now(),
      });
      const { ciphertext, nonce } = await aeadSeal(kEncEncrypt, inner);
      const url = `${wsProto()}://${RELAY_HOST}/qr-pipe/${encodeURIComponent(returnSid)}?role=phone`;
      leg2Ws = new WebSocket(url);
      await new Promise((resolve, reject) => {
        let settled = false;
        const done = (fn, arg) => { if (!settled) { settled = true; fn(arg); } };
        const timer = setTimeout(() => done(reject, new Error("timed out delivering keys to the other device")), 20_000);
        leg2Ws.addEventListener("open", async () => {
          // The DO gates `deliver` behind a phone `hello`; leg-2's own ECDH
          // is unused (the bundle uses the leg-1 key), but the hello must be
          // a syntactically valid phonePk, so mint a throwaway one.
          try {
            const eph = await freshKeypair();
            leg2Ws.send(JSON.stringify({ kind: "hello", phonePk: eph.pkB64u }));
          } catch (e) { clearTimeout(timer); done(reject, e); }
        });
        leg2Ws.addEventListener("message", (ev) => {
          let m;
          try { m = JSON.parse(ev.data); } catch { return; }
          if (!m || typeof m.kind !== "string") return;
          if (m.kind === "ack") {
            leg2Ws.send(JSON.stringify({ kind: "deliver", ciphertext, nonce }));
          } else if (m.kind === "delivered") {
            clearTimeout(timer); done(resolve);
          } else if (m.kind === "peer-missing") {
            clearTimeout(timer); done(reject, new Error("the other device's return channel isn't connected"));
          } else if (m.kind === "error") {
            clearTimeout(timer); done(reject, new Error(`relay: ${m.reason}`));
          } else if (m.kind === "expired") {
            clearTimeout(timer); done(reject, new Error("pairing code expired — ask for a fresh one"));
          }
        });
        leg2Ws.addEventListener("error", () => { clearTimeout(timer); done(reject, new Error("return channel error")); });
      });
    },
    close() {
      try { ws?.close(1000, "done"); } catch { /* ignore */ } ws = null;
      try { leg2Ws?.close(1000, "done"); } catch { /* ignore */ } leg2Ws = null;
    },
  };
  return relay;
}

/**
 * INCOMING relay (the scanned-in device). Connects to the admin's
 * session, mints its own ephemeral key, derives the SAS, sends its device
 * pubkey, and resolves with the sealed bundle the admin returns.
 *
 *   connect({ sid, adminPkB64u, deviceIrkPubHex }): {
 *     sas,                              — show + verify against the admin's
 *     awaitBundle(): Promise<Uint8Array> — the sealed { umkSeed, admit, admitSig }
 *   }
 *   close()
 */
export function makeIncomingRelay(opts = {}) {
  let ws = null;            // leg-1 (phone)
  let returnWs = null;      // leg-2 (browser — bundle receiver)
  let kEncDecrypt = null;   // SAS-verified leg-1 key (used for BOTH legs)
  let bundleResolve = null;
  let bundleReject = null;
  const bundlePromise = new Promise((res, rej) => { bundleResolve = res; bundleReject = rej; });

  return {
    async connect({ sid, adminPkB64u, deviceIrkPubHex, deviceId }) {
      const { sk, pkB64u } = await freshKeypair();
      const myX25519 = b64urlDecode(pkB64u);
      const adminX25519 = b64urlDecode(adminPkB64u);
      if (adminX25519.length !== 32) throw new Error("bad pairing link");
      // A fresh X-Wing key for this pairing only: the account root comes back sealed to it.
      const kemSeed = crypto.getRandomValues(new Uint8Array(32));
      const kemPub = hybridSealKeygen(kemSeed).publicKey;
      const mat = await deriveMaterialV2(sk, adminX25519, kemPub);
      const helloPk = b64urlEncode(new Uint8Array([...myX25519, ...kemPub]));
      const myDeviceId = String(deviceId).toLowerCase();
      kEncDecrypt = mat.kEncDecrypt;

      // Pre-open the RETURN leg (sid_B) as the BROWSER so it is listening
      // before we tell the admin about it — the admin will connect it as
      // phone the moment it reads sid_B from our leg-1 frame. The bundle
      // arrives here as `peer-deliver`, decrypted under the leg-1 key.
      const returnSid = freshSid();
      const returnEph = await freshKeypair();
      returnWs = new WebSocket(`${wsProto()}://${RELAY_HOST}/qr-pipe/${encodeURIComponent(returnSid)}?role=browser`);
      returnWs.addEventListener("message", async (ev) => {
        let m;
        try { m = JSON.parse(ev.data); } catch { return; }
        if (!m || typeof m.kind !== "string") return;
        if (m.kind === "peer-deliver") {
          try {
            const inner = await aeadOpen(kEncDecrypt, m.ciphertext, m.nonce);
            const plain = openPairingBundle({ kemSeed, adminX25519Pub: adminX25519, incomingX25519Pub: myX25519, deviceIdHex: myDeviceId, sealed: inner });
            kemSeed.fill(0);
            bundleResolve(plain);
          } catch (e) { bundleReject(e); }
        } else if (m.kind === "expired") {
          bundleReject(new Error("pairing code expired — ask for a fresh one"));
        } else if (m.kind === "rebind") {
          bundleReject(new Error("return channel collision — reopen the pairing link"));
        }
        // peer-hello on the return leg is the admin's throwaway hello; ignore.
      });
      await new Promise((resolve) => {
        if (returnWs.readyState === WebSocket.OPEN) return resolve();
        returnWs.addEventListener("open", () => resolve(), { once: true });
        returnWs.addEventListener("error", () => resolve(), { once: true });
      });

      const url = `${wsProto()}://${RELAY_HOST}/qr-pipe/${encodeURIComponent(sid)}?role=phone`;
      ws = new WebSocket(url);
      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ kind: "hello", phonePk: helloPk }));
      });
      ws.addEventListener("message", async (ev) => {
        let m;
        try { m = JSON.parse(ev.data); } catch { return; }
        if (!m || typeof m.kind !== "string") return;
        if (m.kind === "ack") {
          // Our ONE allowed leg-1 frame: our DEVICE pubkey + the return-leg
          // coordinates, sealed under the SAS-verified key. (leg-1 is then
          // consumed by the DO; the bundle comes back on the return leg.)
          const payload = new TextEncoder().encode(JSON.stringify({
            devicePubHex: String(deviceIrkPubHex).toLowerCase(),
            deviceId: myDeviceId,
            returnSid,
            returnPkB64u: returnEph.pkB64u,
          }));
          const { ciphertext, nonce } = await aeadSeal(mat.kEncEncrypt, payload);
          ws.send(JSON.stringify({ kind: "deliver", ciphertext, nonce }));
        } else if (m.kind === "peer-missing") {
          bundleReject(new Error("the admin's device isn't connected — ask them to reopen Add device"));
        } else if (m.kind === "expired") {
          bundleReject(new Error("pairing code expired — ask for a fresh one"));
        } else if (m.kind === "error") {
          bundleReject(new Error(`relay: ${m.reason}`));
        }
        // peer-deliver no longer arrives on leg-1 (the bundle is leg-2).
      });
      if (typeof opts.onConnecting === "function") opts.onConnecting();
      return { sas: mat.sas, awaitBundle: () => bundlePromise };
    },
    close() {
      try { ws?.close(1000, "done"); } catch { /* ignore */ } ws = null;
      try { returnWs?.close(1000, "done"); } catch { /* ignore */ } returnWs = null;
    },
  };
}
