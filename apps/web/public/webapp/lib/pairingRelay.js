// The QR relay v1/v2 leg helpers still used by the voi.ci sign-in and the companion dock (X25519 key, the relay sid,
// the AES-GCM leg key and code, apps/com/src/buildRelay.ts v2). Device pairing v2 (makeAdminRelay, makeIncomingRelay,
// the pairing bundle) is deleted: Add a device and Join run over QR pipe v3 and enrolment v3 (lib/qrRelayV3.js,
// lib/enrolJoin.js, pq-suites.md §34). These go when P09 moves those channels to v3.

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

