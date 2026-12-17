const utf8 = (s: string) => new TextEncoder().encode(s);
const toHex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

export const toBase64Url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const fromBase64Url = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export const randomHex = (bytes = 16) => toHex(crypto.getRandomValues(new Uint8Array(bytes)));
export const randomCode = () => toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

export const sha256Hex = async (s: string) => toHex(await crypto.subtle.digest("SHA-256", utf8(s)));

export async function keyedHash(secret: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", utf8(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", key, utf8(value)));
}

const numberKey = async (secret: string) =>
  crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", utf8(secret)), "AES-GCM", false, ["encrypt", "decrypt"]);

/** Bound to its queue entry, so a sealed number cannot be moved to another. */
export async function sealNumber(secret: string, context: string, number: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(context) }, await numberKey(secret), utf8(number)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return toBase64Url(out);
}

export async function openNumber(secret: string, context: string, sealed: string): Promise<string> {
  const b = fromBase64Url(sealed);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12), additionalData: utf8(context) }, await numberKey(secret), b.slice(12));
  return new TextDecoder().decode(pt);
}
