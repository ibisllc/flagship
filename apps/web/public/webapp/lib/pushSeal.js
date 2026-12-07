import { hybridOpen, hybridSealKeygen } from "./voiciCore.js";

const PURPOSE = "flagship/push-seal/v1";
const TOKEN_ID = /^[0-9a-f]{32}$/;
const DEVICE_ID = /^(?:[0-9a-f]{32}|[0-9a-f]{64})$/;
const DB_NAME = "flagship-push-receivers";
const STORE = "keys";
const encoder = new TextEncoder();

async function keyStore(mode, operate) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const store = tx.objectStore(STORE);
      let result;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(tx.error ?? new Error("push key storage transaction aborted"));
      operate(store, (value) => { result = value; });
    });
  } finally {
    db.close();
  }
}

export async function pushKeyForDevice(deviceId) {
  if (!DEVICE_ID.test(deviceId)) throw new Error("push device id is invalid");
  const seed = await keyStore("readwrite", (store, done) => {
    const key = `device:${deviceId}`;
    const read = store.get(key);
    read.onsuccess = () => {
      const existing = read.result;
      if (existing instanceof Uint8Array && existing.length === 32) {
        done(existing);
        return;
      }
      const created = crypto.getRandomValues(new Uint8Array(32));
      store.put(created, key);
      done(created);
    };
  });
  try {
    return hybridSealKeygen(seed).publicKey;
  } finally {
    seed.fill(0);
  }
}

export function rememberPushToken(tokenId, deviceId) {
  if (!TOKEN_ID.test(tokenId) || !DEVICE_ID.test(deviceId)) throw new Error("push registration ids are invalid");
  return keyStore("readwrite", (store) => { store.put(deviceId, `token:${tokenId}`); });
}

export function forgetPushToken(tokenId) {
  if (!TOKEN_ID.test(tokenId)) return Promise.resolve();
  return keyStore("readwrite", (store) => { store.delete(`token:${tokenId}`); });
}

export function openPushPayload(seed, tokenId, sealed) {
  if (!TOKEN_ID.test(tokenId)) throw new Error("push token id is invalid");
  return hybridOpen(seed, PURPOSE, [encoder.encode(tokenId)], sealed).plaintext;
}

export async function openRegisteredPush(wire) {
  if (typeof wire?.tokenId !== "string" || !TOKEN_ID.test(wire.tokenId)
    || typeof wire.sealedPush !== "string" || wire.sealedPush.length > 3584
    || !/^[A-Za-z0-9_-]+$/.test(wire.sealedPush)) return null;
  let seed;
  try {
    seed = await keyStore("readonly", (store, done) => {
      const token = store.get(`token:${wire.tokenId}`);
      token.onsuccess = () => {
        if (typeof token.result !== "string") return;
        const key = store.get(`device:${token.result}`);
        key.onsuccess = () => done(key.result);
      };
    });
    if (!(seed instanceof Uint8Array)) return null;
    const encoded = wire.sealedPush.replace(/-/g, "+").replace(/_/g, "/");
    const sealed = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    const plaintext = openPushPayload(seed, wire.tokenId, sealed);
    const fields = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
    if (!fields || typeof fields !== "object" || Array.isArray(fields)) return null;
    return fields;
  } catch {
    return null;
  } finally {
    seed?.fill(0);
  }
}
