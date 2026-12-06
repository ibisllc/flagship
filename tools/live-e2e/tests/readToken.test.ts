import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, expect, it, vi } from "vitest";
import { accountReadHeaders } from "../readToken.js";

afterEach(() => vi.unstubAllGlobals());

it("caches a token only for the account key that requested it", async () => {
  const makeKey = () => {
    const privateKey = new Uint8Array(randomBytes(32));
    return { privateKey, publicKey: ed25519.getPublicKey(privateKey) };
  };
  const first = makeKey();
  const second = makeKey();
  const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
    const request = JSON.parse(String(init.body));
    return Response.json({ token: request.auth.phoneIrkPub, expiresAt: Date.now() + 300_000 });
  });
  vi.stubGlobal("fetch", fetchMock);
  const oldHeader = await accountReadHeaders("example.test", "rotation-test", first);
  expect(await accountReadHeaders("example.test", "rotation-test", first)).toEqual(oldHeader);
  const newHeader = await accountReadHeaders("example.test", "rotation-test", second);
  expect(newHeader).not.toEqual(oldHeader);
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

it("mints with the registered credential minter, once, and falls back to the IRK claim when it fails", async () => {
  const { useCredentialForReads } = await import("../readToken.js");
  const key = new Uint8Array(randomBytes(32));
  const irk = { privateKey: key, publicKey: ed25519.getPublicKey(key) };
  const mint = vi.fn(async () => ({ token: "from-credential", expiresAt: Date.now() + 600_000 }));
  useCredentialForReads("example.test", "credential-test", mint);
  const fetchMock = vi.fn(async () => Response.json({ token: "from-irk", expiresAt: Date.now() + 300_000 }));
  vi.stubGlobal("fetch", fetchMock);
  expect(await accountReadHeaders("example.test", "credential-test", irk)).toEqual({ authorization: "Bearer from-credential" });
  await accountReadHeaders("example.test", "credential-test", irk);
  expect(mint).toHaveBeenCalledTimes(1);
  expect(fetchMock).not.toHaveBeenCalled();
  useCredentialForReads("example.test", "history-less", async () => {
    throw new Error("auth-state-unknown");
  });
  expect(await accountReadHeaders("example.test", "history-less", irk)).toEqual({ authorization: "Bearer from-irk" });
});
