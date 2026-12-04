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
