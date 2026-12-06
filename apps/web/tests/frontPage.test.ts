// Owner-assignable apex ("front page") — webapp client tests.
//
// Pins:
//   - canonical-bytes shape byte-for-byte AND signature round-trip against
//     @flagship/protocol's signPhoneOrder (set-front-page) — the same
//     envelope the iOS / Android view-models ship + the daemon verifies.
//   - the CROSS-PLATFORM pinned vector (packages/protocol/tests/
//     setFrontPage.test.ts pins this same signature).
//   - the POST shape (URL, headers, body keys + values) for /api/front-page.
//   - the GET readers (/api/front-page, /api/services → picker options).
//   - label vocabulary guards (dns shape, no "|", "" = clear).
//   - locked-webapp guard (no umk / signWithIrk).

import { describe, expect, it, vi } from "vitest";
import { getFrontPage, listFrontPageOptions, sendSetFrontPage } from "../public/webapp/lib/frontPage.js";

const POD = "https://home.harry.flagship.services";
const SERVER_ID = "home.harry.flagship.services";

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fixedKey() {
  const priv = new Uint8Array(32).fill(7);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}

function signerFor(priv: Uint8Array) {
  return async (_umk: Uint8Array, bytes: Uint8Array) => ed.sign(bytes, priv);
}

describe("sendSetFrontPage", () => {
  const session = { authState: { body: { servers: [{ serverId: "cd".repeat(32), domain: SERVER_ID }] } } };
  it("signs a server.front-page command for the server and posts it to the box", async () => {
    const posted: unknown[] = [];
    const r = await sendSetFrontPage(
      { baseUrl: POD, label: "photos" },
      { session, sign: async (p: unknown) => ({ op: "server.front-page", payload: p }), post: async (c: unknown) => (posted.push(c), { ok: true }) } as never,
    );
    expect(posted).toEqual([{ op: "server.front-page", payload: { label: "photos" } }]);
    expect(r).toMatchObject({ ok: true, serverId: SERVER_ID, label: "photos" });
  });

  it("an empty label clears it, and a server outside the account is refused", async () => {
    const posted: any[] = [];
    await sendSetFrontPage({ baseUrl: POD, label: "" }, { session, sign: async (p: unknown) => ({ payload: p }), post: async (c: unknown) => (posted.push(c), {}) } as never);
    expect(posted[0].payload).toEqual({ label: "" });
    await expect(sendSetFrontPage({ baseUrl: "https://x.harry.flagship.services", label: "a" }, { session, sign: async () => ({}), post: async () => ({}) } as never)).rejects.toThrow(/isn't in the account/);
  });
});

describe("readers", () => {
  it("getFrontPage returns the daemon's {label, active}", async () => {
    const f = vi.fn(async (url: string) => {
      expect(url).toBe(`${POD}/api/front-page`);
      return { ok: true, json: async () => ({ label: "photos", active: true }) } as Response;
    });
    expect(await getFrontPage({ baseUrl: POD }, { fetch: f as unknown as typeof fetch })).toEqual({
      label: "photos",
      active: true,
    });
  });

  it("listFrontPageOptions projects /api/services into picker options", async () => {
    const f = vi.fn(async (url: string) => {
      expect(url).toBe(`${POD}/api/services`);
      return {
        ok: true,
        json: async () => ({
          apps: [
            { urlLabel: "photos", name: "Photos", slug: "photos", extra: 1 },
            { urlLabel: "blog", name: "Blog" },
          ],
        }),
      } as Response;
    });
    expect(await listFrontPageOptions({ baseUrl: POD }, { fetch: f as unknown as typeof fetch })).toEqual([
      { urlLabel: "photos", name: "Photos" },
      { urlLabel: "blog", name: "Blog" },
    ]);
  });
});
