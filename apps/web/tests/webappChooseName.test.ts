// "Choose your own account name" at sign-up (lib/chooseName.js): the rename after the account opened under the
// suggested name, its payment, what the device signs again afterwards, the resume after a reload, and the owner's
// name-grant links.
import { describe, expect, it, vi } from "vitest";
import {
  NAME_CHOICE_KEY,
  claimChosenName,
  loadNameChoice,
  localNameProblem,
  nameChoicePendingFor,
  nameChoiceRefusalText,
  parseNameGrantLink,
  resumeNameChoice,
  saveNameChoice,
  stripAddressPrefix,
  dibsPageUrl,
  canProveHold,
  dibsRefusalText,
  heldDomain,
  heldMailto,
  heldStatusText,
  heldWhyText,
  precheckName,
  carryOf,
  carriedOrders,
  renamedDirectName,
  renamedServerName,
  renameOnCom,
} from "../public/webapp/lib/chooseName.js";
import { boxScopeSha256 } from "../public/webapp/lib/servingAuthority.js";
import { boxNameList, nameListSha256 } from "@flagship/protocol";
import nameChangeVectors from "../../../packages/protocol/test-vectors/name-change/vectors.json";

function memStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), m };
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const IRK = "ab".repeat(32);

/** A fake .com and device: answers by path, records the order of calls. */
function harness(over: { quote?: unknown; rename?: (body: any) => Response; lookup?: unknown; vouchers?: number } = {}) {
  const storage = memStorage();
  const calls: string[] = [];
  const bodies: Record<string, any> = {};
  const fetch = vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = new URL(url).pathname;
    calls.push(`${init.method ?? "GET"} ${path}`);
    const body = init.body ? JSON.parse(String(init.body)) : null;
    bodies[path] = body;
    if (path.endsWith("/name-change/quote")) return json(200, over.quote ?? { available: true, kind: "name-change", priceUsd: 10, units: 10 });
    if (path.endsWith("/name-change")) return over.rename ? over.rename(body) : json(200, { ok: true, newUsername: body.command.payload.to });
    if (path.startsWith("/api/username/")) return over.lookup === undefined ? json(404, {}) : json(200, over.lookup);
    return json(200, { ok: true });
  });
  const events: string[] = [];
  const io = {
    storage,
    session: { umk: new Uint8Array(32).fill(1), username: "fresh-poppy" },
    apex: "https://flagshipserver.com",
    fetch,
    now: () => 1_000,
    randomUUID: () => "11111111-2222-3333-4444-555555555555",
    aidPubHex: "cd".repeat(32),
    irkPubHex: IRK,
    // Stands in for the credential's signed `com.account-rename` command (the only rename `.com` takes).
    signRenameCommand: vi.fn(async (payload: { from: string; to: string }) => ({ v: 1, op: "com.account-rename", payload: { ...payload, opId: "0".repeat(32) } })),
    signAdmin: vi.fn(async () => new Uint8Array(64).fill(7)),
    signIrk: vi.fn(async () => new Uint8Array(64).fill(8)),
    deriveAccountDeviceSeed: vi.fn(async (_u: Uint8Array, name: string) => new Uint8Array(32).fill(name === "fresh-poppy" ? 3 : 4)),
    persistAccountDeviceSeed: vi.fn(async (_u: Uint8Array, name: string, _d: string, seed: Uint8Array) => {
      events.push(`keep-key ${name} ${seed[0]}`);
    }),
    deriveAccountDeviceKey: vi.fn(async () => ({ publicKey: new Uint8Array(32).fill(3) })),
    reputProfiles: vi.fn(async ({ newName }: { newName: string }) => void events.push(`profiles ${newName}`)),
    moveLocalAccount: vi.fn(async (o: string, n: string) => void events.push(`move ${o}->${n}`)),
    mintReadToken: vi.fn(async (n: string) => void events.push(`token ${n}`)),
    buyPack: vi.fn(async () => ({ url: "https://checkout.stripe.com/x" })),
    navigate: vi.fn(),
    consumeShopReturn: vi.fn(() => "stripe"),
    finishShopOrders: vi.fn(async () => ({ added: over.vouchers ?? 10 })),
    takeVouchers: vi.fn(async (n: number) => Array.from({ length: Math.min(n, over.vouchers ?? 10) }, (_, i) => ({ k: "k", p: "p", n: `n${i}`, s: "s" }))),
    voucherNullifier: (v: { n: string }) => `nf-${v.n}`,
    dropSpentVouchers: vi.fn(async () => {}),
  };
  return { io, calls, bodies, events, storage };
}

const base = { suggested: "fresh-poppy", wanted: "acme-tools", stage: "quote", deviceId: "0".repeat(32), oldGrantId: "old-grant" };

describe("the local check", () => {
  it("uses the sign-up name rules", () => {
    expect(localNameProblem("acme-tools")).toBeNull();
    expect(localNameProblem("ab")).toBe("At least 3 characters");
    expect(localNameProblem("-acme")).toBe("No hyphen at the start or end, or two in a row");
    expect(localNameProblem("Acme!")).toBe("Letters, numbers and hyphens only");
  });
});

describe("the renaming device re-signs the other devices' grants", () => {
  it("each live grant of another device, under the new name, with the key and scopes it had", async () => {
    const h = harness();
    const listed = [
      { grantId: "own", deviceId: "0".repeat(32), devicePubHex: "03".repeat(32), scopes: ["browse"], issuedAt: 1, expiresAt: 9e12 },
      { grantId: "phone", deviceId: "1".repeat(32), devicePubHex: "05".repeat(32), scopes: ["browse", "admin"], issuedAt: 1, expiresAt: 9e12 },
      { grantId: "tablet", deviceId: "2".repeat(32), devicePubHex: "06".repeat(32), scopes: ["browse", "view-directory"], issuedAt: 2, expiresAt: 3 },
      { grantId: "after", deviceId: "3".repeat(32), devicePubHex: "07".repeat(32), scopes: ["browse"], issuedAt: 5_000, expiresAt: 9e12 },
    ];
    const io = { ...h.io, listDeviceGrants: vi.fn(async () => listed), resignServerOrder: vi.fn(async () => {}) };
    const out = await claimChosenName({ ...base, method: "code", code: "FLAG-AAAAA-BBBBB" }, io);
    expect(out).toEqual({ ok: true, name: "acme-tools" });
    expect(io.listDeviceGrants).toHaveBeenCalledWith("acme-tools");
    expect(io.resignServerOrder).toHaveBeenCalledWith("fresh-poppy", "acme-tools");
    expect(h.calls.slice(4)).toEqual([
      "POST /api/users/acme-tools/device-grants",
      "POST /api/users/acme-tools/device-grants/revoke",
      "POST /api/users/acme-tools/device-grants",
    ]);
    // The admin device's grant is signed with the admin root; the member one with the account key, after its old
    // grant is revoked (one live grant per device).
    expect(h.io.signAdmin).toHaveBeenCalledTimes(2);
    expect(h.bodies["/api/users/acme-tools/device-grants"].grant).toMatchObject({
      username: "acme-tools",
      deviceId: "2".repeat(32),
      devicePubKey: "06".repeat(32),
      scopes: ["browse", "view-directory"],
      expiresAt: 1_000 + 24 * 3_600_000,
    });
    expect(h.bodies["/api/users/acme-tools/device-grants/revoke"].request).toMatchObject({ grantId: "tablet", reason: "replaced" });
  });
});

describe("what the rename drops, signed again under the new name", () => {
  it("renames a server the way the box does (shared vectors)", () => {
    for (const v of nameChangeVectors.renamedDomains) expect(renamedServerName(v.serverDomain, v.oldUsername, v.newUsername, nameChangeVectors.apex)).toBe(v.expected);
    expect(renamedServerName("home.other.flagship.services", "fresh-poppy", "acme-tools")).toBeNull();
    expect(renamedDirectName("notes--fresh-poppy.fshp.app", "fresh-poppy", "acme-tools")).toBe("notes--acme-tools.fshp.app");
    expect(renamedDirectName("notes--other.fshp.app", "fresh-poppy", "acme-tools")).toBeNull();
  });

  it("the scope hash matches the box's name list", () => {
    const want = nameListSha256(boxNameList("home", "acme-tools", "flagship.services"));
    expect(boxScopeSha256("home.acme-tools.flagship.services", "acme-tools")).toBe(want);
    expect(() => boxScopeSha256("home.other.flagship.services", "acme-tools")).toThrow();
  });

  it("reads the setting and direct orders before the rename, then signs each again for the new names", async () => {
    const h = harness();
    const carried = carryOf({
      serving: [
        { serverDomain: "home.fresh-poppy.flagship.services", policy: { record: { account: "fresh-poppy", box: "aa".repeat(32), regGen: 2, policyGen: 3, grace: "7d", onLapse: "lock-server" } } },
        { serverDomain: "cabin.fresh-poppy.flagship.services", policy: null },
      ],
      direct: {
        apex: "fshp.app",
        servers: [
          { serverDomain: "home.fresh-poppy.flagship.services", on: true, addresses: ["203.0.113.5"], prefixes: [], port: 443 },
          { serverDomain: "cabin.fresh-poppy.flagship.services", on: false, addresses: [], prefixes: [], port: 443 },
        ],
        names: [
          { name: "notes--fresh-poppy.fshp.app", kind: "derived", serverDomain: "home.fresh-poppy.flagship.services", enabled: true, addresses: [], caa: "pin" },
          { name: "old--fresh-poppy.fshp.app", kind: "derived", serverDomain: "home.fresh-poppy.flagship.services", enabled: false, addresses: [], caa: "pin" },
        ],
      },
    });
    const order: string[] = [];
    const io = {
      ...h.io,
      readCarry: vi.fn(async (old: string) => {
        order.push(`read ${old}`);
        return carried;
      }),
      reissueServingPolicy: vi.fn(async () => void order.push("policy")),
      reorderDirectAccess: vi.fn(async () => void order.push("access")),
      reorderDirectName: vi.fn(async () => void order.push("name")),
    };
    h.io.fetch.mockImplementationOnce(async (url: string) => {
      order.push("quote");
      return json(200, { available: true, kind: "name-change", priceUsd: 10, units: 10 });
    });
    expect(await claimChosenName({ ...base, method: "code", code: "FLAG-AAAAA-BBBBB" }, io)).toEqual({ ok: true, name: "acme-tools" });
    expect(order).toEqual(["quote", "read fresh-poppy", "policy", "access", "name"]);
    expect(io.reissueServingPolicy).toHaveBeenCalledWith(
      { serverDomain: "home.acme-tools.flagship.services", view: { boxPub: "aa".repeat(32), regGen: 2, policyGen: 3 }, grace: "7d", onLapse: "lock-server" },
      "acme-tools",
    );
    expect(io.reorderDirectAccess).toHaveBeenCalledWith(
      { serverDomain: "home.acme-tools.flagship.services", enabled: true, addresses: ["203.0.113.5"], prefixes: [], port: 443, issuedAt: 1_000 },
      "acme-tools",
    );
    expect(io.reorderDirectName).toHaveBeenCalledWith(
      { name: "notes--acme-tools.fshp.app", serverDomain: "home.acme-tools.flagship.services", enabled: true, addresses: [], caa: "pin", issuedAt: 1_000 },
      "acme-tools",
      "fshp.app",
    );
  });

  it("a resume after a crash still has what was read before the rename", () => {
    const c = carriedOrders({ policies: [], direct: { apex: null, servers: [], names: [] } }, { oldName: "a-b", newName: "c-d", now: 1 });
    expect(c).toEqual({ policies: [], access: [], names: [] });
  });
});

describe("renameOnCom", () => {
  it("sends only the signed command; without a command signer it refuses with unsupported-version and sends nothing", async () => {
    const h = harness();
    expect(await renameOnCom({ oldName: "fresh-poppy", newName: "acme-tools", payment: { voucherCode: "C" } }, h.io)).toMatchObject({ ok: true });
    const body = h.bodies["/api/account/name-change"];
    expect(Object.keys(body).sort()).toEqual(["command", "voucherCode"]);
    expect(h.io.signAdmin).not.toHaveBeenCalled();
    const { signRenameCommand: _s, ...legacy } = h.io;
    h.calls.length = 0;
    expect(await renameOnCom({ oldName: "fresh-poppy", newName: "acme-tools", payment: { voucherCode: "C" } }, legacy)).toEqual({
      ok: false,
      status: 400,
      body: { error: "unsupported-version", code: "unsupported-version" },
    });
    expect(h.calls).toEqual([]);
  });
});

describe("claimChosenName", () => {
  it("with a code: quote, rename, then the grant swap before the profiles, then the local move and a token", async () => {
    const h = harness();
    const out = await claimChosenName({ ...base, method: "code", code: "FLAG-AAAAA-BBBBB" }, h.io);
    expect(out).toEqual({ ok: true, name: "acme-tools" });
    expect(h.calls).toEqual([
      "POST /api/account/name-change/quote",
      "POST /api/account/name-change",
      "POST /api/users/acme-tools/device-grants",
      "POST /api/users/acme-tools/device-grants/revoke",
    ]);
    expect(h.bodies["/api/account/name-change"]).toMatchObject({
      command: { op: "com.account-rename", payload: { from: "fresh-poppy", to: "acme-tools" } },
      voucherCode: "FLAG-AAAAA-BBBBB",
    });
    expect(h.bodies["/api/users/acme-tools/device-grants"].grant).toMatchObject({ username: "acme-tools", deviceId: "0".repeat(32), devicePubKey: "03".repeat(32) });
    expect(h.bodies["/api/users/acme-tools/device-grants/revoke"].request).toMatchObject({ grantId: "old-grant", reason: "replaced" });
    // The key .com registered (from the old name) is kept under the new one.
    expect(h.events).toEqual(["keep-key acme-tools 3", "profiles acme-tools", "move fresh-poppy->acme-tools", "token acme-tools"]);
    expect(loadNameChoice(h.storage)).toBeNull();
  });

  it("never keeps the code in storage", async () => {
    const h = harness({ rename: () => new Promise(() => {}) as never });
    void claimChosenName({ ...base, method: "code", code: "FLAG-SECRET" }, h.io);
    await new Promise((r) => setTimeout(r, 0));
    expect(h.storage.getItem(NAME_CHOICE_KEY)).not.toContain("FLAG-SECRET");
  });

  it("a taken name or a dibs-held one is refused before paying, and can be fixed on the screen", async () => {
    const taken = harness({ quote: { available: false, code: "taken" } });
    expect(await claimChosenName({ ...base, method: "pay" }, taken.io)).toMatchObject({ ok: false, fixable: true, refusal: "Taken or too similar to an existing name" });
    expect(taken.io.buyPack).not.toHaveBeenCalled();
    const held = harness({ quote: { available: false, code: "dibs-held", heldUntil: Date.UTC(2027, 4, 5) } });
    const r = await claimChosenName({ ...base, wanted: "acme", method: "pay" }, held.io);
    expect(r.refusal).toMatch(/^Held for the owner of acme\.com until .*2027\.$/);
  });

  it("a bad or used code says so and keeps the suggested name", async () => {
    const bad = harness({ rename: () => json(402, { code: "code-invalid" }) });
    expect(await claimChosenName({ ...base, method: "code", code: "X" }, bad.io)).toMatchObject({
      ok: false,
      fixable: true,
      refusal: "That voucher code isn't valid for an account name.",
    });
    expect(bad.io.moveLocalAccount).not.toHaveBeenCalled();
    const used = harness({ rename: () => json(402, { code: "code-used" }) });
    expect((await claimChosenName({ ...base, method: "code", code: "X" }, used.io)).refusal).toBe("That voucher code was already used.");
  });

  it("a rename .com refuses after paying leaves the suggested name and says the payment is kept", async () => {
    const h = harness({ rename: () => json(409, { code: "rename-failed" }) });
    h.storage.setItem(NAME_CHOICE_KEY, JSON.stringify({ ...base, method: "pay", stage: "paying" }));
    const out = await claimChosenName({ ...base, method: "pay", stage: "paying" }, h.io);
    expect(out.refusal).toBe("The name change didn't go through. Your account keeps the name fresh-poppy, and your $10 stays in your account as vouchers.");
    expect(h.io.dropSpentVouchers).not.toHaveBeenCalled();
    expect(h.io.moveLocalAccount).not.toHaveBeenCalled();
    expect(loadNameChoice(h.storage)).toBeNull();
  });

  it("Pay $10: off to the card page, then after the unlock ten vouchers pay and are dropped from the wallet", async () => {
    const h = harness();
    expect(await claimChosenName({ ...base, method: "pay" }, h.io)).toEqual({ redirected: true });
    expect(h.io.buyPack).toHaveBeenCalledWith(10);
    expect(h.io.navigate).toHaveBeenCalledWith("https://checkout.stripe.com/x");
    expect(loadNameChoice(h.storage)).toMatchObject({ stage: "paying" });
    const back = await resumeNameChoice(h.io);
    expect(back).toEqual({ ok: true, name: "acme-tools" });
    expect(h.bodies["/api/account/name-change"].vouchers).toHaveLength(10);
    expect(h.io.dropSpentVouchers).toHaveBeenCalledWith(Array.from({ length: 10 }, (_, i) => `nf-n${i}`));
  });

  it("a cancelled payment keeps the suggested name", async () => {
    const h = harness();
    h.io.consumeShopReturn = vi.fn(() => "cancel");
    saveNameChoice({ ...base, method: "pay", stage: "paying" }, h.storage);
    expect(await resumeNameChoice(h.io)).toMatchObject({ ok: false, refusal: "Payment cancelled. Your account keeps the name fresh-poppy." });
    expect(loadNameChoice(h.storage)).toBeNull();
  });

  it("a payment that can't start keeps the suggested name", async () => {
    const h = harness();
    h.io.buyPack = vi.fn(async () => {
      throw new Error("rail-off");
    });
    expect(await claimChosenName({ ...base, method: "pay" }, h.io)).toMatchObject({
      refusal: "The payment didn't go through. Your account keeps the name fresh-poppy.",
    });
  });
});

describe("after a reload or a crash", () => {
  it("settles a rename .com already made (the new name holds this account's key)", async () => {
    const h = harness({ lookup: { irkPub: IRK } });
    saveNameChoice({ ...base, method: "code", stage: "settling" }, h.storage);
    expect(await resumeNameChoice(h.io)).toEqual({ ok: true, name: "acme-tools" });
    expect(h.events).toContain("move fresh-poppy->acme-tools");
  });

  it("drops a rename that never happened: the account keeps its suggested name", async () => {
    const h = harness();
    saveNameChoice({ ...base, method: "code", stage: "renaming" }, h.storage);
    expect(await resumeNameChoice(h.io)).toBeNull();
    expect(loadNameChoice(h.storage)).toBeNull();
    expect(h.io.moveLocalAccount).not.toHaveBeenCalled();
  });

  it("while pending, nothing may bind keys to either name, and the account-gone screen stays away", () => {
    const s = memStorage();
    saveNameChoice({ ...base, method: "code" }, s);
    expect(nameChoicePendingFor("fresh-poppy", s)).toBe(true);
    expect(nameChoicePendingFor("acme-tools", s)).toBe(true);
    expect(nameChoicePendingFor("someone-else", s)).toBe(false);
  });
});

describe("a name the owner set aside", () => {
  it("reads the link's fragment", () => {
    expect(parseNameGrantLink("https://flagshipserver.com/app/choose-name#n=acme&g=FLAG-AAAAA&e=99&f=1")).toEqual({
      name: "acme", code: "FLAG-AAAAA", expiresAt: 99, paid: true,
    });
    expect(parseNameGrantLink("https://flagshipserver.com/app/choose-name#n=acme&g=FLAG-AAAAA&e=99")?.paid).toBe(false);
    expect(parseNameGrantLink("https://flagshipserver.com/app/choose-name#n=a--b&g=X&e=1")).toBeNull();
    expect(parseNameGrantLink("https://flagshipserver.com/app/other#n=acme&g=X&e=1")).toBeNull();
  });

  it("a free grant pays: the rename carries it and no code or vouchers", async () => {
    const h = harness();
    const grant = { name: "acme-tools", code: "FLAG-G", expiresAt: 5_000, paid: true };
    expect(await claimChosenName({ ...base, method: "grant", grant }, h.io)).toMatchObject({ ok: true });
    expect(h.bodies["/api/account/name-change/quote"].nameGrant).toEqual({ code: "FLAG-G", expiresAt: 5_000 });
    const body = h.bodies["/api/account/name-change"];
    expect(body.nameGrant).toEqual({ code: "FLAG-G", expiresAt: 5_000 });
    expect(body.voucherCode).toBeUndefined();
    expect(body.vouchers).toBeUndefined();
    expect(h.io.buyPack).not.toHaveBeenCalled();
  });

  it("is sent only for its own name", async () => {
    const h = harness();
    const grant = { name: "acme", code: "FLAG-G", expiresAt: 5_000, paid: false };
    await claimChosenName({ ...base, method: "code", code: "C", grant }, h.io);
    expect(h.bodies["/api/account/name-change"].nameGrant).toBeUndefined();
  });

  it("says so when the link expired, and points an existing account at the sign-up", async () => {
    const h = harness({ quote: { available: false, code: "grant-expired" } });
    expect((await claimChosenName({ ...base, method: "grant", grant: { name: "acme-tools", code: "G", expiresAt: 1, paid: true } }, h.io)).refusal).toBe(
      "This link has expired. Ask for a new one.",
    );
    expect(nameChoiceRefusalText({ code: "rename-unavailable" }, { kept: "x", existing: true })).toBe("Open this link when you create your account.");
    expect(nameChoiceRefusalText({ code: "grant-used" })).toBe("This link doesn't work any more. Ask for a new one.");
  });
});

describe("the voi.ci/ prefix", () => {
  it("keeps only the name from a pasted address", () => {
    expect(stripAddressPrefix("voi.ci/john")).toBe("john");
    expect(stripAddressPrefix("https://voi.ci/john")).toBe("john");
    expect(stripAddressPrefix("  HTTP://Voi.Ci/john")).toBe("john");
    expect(stripAddressPrefix("john")).toBe("john");
    expect(stripAddressPrefix("https://example.com/john")).toBe("https://example.com/john");
    expect(stripAddressPrefix("voici")).toBe("voici");
  });

  it("shows voi.ci/ before the suggested name and inside the choose field, outside the value", async () => {
    const fs = await import("node:fs");
    const modal = fs.readFileSync(new URL("../public/webapp/lib/modal.js", import.meta.url), "utf8");
    expect(modal).toContain('<span class="address-prefix" aria-hidden="true">${ADDRESS_PREFIX}</span><span class="visually-hidden" data-suggest-address></span><span class="modal-suggest-name" aria-hidden="true" data-suggest-name></span>');
    expect(modal).not.toContain("You can change your username later.");
    expect(modal.indexOf('class="linklike modal-suggest-regen" data-suggest-regen')).toBeLessThan(modal.indexOf("data-suggest-own>"));
    expect(modal).toContain('tr("Your page address, if you turn it on.")');
    const view = fs.readFileSync(new URL("../public/webapp/views/choose-name.js", import.meta.url), "utf8");
    expect(view).toMatch(/<span class="input-prefix" aria-hidden="true">\$\{ADDRESS_PREFIX\}<\/span>\s*<input id="choose-name-input"/);
  });
});

describe("the held-name precheck", () => {
  const io = (answer: (body: any) => Response | Promise<Response>) => {
    const sent: any[] = [];
    return {
      sent,
      io: {
        apex: "https://flagshipserver.com",
        fetch: vi.fn(async (url: string, init: RequestInit = {}) => {
          expect(new URL(url).pathname).toBe("/api/account/name-change/quote");
          const body = JSON.parse(String(init.body));
          sent.push(body);
          return answer(body);
        }),
      },
    };
  };
  const HELD_UNTIL = Date.UTC(2027, 9, 15);

  it("asks without a username, and reads a hold on the de-hyphenated domain", async () => {
    const h = io(() => json(200, { available: false, code: "dibs-held", heldUntil: HELD_UNTIL, domain: "cloudflare.com" }));
    const r = await precheckName("clou-dflare", h.io);
    expect(h.sent).toEqual([{ newUsername: "clou-dflare" }]);
    expect(r.state).toBe("held");
    expect(heldStatusText("clou-dflare", r.body)).toMatch(/^Held for the owner of cloudflare\.com until .*2027\.$/);
  });

  it("a failed lookup is its own line, without Why?", async () => {
    const h = io(() => json(200, { available: false, code: "dibs-held", heldUntil: HELD_UNTIL, domain: "acme.com", checked: false }));
    const r = await precheckName("acme", h.io);
    expect(r.state).toBe("held");
    expect(heldStatusText("acme", r.body)).toBe("Couldn't check acme.com just now. Try again in a minute.");
  });

  it("an open name, a taken one, and a .com that can't answer (old shape, offline)", async () => {
    expect((await precheckName("acme-tools", io(() => json(200, { available: true, kind: "name-change", priceUsd: 10 })).io)).state).toBe("open");
    expect((await precheckName("rapid-bison", io(() => json(200, { available: false, code: "taken" })).io)).state).toBe("refused");
    expect((await precheckName("acme", io(() => json(400, { error: "username and newUsername are required" })).io)).state).toBe("unknown");
    expect((await precheckName("acme", io(() => Promise.reject(new TypeError("offline"))).io)).state).toBe("unknown");
  });

  it("sends a name grant only for its own name, which lifts the hold", async () => {
    const grant = { name: "acme", code: "FLAG-G", expiresAt: 5_000 };
    const h = io((b) => json(200, b.nameGrant ? { available: true, kind: "name-change", priceUsd: 10 } : { available: false, code: "dibs-held", heldUntil: HELD_UNTIL }));
    expect((await precheckName("acme", h.io, grant)).state).toBe("open");
    expect((await precheckName("acmy", h.io, grant)).state).toBe("held");
    expect(h.sent).toEqual([{ newUsername: "acme", nameGrant: { code: "FLAG-G", expiresAt: 5_000 } }, { newUsername: "acmy" }]);
  });

  it("falls back to <name>.com, and copes with no end date", () => {
    expect(heldDomain("acme", {})).toBe("acme.com");
    expect(heldStatusText("acme", { code: "dibs-held" })).toBe("Held for the owner of acme.com.");
    expect(heldWhyText("acme", {}).rule).toMatch(/^For a limited time,/);
    expect(heldWhyText("acme", { heldUntil: HELD_UNTIL, domain: "acme.com" })).toMatchObject({
      title: "Why is acme held?",
      rule: expect.stringMatching(/^Until .*2027, a Flagship name that matches a registered \.com/),
      yours: expect.stringContaining("If acme.com is yours"),
    });
  });

  it("the refusal at Pay names the server's domain; dibs-used reads as taken", () => {
    expect(nameChoiceRefusalText({ code: "dibs-held", heldUntil: HELD_UNTIL, domain: "cloudflare.com" }, { wanted: "clou-dflare" })).toMatch(/cloudflare\.com/);
    expect(nameChoiceRefusalText({ code: "dibs-used" }, { wanted: "acme" })).toBe("Taken or too similar to an existing name");
  });

  it("Email us and How .com dibs works", () => {
    const m = new URL(heldMailto("acme"));
    expect(m.protocol).toBe("mailto:");
    expect(m.pathname).toBe("support@flagshipserver.com");
    expect(m.searchParams.get("subject")).toBe("Account name: acme");
    expect(m.searchParams.get("body")).toBe("Name I want: acme\nWhy:\n");
    expect(dibsPageUrl("en")).toBe("https://flagshipserver.com/dibs");
    expect(dibsPageUrl("pt-BR")).toBe("https://flagshipserver.com/pt-br/dibs");
    expect(dibsPageUrl("zh-Hans")).toBe("https://flagshipserver.com/zh-hans/dibs");
  });
});

describe("a held name proved at sign-up (.com dibs)", () => {
  const dibsQuote = { available: true, kind: "dibs-claim", priceUsd: 20, units: 20 };

  it("offers the proof only for a hold by the name's own .com that .com could check", () => {
    expect(canProveHold("acme", { code: "dibs-held", domain: "acme.com" })).toBe(true);
    expect(canProveHold("acme", { code: "dibs-held" })).toBe(true);
    // Held by the de-hyphenated .com: a dibs claim is for the name as typed, so only a name grant lifts it.
    expect(canProveHold("clou-dflare", { code: "dibs-held", domain: "cloudflare.com" })).toBe(false);
    expect(canProveHold("acme", { code: "dibs-held", domain: "acme.com", checked: false })).toBe(false);
    expect(canProveHold("", { code: "dibs-held" })).toBe(false);
  });

  it("a proof .com can't find yet, or one another account made first, reads as the app's own sentence", () => {
    expect(dibsRefusalText({ code: "no-proof" }, "acme")).toBe("We couldn't find the code yet. DNS changes can take a few minutes, then tap Check now again.");
    expect(dibsRefusalText({ code: "proven-elsewhere" }, "acme")).toBe("Another account has already proven it owns acme.com.");
    expect(dibsRefusalText({ code: "lookup-failed" }, "acme")).toBe("Couldn't check acme.com just now. Try again in a minute.");
    expect(dibsRefusalText(new Error("network"), "acme")).toBeNull();
  });

  it("proved, a dibs voucher code pays the $20 claim and the account takes the name", async () => {
    const h = harness({ quote: dibsQuote });
    const out = await claimChosenName({ ...base, wanted: "acme", method: "code", code: "DIBS-CODE" }, h.io);
    expect(out).toEqual({ ok: true, name: "acme" });
    expect(h.bodies["/api/account/name-change"]).toMatchObject({ voucherCode: "DIBS-CODE", command: { payload: { from: "fresh-poppy", to: "acme" } } });
    expect(h.io.buyPack).not.toHaveBeenCalled();
  });

  it("proved, Pay $20 buys two ten-voucher packs (one after the other lands) and twenty vouchers pay", async () => {
    let wallet = 10;
    const h = harness({ quote: dibsQuote });
    h.io.takeVouchers = vi.fn(async (n: number) => Array.from({ length: Math.min(n, wallet) }, (_, i) => ({ k: "k", p: "p", n: `n${i}`, s: "s" })));
    expect(await claimChosenName({ ...base, wanted: "acme", method: "pay" }, h.io)).toEqual({ redirected: true });
    expect(loadNameChoice(h.storage)).toMatchObject({ stage: "paying", units: 20, packs: 1 });
    // Back from the first pack: ten vouchers are not enough, so the second pack.
    expect(await resumeNameChoice(h.io)).toEqual({ redirected: true });
    expect(h.io.buyPack).toHaveBeenCalledTimes(2);
    expect(h.io.buyPack).toHaveBeenLastCalledWith(10);
    expect(loadNameChoice(h.storage)).toMatchObject({ stage: "paying", packs: 2 });
    wallet = 20;
    expect(await resumeNameChoice(h.io)).toEqual({ ok: true, name: "acme" });
    expect(h.bodies["/api/account/name-change"].vouchers).toHaveLength(20);
    expect(h.io.dropSpentVouchers).toHaveBeenCalledWith(Array.from({ length: 20 }, (_, i) => `nf-n${i}`));
  });

  it("without the proof the hold stays: refused before paying, fixable on the screen", async () => {
    const h = harness({ quote: { available: false, code: "dibs-held", heldUntil: 5, domain: "acme.com" } });
    const out = await claimChosenName({ ...base, wanted: "acme", method: "pay" }, h.io);
    expect(out).toMatchObject({ ok: false, code: "dibs-held", fixable: true });
    expect(h.io.buyPack).not.toHaveBeenCalled();
  });

  it("the owner's name grant lifts the hold on its own name and pays, with no proof", async () => {
    const h = harness({ quote: { available: true, kind: "name-change", priceUsd: 0, paid: true } });
    const grant = { name: "acme", code: "g".repeat(20), expiresAt: 9e15, paid: true };
    const out = await claimChosenName({ ...base, wanted: "acme", method: "grant", grant }, h.io);
    expect(out).toEqual({ ok: true, name: "acme" });
    expect(h.bodies["/api/account/name-change/quote"].nameGrant).toEqual({ code: grant.code, expiresAt: grant.expiresAt });
    expect(h.bodies["/api/account/name-change"].nameGrant).toEqual({ code: grant.code, expiresAt: grant.expiresAt });
    expect(h.io.buyPack).not.toHaveBeenCalled();
  });
});
