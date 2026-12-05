// Settings → "Change your account name" (lib/accountRename.js, views/choose-name.js enterChangeAccountName): who sees
// it, the warning before anything else, the typed confirmation, and the paid rename it hands to lib/chooseName.js.
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import {
  OLD_NAME_HOLD_DAYS,
  accountRenameWarning,
  canChangeAccountName,
  changeAccountName,
  renameConfirmMatches,
  renameConfirmText,
} from "../public/webapp/lib/accountRename.js";
import { claimChosenName, nameChoiceRefusalText, resumeNameChoice } from "../public/webapp/lib/chooseName.js";

const ADMIN = { username: "acme", adminRootSeed: new Uint8Array(32).fill(1) };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A .com and device for lib/chooseName.js (as webappChooseName.test.ts), renaming `acme`. */
function harness(over: { rename?: (body: any) => Response } = {}) {
  const m = new Map<string, string>();
  const storage = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
  const bodies: Record<string, any> = {};
  const fetch = vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = new URL(url).pathname;
    bodies[path] = init.body ? JSON.parse(String(init.body)) : null;
    if (path.endsWith("/name-change/quote")) return json(200, { available: true, kind: "name-change", priceUsd: 10, units: 10 });
    if (path.endsWith("/name-change")) return over.rename ? over.rename(bodies[path]) : json(200, { ok: true });
    return json(200, { ok: true });
  });
  const io = {
    storage,
    session: { umk: new Uint8Array(32).fill(1), username: "acme" },
    apex: "https://flagshipserver.com",
    fetch,
    now: () => 1_000,
    randomUUID: () => "11111111-2222-3333-4444-555555555555",
    aidPubHex: "cd".repeat(32),
    irkPubHex: "ab".repeat(32),
    // Stands in for the credential's signed `com.account-rename` command (the only rename `.com` takes).
    signRenameCommand: vi.fn(async (payload: { from: string; to: string }) => ({ v: 1, op: "com.account-rename", payload: { ...payload, opId: "0".repeat(32) } })),
    signAdmin: vi.fn(async () => new Uint8Array(64).fill(7)),
    signIrk: vi.fn(async () => new Uint8Array(64).fill(8)),
    deriveAccountDeviceSeed: vi.fn(async () => new Uint8Array(32).fill(3)),
    persistAccountDeviceSeed: vi.fn(async () => {}),
    deriveAccountDeviceKey: vi.fn(async () => ({ publicKey: new Uint8Array(32).fill(3) })),
    reputProfiles: vi.fn(async () => {}),
    moveLocalAccount: vi.fn(async () => {}),
    mintReadToken: vi.fn(async () => {}),
    buyPack: vi.fn(async () => ({ url: "https://checkout.stripe.com/x" })),
    navigate: vi.fn(),
    consumeShopReturn: vi.fn(() => "stripe"),
    finishShopOrders: vi.fn(async () => ({ added: 10 })),
    takeVouchers: vi.fn(async (n: number) => Array.from({ length: n }, (_, i) => ({ n: `n${i}` }))),
    voucherNullifier: (v: { n: string }) => `nf-${v.n}`,
    dropSpentVouchers: vi.fn(async () => {}),
  };
  return { io, bodies };
}

/** The Settings flow with scripted screens; `seen` is the order they were shown in. */
function screens({ warn = true, choice = { name: "acme-tools", method: "code", code: "FLAG-1" } as any, typed = "acme-tools" } = {}) {
  const seen: string[] = [];
  const ui = {
    warn: vi.fn(async () => (seen.push("warn"), warn)),
    choose: vi.fn(async () => (seen.push("choose"), choice)),
    confirm: vi.fn(async (_t: unknown, name: string) => (seen.push("confirm"), renameConfirmMatches(typed, name))),
  };
  return { ui, seen };
}

describe("who sees Change your account name", () => {
  it("an admin device with the release switch on, never a demo or a device without the admin root", () => {
    expect(canChangeAccountName({ session: ADMIN, enabled: true })).toBe(true);
    expect(canChangeAccountName({ session: ADMIN, enabled: false })).toBe(false);
    expect(canChangeAccountName({ session: ADMIN, enabled: true, demo: true })).toBe(false);
    expect(canChangeAccountName({ session: { username: "acme", umk: new Uint8Array(32) }, enabled: true })).toBe(false);
    expect(canChangeAccountName({ session: null, enabled: true })).toBe(false);
  });

  it("the switch comes from release/version.json", () => {
    const v = JSON.parse(readFileSync(new URL("../../../release/version.json", import.meta.url), "utf8"));
    const info = readFileSync(new URL("../public/webapp/lib/buildInfo.js", import.meta.url), "utf8");
    expect(info).toContain(`export const ACCOUNT_RENAME_ENABLED = ${v.accountRename};`);
  });
});

describe("the warning", () => {
  it("lists what a new name breaks, and how long the old name is held", () => {
    const w = accountRenameWarning("acme");
    expect(w.title).toBe("This can't be undone");
    expect(w.items).toEqual([
      "Visitors and members of your apps can't find the new name. They lose their access until you send each of them a new invite.",
      "Links to your servers, apps and invites under acme stop working.",
      "Your voi.ci page moves to the new name, and its old address stops working.",
      "Draft posts for your voi.ci page must be sent or discarded first.",
      "Servers that unlock themselves will ask your phone once at their next start.",
      "acme stays held for you for 30 days, so nobody else can take it.",
    ]);
    expect(OLD_NAME_HOLD_DAYS).toBe(30);
  });

  it("comes first; cancelling it signs and pays nothing", async () => {
    const { ui, seen } = screens({ warn: false });
    const run = vi.fn();
    expect(await changeAccountName({ current: "acme", deviceId: "d" }, ui, run)).toEqual({ cancelled: true });
    expect(seen).toEqual(["warn"]);
    expect(run).not.toHaveBeenCalled();
  });
});

describe("the typed confirmation", () => {
  it("matches only the new name exactly", () => {
    expect(renameConfirmMatches("acme-tools", "acme-tools")).toBe(true);
    expect(renameConfirmMatches("  acme-tools ", "acme-tools")).toBe(true);
    expect(renameConfirmMatches("acme-tool", "acme-tools")).toBe(false);
    expect(renameConfirmMatches("Acme-tools", "acme-tools")).toBe(false);
    expect(renameConfirmMatches("", "")).toBe(false);
  });

  it("a mismatch keeps the button off: nothing runs", async () => {
    const { ui, seen } = screens({ typed: "acme-tool" });
    const run = vi.fn();
    expect(await changeAccountName({ current: "acme", deviceId: "d" }, ui, run)).toEqual({ cancelled: true });
    expect(seen).toEqual(["warn", "choose", "confirm"]);
    expect(run).not.toHaveBeenCalled();
  });

  it("names the way it pays", () => {
    expect(renameConfirmText({ name: "x", method: "pay" }).button).toBe("Pay $10");
    expect(renameConfirmText({ name: "x", method: "code" }).button).toBe("Use voucher");
    expect(renameConfirmText({ name: "x", method: "grant" }).button).toBe("Change name");
    expect(renameConfirmText({ name: "x", method: "pay" }).prompt).toBe("Type x to confirm.");
  });
});

describe("the rename it starts", () => {
  it("a name the owner set aside: the grant pays, then the device settles under the new name", async () => {
    const grant = { name: "acme-tools", code: "FLAG-G", expiresAt: 5_000, paid: true };
    const { ui, seen } = screens({ choice: { name: "acme-tools", method: "grant" } });
    const h = harness();
    const out = await changeAccountName({ current: "acme", deviceId: "0".repeat(32), oldGrantIds: ["g1"], grant }, ui, (rec) => claimChosenName(rec, h.io));
    expect(seen).toEqual(["warn", "choose", "confirm"]);
    expect(out).toEqual({ ok: true, name: "acme-tools" });
    const body = h.bodies["/api/account/name-change"];
    expect(body.command).toMatchObject({ op: "com.account-rename", payload: { from: "acme", to: "acme-tools" } });
    expect(body.request).toBeUndefined();
    expect(body.nameGrant).toEqual({ code: "FLAG-G", expiresAt: 5_000 });
    expect(h.io.moveLocalAccount).toHaveBeenCalledWith("acme", "acme-tools");
  });

  it("by card: off to the card page, then after the unlock ten vouchers pay and the device settles", async () => {
    const { ui } = screens({ choice: { name: "acme-tools", method: "pay" } });
    const h = harness();
    expect(await changeAccountName({ current: "acme", deviceId: "0".repeat(32) }, ui, (rec) => claimChosenName(rec, h.io))).toEqual({ redirected: true });
    expect(h.io.buyPack).toHaveBeenCalledWith(10);
    expect(await resumeNameChoice(h.io)).toEqual({ ok: true, name: "acme-tools" });
    expect(h.bodies["/api/account/name-change"].vouchers).toHaveLength(10);
    expect(h.io.moveLocalAccount).toHaveBeenCalledWith("acme", "acme-tools");
  });

  it("refused while draft posts wait: the account keeps its name, nothing moves", async () => {
    const { ui } = screens();
    const h = harness({ rename: () => json(409, { code: "voici-drafts-pending" }) });
    const out = await changeAccountName({ current: "acme", deviceId: "0".repeat(32) }, ui, (rec) => claimChosenName(rec, h.io));
    expect(out).toMatchObject({ ok: false, refusal: "Publish or discard the posts waiting for your voi.ci page first. Your account keeps the name acme." });
    expect(h.io.moveLocalAccount).not.toHaveBeenCalled();
  });

  it("from Settings a refusal says why, not 'open this link when you create your account'", () => {
    expect(nameChoiceRefusalText({ code: "cooldown" }, { kept: "acme" })).toBe("You can change your account name once every 30 days. Your account keeps the name acme.");
    expect(nameChoiceRefusalText({ code: "demo" }, { kept: "acme" })).toBe("A demo account can't change its name.");
  });

  it("a failed $20 voucher payment names $20", () => {
    expect(nameChoiceRefusalText({ code: "rename-failed" }, { kept: "acme", paidWith: "vouchers", paidUnits: 20 })).toBe(
      "The name change didn't go through. Your account keeps the name acme, and your $20 stays in your account as vouchers.",
    );
    expect(nameChoiceRefusalText({ code: "rename-failed" }, { kept: "acme", paidWith: "vouchers" })).toContain("your $10 stays");
  });
});

describe("the screens", () => {
  const view = readFileSync(new URL("../public/webapp/views/choose-name.js", import.meta.url), "utf8");
  const html = readFileSync(new URL("../public/webapp/index.html", import.meta.url), "utf8");
  const app = readFileSync(new URL("../public/webapp/app.js", import.meta.url), "utf8");

  it("Settings has the row, hidden until an admin device shows it", () => {
    expect(html).toContain('<button class="fs-row hidden" id="settings-tab-account-name">');
    expect(html).toContain('<span class="fs-row-title">Change your account name</span>');
    expect(app).toContain('$("settings-tab-account-name")?.classList.toggle("hidden", !canChangeAccountName(');
  });

  it("the confirm button starts off and turns on only for the typed name", () => {
    expect(view).toContain("<button class=\"danger\" data-rename-confirm-go disabled>");
    expect(view).toContain("go.disabled = !renameConfirmMatches(input.value, name);");
  });

  it("the warning shows before the name screen, and a retry after a refusal is typed again", () => {
    const flow = view.slice(view.indexOf("export async function enterChangeAccountName"));
    expect(flow).toContain("warn: showAccountRenameWarning");
    expect(flow).toContain("return finishChosenName(start, { confirm });");
    expect(view).toContain("if (again && !again.keep && (!confirm || (await confirm(again)))) {");
  });
});
