// "Remove app" on the app page: the owner's signed uninstall
// (flagship/uninstall-service/v1) to the box the page reads, the same order
// iOS's Remove service sends, and it removes the app's only copy too.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
// @ts-expect-error — plain-JS webapp module, no types
import { ScreensError } from "../public/webapp/lib/api.js";

const load = () =>
  import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", "lib", "appPlacement.js")).href);
const VIEW = readFileSync(resolve(__dirname, "..", "public", "webapp", "views", "service-detail.js"), "utf8");
const VECTORS = JSON.parse(
  readFileSync(resolve(__dirname, "..", "..", "..", "test-vectors", "canonical-bytes.json"), "utf8"),
);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

describe("Remove app — the uninstall command", () => {
  it("sends app.uninstall for the app to the page's server", async () => {
    const { removeAppFromServer } = await load();
    const posted: unknown[] = [];
    const session = { authState: { body: { servers: [{ serverId: "ab".repeat(32), domain: "a.b.flagship.services" }] } } };
    await removeAppFromServer({
      serverFqdn: "a.b.flagship.services",
      serviceId: "harry--notes-app",
      deps: { session, sign: async (payload: unknown) => ({ op: "app.uninstall", payload }), post: async (c: unknown) => (posted.push(c), { ok: true }) },
    });
    expect(posted).toEqual([{ op: "app.uninstall", payload: { ref: "harry--notes-app" } }]);
  });

  it("refuses an app it can't name", async () => {
    const { removeAppFromServer } = await load();
    await expect(removeAppFromServer({ serverFqdn: "a.b.flagship.services", serviceId: "nodash" })).rejects.toThrow(/which app/);
  });

  it("says what goes, where, and what the other servers keep", async () => {
    const { removeAppMessage } = await load();
    expect(removeAppMessage({ slug: "notes", server: "home.alice.flagship.services" })).toBe(
      "This uninstalls notes from home.alice.flagship.services and deletes its files, database, sign-ins, keys and settings there. Nothing is kept in a recently-deleted folder, so this can't be undone. To keep your data, cancel and use Back up now first.",
    );
    expect(removeAppMessage({ slug: "notes", server: "h", otherCopies: 1 })).toMatch(/Your other server keeps its copy\.$/);
    expect(removeAppMessage({ slug: "notes", server: "h", otherCopies: 2 })).toMatch(/Your other 2 servers keep their copies\.$/);
  });

  it("puts a refusal in the owner's words", async () => {
    const { removeAppErrorMessage } = await load();
    expect(removeAppErrorMessage(new ScreensError("x", 0, {}))).toMatch(/isn't paired/);
    expect(removeAppErrorMessage(new ScreensError("x", 403, {}))).toMatch(/clock/);
    expect(removeAppErrorMessage(new ScreensError("x", 404, { error: "app not installed" }))).toBe("app not installed");
  });
});

describe("Remove app — the app page", () => {
  it("offers the button (iOS's service-detail-remove-btn) to admin devices and demo accounts, says why to others", async () => {
    const { renderRemoveAppControl } = await import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", "views", "service-detail.js")).href);
    expect(renderRemoveAppControl({ companion: false, adminOnly: false })).toContain('id="service-detail-remove-btn"');
    const locked: string = renderRemoveAppControl({ companion: false, adminOnly: true });
    expect(locked).not.toContain("service-detail-remove-btn");
    expect(locked).toContain("Only an admin device can remove an app.");
    expect(renderRemoveAppControl({ companion: true, adminOnly: false })).toBe("");
    expect(VIEW).toContain("${renderRemoveAppControl()}");
  });

  it("uses the add-server rule (admin root, or a demo account) for every admin-only order", async () => {
    const gate = await import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", "lib", "addServerGate.js")).href);
    expect(gate.canSignAdminOrders({ adminRootSeed: new Uint8Array(32) }, null)).toBe(true);
    expect(gate.canSignAdminOrders({}, { demoServer: "demo.flagship.services" })).toBe(true);
    expect(gate.canSignAdminOrders({}, {})).toBe(false);
  });

  it("locks Runs on (copies and uninstalls) on a device that can't sign admin orders, saying why", () => {
    expect(VIEW).toContain("const adminOnly = !canSignAdminOrders();");
    expect(VIEW).toContain("runsOnModel(state.rows, { companion: companion || adminOnly,");
  });

  it("asks first, then signs with the sensitive-order key", () => {
    const fn = VIEW.slice(VIEW.indexOf("async function removeAppHere"));
    const body = fn.slice(0, fn.indexOf("\n}\n"));
    expect(body.indexOf("inlineConfirmWithExtra(")).toBeGreaterThan(-1);
    expect(body.indexOf("inlineConfirmWithExtra(")).toBeLessThan(body.indexOf("removeAppFromServer("));
    // Only an explicit OK removes; "Back up first" and any dismissal leave the app alone.
    expect(body).toContain('answer !== "ok"');
    expect(body).toContain('extraLabel: tr("Back up first")');
    expect(body).toContain("signWithIrk: sensitiveSigner()");
    expect(body).toContain("danger: true");
  });
});
