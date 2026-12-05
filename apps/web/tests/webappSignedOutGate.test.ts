// With no signed-in account the webapp shows only its onboarding screens: every app view falls back to the welcome
// (or the lock screen when this browser holds an account), the tab bar / sidebar is never drawn, and the key-file
// sign-in is its own page whose Back returns to "Connect to an existing account", never into Settings.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const WEBAPP = resolve(__dirname, "..", "public", "webapp");
const read = (p: string) => readFileSync(resolve(WEBAPP, p), "utf8");

class ClassList {
  set = new Set<string>();
  add(c: string) { this.set.add(c); }
  remove(c: string) { this.set.delete(c); }
  contains(c: string) { return this.set.has(c); }
  toggle(c: string, on?: boolean) {
    const want = on === undefined ? !this.set.has(c) : !!on;
    if (want) this.set.add(c); else this.set.delete(c);
    return want;
  }
}

function el(id: string) {
  return {
    id,
    classList: new ClassList(),
    listeners: {} as Record<string, Array<(e: any) => void>>,
    addEventListener(k: string, fn: (e: any) => void) { (this.listeners[k] ||= []).push(fn); },
    removeEventListener() {},
    setAttribute() {},
    removeAttribute() {},
    getAttribute() { return null; },
    focus() {},
    value: "",
  };
}

function installDom(ids: string[]) {
  const elements = new Map(ids.map((id) => [id, el(id)]));
  const docListeners: Record<string, Array<(e: any) => void>> = {};
  const body = { classList: new ClassList() };
  (globalThis as any).document = {
    body,
    getElementById: (id: string) => elements.get(id) ?? null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener(k: string, fn: (e: any) => void) { (docListeners[k] ||= []).push(fn); },
    dispatchEvent(e: any) { for (const fn of docListeners[e.type] ?? []) fn(e); return true; },
  };
  (globalThis as any).CustomEvent ??= class { type: string; detail: any; constructor(t: string, o: any) { this.type = t; this.detail = o?.detail; } };
  (globalThis as any).KeyboardEvent ??= class { type: string; constructor(t: string) { this.type = t; } };
  return { elements, body };
}

const APP_VIEWS = [
  "view-home", "view-services-list", "view-settings-tab", "view-settings", "view-activity", "view-messages",
  "view-recovery", "view-server-detail", "view-profiles", "view-trusted-devices", "view-account-security",
];
const ONBOARDING = ["view-bootstrap", "view-unlock", "view-pin-unlock", "view-keyfile-signin", "view-join"];

async function freshRouter() {
  vi.resetModules();
  return import(pathToFileURL(resolve(WEBAPP, "lib/router.js")).href);
}

describe("signed-out gate", () => {
  let dom: ReturnType<typeof installDom>;
  beforeEach(() => {
    dom = installDom([...APP_VIEWS, ...ONBOARDING, "bootstrap-welcome", "bootstrap-connect-panel"]);
  });

  it("every app view falls back to the welcome page, with no tab bar", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    r.setAccountGate({ signedIn: () => false, fallback: () => "view-bootstrap" });
    for (const id of APP_VIEWS) {
      r.show(id);
      expect(r.currentViewId()).toBe("view-bootstrap");
      expect(dom.elements.get(id)!.classList.contains("hidden")).toBe(true);
      expect(dom.elements.get("view-bootstrap")!.classList.contains("hidden")).toBe(false);
      expect(dom.body.classList.contains("no-tabs")).toBe(true);
    }
  });

  it("a browser holding a locked account falls back to the lock screen", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    r.setAccountGate({ signedIn: () => false, fallback: () => "view-unlock" });
    r.show("view-settings-tab");
    expect(r.currentViewId()).toBe("view-unlock");
  });

  it("a refused app view leaves the onboarding screen already up as it is", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    r.setAccountGate({ signedIn: () => false, fallback: () => "view-bootstrap" });
    r.show("view-keyfile-signin");
    const shown: string[] = [];
    document.addEventListener("flagship:view-shown", (e: any) => shown.push(e.detail.id));
    r.show("view-settings-tab");
    expect(r.currentViewId()).toBe("view-keyfile-signin");
    expect(shown).toEqual([]);
  });

  it("onboarding screens show signed out, never with the tab bar", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    r.setAccountGate({ signedIn: () => false, fallback: () => "view-bootstrap" });
    for (const id of ONBOARDING) {
      r.show(id);
      expect(r.currentViewId()).toBe(id);
      expect(dom.body.classList.contains("no-tabs")).toBe(true);
    }
  });

  it("a signed-in account sees the app with its tab bar", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    let signedIn = false;
    r.setAccountGate({ signedIn: () => signedIn, fallback: () => "view-bootstrap" });
    r.show("view-home");
    expect(r.currentViewId()).toBe("view-bootstrap");
    signedIn = true;
    r.show("view-home");
    expect(r.currentViewId()).toBe("view-home");
    expect(dom.body.classList.contains("no-tabs")).toBe(false);
  });

  it("a gate that throws counts as signed out; a fallback outside onboarding is ignored", async () => {
    const r = await freshRouter();
    for (const id of [...APP_VIEWS, ...ONBOARDING]) r.registerView(id);
    r.setAccountGate({ signedIn: () => { throw new Error("x"); }, fallback: () => "view-home" });
    r.show("view-home");
    expect(r.currentViewId()).toBe("view-bootstrap");
  });

  it("app.js installs the gate: an open credential session (or a demo key) or a remote session", () => {
    const app = read("app.js");
    expect(app).toMatch(/setAccountGate\(\{\s*signedIn: \(\) => isSignedIn\(\) \|\| isCompanionProfile\(\)/);
    // Installed at module load, before boot() shows any view.
    expect(app.indexOf("setAccountGate({")).toBeLessThan(app.indexOf("async function boot()"));
  });

  it("the shell starts without the tab bar, before any view is shown", () => {
    expect(read("index.html")).toContain('<body class="no-tabs">');
  });
});

describe("key-file sign-in", () => {
  it("the key-file way back in opens its own page, not Settings' recovery screen", () => {
    const src = read("views/bootstrap.js");
    const keyfileCase = src.slice(src.indexOf('case "keyfile"'), src.indexOf('case "scan"'));
    expect(keyfileCase).toContain("enterKeyfileSignIn()");
    expect(keyfileCase).not.toContain("enterRecovery");
  });

  it("is a plain page with one drop zone and a line saying what the file is", () => {
    const html = read("index.html");
    const start = html.indexOf('<section id="view-keyfile-signin"');
    const section = html.slice(start, html.indexOf("</section>", start));
    expect(section).toContain("<h2>Choose your key file</h2>");
    expect(section).toContain("Drop your key file here, or choose it");
    expect(section).toContain("This is the backup key file you saved from Flagship.");
    expect(section).toContain('accept=".flagshipkey,application/json"');
    expect(section).toContain('id="keyfile-signin-back"');
    // No cloud recovery, no export, no legacy wrapped-key import on the signed-out page.
    expect(section).not.toMatch(/recovery-cloud|keyfile-export|Export wrapped/);
    // Its words are in the webapp catalog.
    const en = JSON.parse(readFileSync(resolve(__dirname, "../../../i18n/webapp/en.json"), "utf8"));
    for (const k of ["Choose your key file", "Drop your key file here, or choose it", "Back to Connect to an existing account"]) {
      expect(en[k]?.en).toBe(k);
    }
  });

  it("Back returns to the connect page with the account's ways back in, never into the app", async () => {
    const dom = installDom([
      ...APP_VIEWS, ...ONBOARDING, "bootstrap-welcome", "bootstrap-connect-panel", "bootstrap-access",
      "bootstrap-username", "keyfile-signin-back", "keyfile-signin-input", "keyfile-signin-drop",
    ]);
    vi.resetModules();
    (globalThis as any).localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} };
    const router = await import(pathToFileURL(resolve(WEBAPP, "lib/router.js")).href);
    router.setAccountGate({ signedIn: () => false, fallback: () => "view-bootstrap" });
    const boot = await import(pathToFileURL(resolve(WEBAPP, "views/bootstrap.js")).href);
    for (const id of APP_VIEWS) router.registerView(id);
    boot.initBootstrapView();

    router.show("view-bootstrap");
    boot.enterKeyfileSignIn();
    expect(router.currentViewId()).toBe("view-keyfile-signin");
    expect(dom.body.classList.contains("no-tabs")).toBe(true);

    for (const fn of dom.elements.get("keyfile-signin-back")!.listeners.click) fn({});
    expect(router.currentViewId()).toBe("view-bootstrap");
    expect(dom.elements.get("bootstrap-connect-panel")!.classList.contains("hidden")).toBe(false);
    expect(dom.elements.get("bootstrap-welcome")!.classList.contains("hidden")).toBe(true);
    expect(dom.body.classList.contains("no-tabs")).toBe(true);
  });

  it("a drop or the picker hands over one file", async () => {
    installDom([]);
    vi.resetModules();
    const boot = await import(pathToFileURL(resolve(WEBAPP, "views/bootstrap.js")).href);
    const f = { name: "a.flagshipkey" };
    expect(boot.pickedKeyFile([f, { name: "b" }])).toBe(f);
    expect(boot.pickedKeyFile([])).toBeNull();
    expect(boot.pickedKeyFile(undefined)).toBeNull();
  });
});
