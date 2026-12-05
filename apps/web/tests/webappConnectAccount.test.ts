// The cover's "Connect to an existing account" page: one field takes an account
// name (sign in) or a pairing link or code (join), with Scan a code below the
// "or", as iOS ConnectAccountScreen and Android ConnectAccountScreen.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const WEBAPP = resolve(__dirname, "..", "public", "webapp");
const read = (p: string) => readFileSync(resolve(WEBAPP, p), "utf8");
const load = (p: string) => import(pathToFileURL(resolve(WEBAPP, p)).href);

// QR pipe v3 (pq-suites.md §34.1): `#v=3&c=enrol&s=<16 bytes>&k=<32 bytes>`, base64url without padding.
const FRAG = `v=3&c=enrol&s=${"A".repeat(22)}&k=${"A".repeat(43)}`;
const HTTPS_LINK = `https://flagshipserver.com/join#${FRAG}`;
const BARE_CODE = FRAG;

describe("connect to an existing account", () => {
  it("every pairing form the join parser reads joins", async () => {
    const c = await load("lib/connectAccount.js");
    for (const link of [HTTPS_LINK, BARE_CODE]) {
      expect(c.classifyConnectInput(`  ${link}\n`)).toEqual({ kind: "pairing", link });
      expect(c.readConnectField(link)).toEqual({ action: "join", link });
    }
  });

  it("an account name signs in, lowercased, with or without an @", async () => {
    const c = await load("lib/connectAccount.js");
    expect(c.readConnectField("  Bright-Maple ")).toEqual({ action: "sign-in", name: "bright-maple" });
    expect(c.readConnectField("@demo")).toEqual({ action: "sign-in", name: "demo" });
    expect(c.readConnectField("   ")).toEqual({ action: "none" });
  });

  it("refuses a link that isn't a pairing link, in a sentence", async () => {
    const c = await load("lib/connectAccount.js");
    expect(c.readConnectField("https://flagshipserver.com/share#s=1")).toEqual({ action: "error", error: c.CONNECT_BAD_LINK });
    expect(c.readConnectField("https://flagshipserver.com/join?sid=abc")).toEqual({ action: "error", error: c.CONNECT_BAD_LINK });
    expect(c.readConnectField(`https://flagshipserver.com/join#v=2&c=enrol&s=${"A".repeat(22)}&k=${"A".repeat(43)}`)).toEqual({ action: "error", error: c.CONNECT_BAD_LINK });
    expect(c.readConnectField(`https://flagshipserver.com/remote#v=3&c=enrol&s=${"A".repeat(22)}&k=${"A".repeat(43)}`)).toEqual({ action: "error", error: c.CONNECT_BAD_LINK });
    expect(c.CONNECT_BAD_LINK).toMatch(/^[A-Z].*\.$/);
  });

  it("the cover has two choices and the connect page holds one field, the or, and Scan a code", () => {
    const html = read("index.html");
    const cover = html.slice(html.indexOf('<section id="view-bootstrap"'), html.indexOf("</section>", html.indexOf('<section id="view-bootstrap"')));
    expect(cover).toContain('id="bootstrap-create" class="full-width" data-testid="welcome-create">Create your account<');
    expect(cover).toMatch(/data-testid="welcome-connect"[^>]*>Connect to an existing account</);
    expect(cover).not.toMatch(/I already have an account|Join with a pairing code<\/button>/);
    const panel = cover.slice(cover.indexOf('id="bootstrap-connect-panel"'));
    const field = panel.indexOf(">Account name or pairing link<");
    const or = panel.indexOf('class="connect-or"');
    const caption = panel.indexOf(">Settings → Trusted devices → Add a device<");
    const scan = panel.indexOf('data-testid="connect-scan"');
    expect(field).toBeGreaterThan(0);
    expect(or).toBeGreaterThan(field);
    expect(caption).toBeGreaterThan(or);
    expect(scan).toBeGreaterThan(caption);
    expect(panel).toMatch(/data-testid="connect-name-field"[^>]*placeholder="bright-maple"/);
    for (const id of ["connect-name-field", "connect-name-continue", "connect-scan", "connect-back"]) {
      expect(panel).toContain(`data-testid="${id}"`);
    }
    for (const gone of ["connect-pair-field", "connect-pair-continue", "connect-name-helper", "Join with a pairing code", "Sign in with your account name"]) {
      expect(panel).not.toContain(gone);
    }
  });

  it("Welcome and both lock screens share the footer: primary, secondary, Patent Pending", () => {
    const html = read("index.html");
    const block = (start: string) => {
      const i = html.indexOf(start);
      return html.slice(i, html.indexOf("</section>", i));
    };
    for (const [start, primary, secondary] of [
      ['id="bootstrap-welcome"', "welcome-create", "welcome-connect"],
      ['<section id="view-unlock"', "lock-unlock", "lock-sign-out"],
      ['<section id="view-pin-unlock"', "lock-unlock", "lock-sign-out"],
    ] as const) {
      const b = block(start);
      const footer = b.slice(b.indexOf('class="action-footer"'));
      const p = footer.indexOf(`data-testid="${primary}"`);
      const s = footer.indexOf(`data-testid="${secondary}"`);
      const pp = footer.indexOf('data-testid="patent-pending">Patent Pending<');
      expect(p, start).toBeGreaterThan(0);
      expect(s, start).toBeGreaterThan(p);
      expect(pp, start).toBeGreaterThan(s);
    }
    expect(read("views/unlock.js")).toMatch(/"unlock-sign-out"[^\n]*handleReset/);
    expect(read("views/unlock.js")).toMatch(/"pin-unlock-sign-out"[^\n]*handleReset/);
  });

  it("bootstrap routes a pasted link in the one field, or a scanned code, into the join flow", () => {
    const js = read("views/bootstrap.js");
    expect(js).toContain("readConnectField(");
    expect(js).not.toContain("readPairingField(");
    expect(js.match(/enterJoin\((field|r)\.link\)/g)?.length).toBe(2);
    // A /join deep link still opens the join flow at boot (unchanged).
    expect(read("app.js")).toContain("joinLinkFromLocation");
  });
});
