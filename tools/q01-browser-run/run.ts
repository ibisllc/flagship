// A real-browser run of Q01 P14 part 2 (headless Chromium, Playwright): sign up through the real recovery page, add a
// second browser over QR pipe v3 (the recovery page as the QR's displayer, the second browser as the scanner), and sign
// an order with the second browser's credential that `.com`'s real command gate accepts.
//
// The pages are the repo's own files (apps/web/public/webapp and /recovery) served at their real origins through
// Playwright routes; `.com` is the real control-plane handlers over in-memory storage; the relay is a node bridge with
// the v3 session's behaviour; WebAuthn is Chrome's virtual authenticator with PRF. The webapp's own boot (Home, etc.) is
// not exercised: a small harness page on the webapp origin drives the real modules.
//
//   npx tsx tools/q01-browser-run/run.ts
import { chromium, type BrowserContext, type Page, type WebSocketRoute } from "playwright";
import { readFileSync, existsSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { InMemoryCommandReplayStore } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryRecoveryRecordV4Storage, InMemoryStorage } from "@flagship/storage";
import { handleRecoverySignup } from "../../packages/control-plane/src/recoverySignup.js";
import { handleGetAuthState, handleGetAuthStateHead, handlePostAuthState } from "../../packages/control-plane/src/authStateService.js";
import { handleMintAccountReadToken } from "../../packages/control-plane/src/accountReadToken.js";
import { recoveryPasskeyPolicy } from "../../packages/control-plane/src/passkeyAssertion.js";

const ROOT = resolve(import.meta.dirname, "../..");
const PUBLIC = join(ROOT, "apps/web/public");
const APEX = "https://flagshipserver.com";
const TYPES: Record<string, string> = { ".js": "text/javascript", ".html": "text/html", ".css": "text/css", ".json": "application/json", ".wasm": "application/wasm", ".svg": "image/svg+xml" };

// ── .com over in-memory storage (the same handlers the Worker runs) ──────────
const storage = new InMemoryStorage();
const store = new InMemoryAuthStateStorage();
const replay = new InMemoryCommandReplayStore();
const records = new InMemoryRecoveryRecordV4Storage();
const policy = recoveryPasskeyPolicy("flagshipserver.com");
const authState = { store, replay: () => replay, escrow: { records, passkeyPolicy: policy } };
const nonces = new Set<string>();
const readDeps = { secret: "browser-run-secret", usernames: storage.usernames, servers: storage.servers, demoUsers: storage.demoUsers, nonces: { claim: async (k: string) => (nonces.has(k) ? false : (nonces.add(k), true)) }, authStates: store, commandReplay: () => replay };
const comLog: string[] = [];

async function com(method: string, path: string, body: unknown, token: string | null): Promise<{ status: number; body: unknown }> {
  comLog.push(`${method} ${path}`);
  const p = path.replace(/^\/api\/recovery\//, "/api/");
  let m: RegExpMatchArray | null;
  if (p === "/api/receipt-keys") return { status: 200, body: { certs: [] } };
  if (p === "/api/signup" && method === "POST") return handleRecoverySignup({ usernames: storage.usernames, offers: storage.usernameOffers, authState, records, passkeyPolicy: policy }, body);
  if ((m = p.match(/^\/api\/accounts\/([^/]+)\/auth-state\/head$/))) return handleGetAuthStateHead(authState, m[1]!);
  if ((m = p.match(/^\/api\/accounts\/([^/]+)\/read-token$/))) return handleMintAccountReadToken(readDeps, decodeURIComponent(m[1]!), { body: body as never });
  if ((m = p.match(/^\/api\/accounts\/([^/]+)\/auth-state(\?.*)?$/))) {
    if (method === "POST") return handlePostAuthState(authState, m[1]!, body);
    if (!token) return { status: 401, body: { code: "read-token-required" } };
    return handleGetAuthState(authState, m[1]!, new URLSearchParams(m[2] ?? "").get("after"));
  }
  return { status: 404, body: { code: "not-in-browser-run", path } };
}

// ── the relay's v3 session, bridged in node (apps/com/src/buildRelay.ts) ─────
const sessions = new Map<string, { displayer?: WebSocketRoute; scanner?: WebSocketRoute; ended?: boolean }>();
function relay(ws: WebSocketRoute) {
  const u = new URL(ws.url());
  const sid = u.pathname.split("/").pop()!;
  const role = u.searchParams.get("role") === "browser" ? "displayer" : "scanner";
  if (u.searchParams.get("v") !== "3") return ws.close({ code: 1008 });
  const s = sessions.get(sid) ?? {};
  sessions.set(sid, s);
  if (s.ended || s[role] || (role === "scanner" && !s.displayer)) {
    ws.send(JSON.stringify(role === "scanner" && !s.displayer ? { kind: "peer-missing" } : { kind: "rebind" }));
    return ws.close();
  }
  s[role] = ws;
  ws.send(JSON.stringify({ kind: "accepted" }));
  if (role === "scanner") s.displayer!.send(JSON.stringify({ kind: "peer-joined" }));
  const other = () => (role === "displayer" ? s.scanner : s.displayer);
  const end = () => {
    if (s.ended) return;
    s.ended = true;
    for (const x of [s.displayer, s.scanner]) x?.close().catch(() => {});
  };
  ws.onMessage((m) => {
    const text = typeof m === "string" ? m : m.toString();
    let t: unknown;
    try { t = JSON.parse(text).t; } catch { t = undefined; }
    if (typeof t !== "string") return end();
    other()?.send(text);
    if (t === "abort") end();
  });
  ws.onClose(() => {
    other()?.send(JSON.stringify({ kind: "peer-left" }));
    end();
  });
}

// ── the browser side ─────────────────────────────────────────────────────────
const HARNESS = `<!doctype html><meta charset="utf-8"><title>harness</title><script type="module">
  window.mods = {
    surface: await import("/lib/recoverySurface.js"),
    join: await import("/lib/enrolJoin.js"),
    session: await import("/lib/browserSession.js"),
    relay: await import("/lib/qrRelayV3.js"),
    apex: await import("/lib/apex.js"),
  };
  window.ready = true;
</script>`;

async function serve(ctx: BrowserContext) {
  await ctx.route(/^https:\/\/(webapp|recovery)\.flagshipserver\.com\//, async (route) => {
    const u = new URL(route.request().url());
    const site = u.hostname.startsWith("webapp.") ? "webapp" : "recovery";
    if (site === "webapp" && u.pathname === "/harness.html") return route.fulfill({ status: 200, contentType: "text/html", body: HARNESS });
    let rel = u.pathname === "/" ? "/index.html" : u.pathname;
    let file = join(PUBLIC, site, rel);
    if (!existsSync(file)) file = join(PUBLIC, rel);
    if (!existsSync(file)) return route.fulfill({ status: 404, body: "" });
    return route.fulfill({ status: 200, contentType: TYPES[extname(file)] ?? "application/octet-stream", body: readFileSync(file) });
  });
  await ctx.route(/^https:\/\/flagshipserver\.com\/api\//, async (route) => {
    const req = route.request();
    if (req.method() === "OPTIONS") return route.fulfill({ status: 204, headers: cors(req.headers().origin) });
    const u = new URL(req.url());
    const body = req.postData() ? JSON.parse(req.postData()!) : undefined;
    const auth = req.headers().authorization ?? null;
    const r = await com(req.method(), u.pathname + u.search, body, auth);
    return route.fulfill({ status: r.status, contentType: "application/json", headers: cors(req.headers().origin), body: JSON.stringify(r.body) });
  });
  await ctx.routeWebSocket(/^wss:\/\/flagshipserver\.com\/qr-pipe\//, relay);
}
const cors = (origin?: string) => ({ "access-control-allow-origin": origin ?? "*", "access-control-allow-headers": "content-type, authorization", "access-control-allow-methods": "GET, POST, OPTIONS" });

// One platform authenticator per browser: each popup gets a virtual one carrying the credentials made so far (kept
// from the credentialAdded events, since a closed popup's authenticator is gone).
const made = new Map<BrowserContext, unknown[]>();
async function authenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  const list = made.get(page.context()) ?? [];
  made.set(page.context(), list);
  for (const credential of list) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential: credential as never });
  cdp.on("WebAuthn.credentialAdded", (e: { credential: unknown }) => void list.push(e.credential));
}

async function harness(ctx: BrowserContext) {
  const page = await ctx.newPage();
  page.on("console", (m) => m.type() === "error" && console.log(`[page error] ${m.text()}`));
  page.on("pageerror", (e) => console.log(`[page exception] ${e.message}`));
  await page.goto("https://webapp.flagshipserver.com/harness.html");
  await page.waitForFunction(() => (window as unknown as { ready?: boolean }).ready === true);
  return page;
}

const PASS = "a whole sentence I will remember";
const step = (s: string) => console.log(`• ${s}`);

const browser = await chromium.launch({ headless: true });
try {
  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();
  await serve(ctxA);
  await serve(ctxB);
  // The surface pops up from browser A: the virtual authenticator must sit on that popup page.
  ctxA.on("page", (p) => void authenticator(p).catch(() => {}));
  const a = await harness(ctxA);
  await storage.usernameOffers.record("quiet-harbour", "browser", Date.now() - 1000);

  step("A signs up through the real recovery page");
  const popupP = ctxA.waitForEvent("page");
  const signupP = a.evaluate(async () => {
    const w = window as unknown as { mods: Record<string, any> };
    // The real flow, with the popup left open: Chrome's virtual authenticator lives on that window, and a copied
    // credential loses its PRF secret, so the second surface run reuses the same named window.
    const win = w.mods.surface.openRecoverySurface("signup");
    const enrolled = await w.mods.surface.enrolThroughSurface({ mode: "signup", username: "quiet-harbour", label: "Laptop", win: { ...win, close() {} } });
    await w.mods.session.saveEnrolment(enrolled);
    return { accountId: enrolled.accountId, credId: enrolled.credId, permissions: enrolled.permissions, secrets: Object.keys(enrolled.secrets), receipt: enrolled.receipt };
  });
  const popup = await popupP;
  await popup.waitForSelector("#signup-form:not(.hidden)", { timeout: 30_000 });
  await popup.fill("#signup-passphrase", PASS);
  await popup.fill("#signup-passphrase-2", PASS);
  await popup.click("#signup-go");
  const signed = await signupP;
  console.log("  ", JSON.stringify(signed));

  step("A opens Add a device: the recovery page shows the QR's code; B joins over QR pipe v3");
  await popup.goto("about:blank");
  const linkSlot: { url?: string } = {};
  await a.exposeFunction("onQrLink", (u: string) => void (linkSlot.url = u));
  const addP = a.evaluate(async (accountId) => {
    const w = window as unknown as { mods: Record<string, any>; onQrLink: (u: string) => void };
    const s = w.mods.surface;
    return s.addDeviceThroughSurface({
      account: accountId, win: s.openRecoverySurface("add"), onQr: w.onQrLink,
      relay: w.mods.relay.openQrRelayV3, parseQr: w.mods.join.parseJoinLink, apexHost: new URL(w.mods.apex.controlApex()).host,
    });
  }, signed.accountId);
  const addPopup = popup;
  await addPopup.waitForURL(/#add/, { timeout: 30_000 });
  for (let i = 0; i < 300 && !linkSlot.url; i++) await new Promise((r) => setTimeout(r, 100));
  if (!linkSlot.url) throw new Error("no QR link from the recovery page");
  console.log("   QR link:", linkSlot.url.replace(/k=.*/, "k=…"));

  const b = await harness(ctxB);
  await b.exposeFunction("joinerSas", (sas: string) => void (linkSlot["sas" as never] = sas as never));
  // A string, not a function: tsx's keepNames would put __name() calls into a serialized function.
  const joinP = b.evaluate(`(async (link) => {
    const w = window;
    const enrolled = await w.mods.join.joinWithQr({ link, label: "Desktop", onSas: async (sas) => (w.joinerSas(sas), true) });
    await w.mods.session.saveEnrolment(enrolled);
    const s = await w.mods.session.openCredentialSession({ accountId: enrolled.accountId });
    const name = await w.mods.session.sessionAccountName(s);
    const token = await w.mods.session.sessionReadToken(s);
    const cmd = await w.mods.session.signSessionCommand(s, { op: "app.install", serverId: "a".repeat(64), payload: { manifestDigest: "b".repeat(64) } });
    let refused = null;
    try { await w.mods.session.signSessionCommand(s, { op: "server.update", serverId: "a".repeat(64), payload: {} }); } catch (e) { refused = e.code; }
    return { accountId: enrolled.accountId, permissions: enrolled.permissions, secrets: Object.keys(enrolled.secrets), name, token: token.slice(0, 5), op: cmd.op, signer: cmd.signer === enrolled.credId, refused, receipt: enrolled.receipt };
  })(${JSON.stringify(linkSlot.url)})`) as Promise<{ refused: string | null; permissions: string[]; name: string | null }>;

  await addPopup.waitForSelector("#add-form:not(.hidden)", { timeout: 60_000 });
  const surfaceSas = (await addPopup.textContent("#add-sas"))!.replace(/\s/g, "");
  console.log("   code on the recovery page:", surfaceSas, " code on browser B:", (linkSlot as Record<string, string>).sas);
  if (surfaceSas !== (linkSlot as Record<string, string>).sas) throw new Error("the two codes differ");
  await addPopup.check("#add-sas-match");
  await addPopup.uncheck("#add-perm-order\\:lifecycle");
  await addPopup.click("#add-go");
  const joined = await joinP;
  const added = await addP;
  console.log("  ", JSON.stringify({ added, joined }));
  if (joined.refused !== "needs-admin-device" || joined.permissions.includes("order:lifecycle") || joined.name !== "quiet-harbour") throw new Error("unexpected result");
  const chain = (await handleGetAuthState(authState, signed.accountId, "0")).body as { hops: { body: { version: number; credentials: { kind: string; permissions: string[] }[] } }[] };
  const last = chain.hops.at(-1)!.body;
  console.log(`✓ head v${last.version}: ${last.credentials.map((c) => `${c.kind}[${c.permissions.join(" ")}]`).join(", ")}`);
  console.log(`  .com calls: ${comLog.length}`);
} finally {
  await browser.close();
}
