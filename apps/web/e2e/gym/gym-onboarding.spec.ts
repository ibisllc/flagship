/**
 * Onboarding (docs/login-and-account-redesign.md): the cover and the
 * first-run wizard, with no backend. Creating an account runs to Home:
 * the passphrase, the random handle sheet and its Try another, the two name
 * prompts and the account-open POST, whose signatures are checked here the
 * way `.com` checks them (the username claim under the IRK, the account
 * profile and device grant under the admin root it publishes, the device
 * profile under the device key, and the names only as ciphertext). Then
 * each wizard step's buttons, the sign-in paths on the cover (an unknown
 * name, a taken name's access options, a multi-device account's recovery
 * code, a demo account) and the Cancel on each prompt.
 *
 * `.com` is the gymKit router; anything it doesn't know is a 404.
 */

import { test, expect, type Page, type TestInfo } from "@playwright/test";
import { PASSPHRASE, createAccount, mock, passkeyAuthenticator, reachHome, sawToast, shot, toastMark, unlock, watchToasts, type Mock } from "./gymKit.js";

// Opening an account seals the admin key under a passkey at once, and WebAuthn refuses an IP address as the
// relying party: these run on localhost (same static server) with a virtual authenticator.
test.use({ viewport: { width: 430, height: 932 }, baseURL: `http://localhost:${Number(process.env.GYM_WEBAPP_PORT ?? "8799")}` });
test.beforeEach(async ({ page }) => {
  await passkeyAuthenticator(page);
});

const FIRST = "braveotter";
const SECOND = "quietfalcon";

/** Every relay socket stays in the page (Scan a pairing code opens one). */
async function noSockets(page: Page): Promise<void> {
  await page.routeWebSocket(/.*/, () => {});
}

/** The handle service hands out FIRST, then SECOND. */
function suggestions(m: Mock): { asked: number } {
  const state = { asked: 0 };
  m.post("/api/username/suggest", () => {
    state.asked++;
    return { json: { name: state.asked === 1 ? FIRST : SECOND, retryAfterMs: 0 } };
  });
  return state;
}

/** Cold launch → Create a new account → both passphrase prompts. */
async function passphrases(page: Page): Promise<void> {
  await watchToasts(page);
  await page.goto("/index.html");
  await expect(page.locator("#view-bootstrap")).toBeVisible();
  await page.click("#bootstrap-create");
  await expect(page.locator(".modal-title")).toHaveText("Create your account");
  await page.fill(".modal-input", PASSPHRASE);
  await page.click("[data-modal-ok]");
  await expect(page.locator(".modal-title")).toHaveText("Confirm passphrase");
  await page.fill(".modal-input", PASSPHRASE);
  await page.click("[data-modal-ok]");
}

/** From the passphrases to an open account, taking the second handle. */
async function openNewAccount(page: Page, testInfo?: TestInfo): Promise<void> {
  await passphrases(page);
  const sheet = page.locator(".modal-card", { has: page.locator("[data-suggest-name]") });
  await expect(sheet.locator(".modal-title")).toHaveText("Your account name", { timeout: 30_000 });
  await expect(sheet.locator("[data-suggest-name]")).toHaveText(FIRST);
  await sheet.locator("[data-suggest-regen]").click();
  await expect(sheet.locator("[data-suggest-name]")).toHaveText(SECOND);
  if (testInfo) await shot(page, testInfo, "handle-sheet");
  await sheet.locator("[data-modal-ok]").click();

  await expect(page.locator(".modal-title")).toHaveText("Name this account");
  await expect(page.locator(".modal-input")).toHaveValue("Quietfalcon");
  await page.fill(".modal-input", " ");
  await page.click("[data-modal-ok]");
  await expect(page.locator("[data-modal-error]")).toHaveText("Enter an account name");
  await page.fill(".modal-input", "Our house");
  await page.click("[data-modal-ok]");
  await expect(page.locator(".modal-title")).toHaveText("Name this device");
  await expect(page.locator(".modal-input")).toHaveValue("This browser");
  await page.fill(".modal-input", "Kitchen laptop");
  await page.click("[data-modal-ok]");
}

/** `.com`'s account-open endpoint: records the body and accepts it. */
function accountsEndpoint(m: Mock): { bodies: any[] } {
  const state = { bodies: [] as any[] };
  m.post(/\/api\/accounts$/, (call) => {
    state.bodies.push(call.body);
    return { json: { created: true } };
  });
  return state;
}

/** Check an account-open body the way `.com` does, in the page (real crypto). */
async function verifyOpenBody(page: Page, body: unknown) {
  return page.evaluate(async (body: any) => {
    const ks = await import("/keystore.js");
    const meta = await import("/lib/accountMetadata.js");
    const { getSession } = await import("/lib/state.js");
    const s = getSession();
    const hex = ks.hexToBytes;
    const enc = (t: string) => new TextEncoder().encode(t);
    const irkPub = ks.bytesToHex(s.irk.publicKey);
    const adminPub = s.adminRootSeed ? await ks.adminRootPubHex(s.adminRootSeed) : null;
    const r = body.claim.request;
    const claimOk = await ks.verifyWithEd25519Pub(
      hex(r.irkPub),
      hex(body.claim.signature),
      enc(`flagship/claim-username/v2|${r.username}|${r.irkPub}|${body.aidPub}|${body.adminRootPub}|${r.issuedAt}`),
    );
    const { signatureHex: aSig, ...aUnsigned } = body.accountProfile;
    const accountOk = await ks.verifyWithEd25519Pub(hex(body.adminRootPub), hex(aSig), meta.canonicalAccountProfile(aUnsigned));
    const accountByIrk = await ks.verifyWithEd25519Pub(hex(irkPub), hex(aSig), meta.canonicalAccountProfile(aUnsigned));
    const { signatureHex: dSig, ...dUnsigned } = body.deviceProfile;
    const deviceOk = await ks.verifyWithEd25519Pub(hex(body.device.devicePubHex), hex(dSig), meta.canonicalDeviceSelfProfile(dUnsigned));
    return {
      claimOk,
      claimUsesThisIrk: r.irkPub === irkPub,
      adminRootIsThisDevices: body.adminRootPub === adminPub,
      adminRootIsNotIrk: body.adminRootPub !== irkPub,
      accountOk,
      accountByIrk,
      accountSigner: body.accountProfile.signerPubHex === body.adminRootPub,
      deviceOk,
      grantDevice: body.grant.devicePubHex === body.device.devicePubHex,
      grantAdmin: body.grant.scopes.includes("admin"),
      grantSig: /^[0-9a-f]{128}$/.test(body.grant.signatureHex),
      sessionUsername: s.username,
    };
  }, body);
}

async function wizardTitle(page: Page) {
  return page.locator("#view-wizard .card-title");
}

/** An unlocked device with no account yet (the passphrase is set). */
async function deviceOnly(page: Page): Promise<void> {
  await createAccount(page);
  await unlock(page, "home");
  await expect(page.locator("#view-home")).toBeVisible({ timeout: 15_000 });
}

async function enterWizardAt(page: Page, stepIdx: number): Promise<void> {
  await page.evaluate(async (stepIdx) => {
    const store = await import("/lib/profilesStore.js");
    store.set("wizardState", JSON.stringify({ stepIdx, completed: [] }));
    const { enterWizard } = await import("/views/wizard.js");
    await enterWizard();
  }, stepIdx);
  await expect(page.locator("#view-wizard")).toBeVisible({ timeout: 10_000 });
}

/** A `.com` resolution for the cover's Sign in. */
function resolution(username: string, extra: Record<string, unknown>) {
  return {
    username,
    exists: true,
    kind: "single",
    recovery: { present: false, hasFetchGate: false },
    totpEnrolled: false,
    graceModel: "3d",
    ...extra,
  };
}

/** The cover's "Connect to an existing account" page holds the account-name
 *  field (dbb1d746e); open it when it isn't already showing. */
async function openConnect(page: Page): Promise<void> {
  if (await page.locator("#bootstrap-username").isVisible()) return;
  await page.click("#bootstrap-connect");
  await expect(page.locator("#bootstrap-username")).toBeVisible();
}

async function signIn(page: Page, username: string): Promise<void> {
  await openConnect(page);
  await page.fill("#bootstrap-username", username);
  await page.click("#bootstrap-continue");
}

test.describe("gym webapp onboarding", () => {
  test("gym onboarding creates an account to the end with a suggested handle and its two names", async ({ page }, testInfo) => {
    const m = await mock(page);
    const handles = suggestions(m);
    const open = accountsEndpoint(m);
    await openNewAccount(page, testInfo);

    await sawToast(page, `Account created — ${SECOND}`, 30_000);
    // No backup page (owner, 2026-11-21): straight to Home, which reminds about cloud recovery.
    await expect(page.locator("#view-home")).toBeVisible({ timeout: 15_000 });
    await expect(page.locator("#view-wizard")).toBeHidden();
    await expect(page.locator("#home-recovery-banner")).toContainText("Your account isn't backed up yet", { timeout: 15_000 });
    expect(handles.asked).toBe(2);
    expect(open.bodies).toHaveLength(1);
    const body = open.bodies[0];
    expect(body.claim.request.username).toBe(SECOND);
    expect(body.device.platformClass).toBe("web");
    // The private names reach `.com` only as ciphertext.
    expect(JSON.stringify(body)).not.toContain("Our house");
    expect(JSON.stringify(body)).not.toContain("Kitchen laptop");
    const v = await verifyOpenBody(page, body);
    expect(v).toEqual({
      claimOk: true,
      claimUsesThisIrk: true,
      adminRootIsThisDevices: true,
      adminRootIsNotIrk: true,
      accountOk: true,
      accountByIrk: false,
      accountSigner: true,
      deviceOk: true,
      grantDevice: true,
      grantAdmin: true,
      grantSig: true,
      sessionUsername: SECOND,
    });
    // This device is the account's admin device: it holds the admin root.
    const admin = await page.evaluate(async () => (await import("/lib/addServerGate.js")).canAddServers());
    expect(admin).toBe(true);
    await shot(page, testInfo, "account-opened-home");
  });

  test("gym onboarding a new account is offered safe messages, calls and posts once on Home; Turn on makes its page public", async ({ page }, testInfo) => {
    const m = await mock(page);
    suggestions(m);
    accountsEndpoint(m);
    let promoAsked = 0;
    m.get("/api/voici/promo", () => (promoAsked++, { json: { promo: { text: "Set it up this week for a free month.", until: null } } }));
    let published: any = null;
    m.post(/\/api\/voici\/pages\/[a-z0-9-]+\/pieces$/, { ok: true });
    m.post(/\/api\/voici\/pages\/[a-z0-9-]+\/publish$/, (c: { body: any }) => ((published = c.body.index), { json: { ok: true } }));
    await openNewAccount(page);
    // The one step after creating an account: Home offers it right away.
    const intro = page.locator("[data-testid=voici-intro]");
    await expect(intro).toBeVisible({ timeout: 15_000 });
    await expect(intro.locator(".modal-title")).toHaveText("Turn on safe messages, calls and posts");
    await expect(intro.locator(".modal-message")).toHaveText(
      `Let people message and call you, and share your updates. Everything is protected against quantum computers. Your page will be at voi.ci/${SECOND}.`,
    );
    await expect(intro.locator("[data-testid=voici-intro-promo]")).toHaveText("Set it up this week for a free month.");
    expect(promoAsked).toBe(1);
    await page.waitForTimeout(400); // the sheet's fade-in
    await shot(page, testInfo, "voici-intro-promo");
    await intro.locator("[data-testid=voici-intro-turn-on]").click();
    await expect(intro).toHaveCount(0);
    // The usual steps: the rules once, then the public warning with the first-publish defaults.
    await expect(page.locator(".modal-title")).toHaveText("Page and message rules", { timeout: 15_000 });
    await page.click("[data-modal-ok]");
    await expect(page.locator(".modal-title")).toHaveText("Make your page public?");
    await expect(page.locator(".modal-message")).toContainText("Messages and calls are on. Callers sign in with Flagship and let you call them back.");
    await page.click("[data-modal-ok]");
    await expect.poll(() => published?.callsFrom).toBe("callback");
    expect([published.acceptsMessages, published.acceptsCalls, "showInSearch" in published]).toEqual([1, 1, false]);
    await expect(page.locator("#view-messages")).toBeVisible();
    await expect(page.locator("[data-testid=messages-page-status]")).toHaveText("Public");
    await shot(page, testInfo, "voici-intro-turned-on");
    // Never again for this account on this browser.
    await page.evaluate(async () => (await import("/views/home.js")).enterHome());
    await expect(page.locator("#view-home")).toBeVisible();
    await page.waitForTimeout(500);
    await expect(page.locator("[data-testid=voici-intro]")).toHaveCount(0);
  });

  test("gym onboarding the safe messages offer without a promo, and No thanks only closes it", async ({ page }, testInfo) => {
    const m = await mock(page);
    suggestions(m);
    accountsEndpoint(m);
    m.get("/api/voici/promo", { promo: null });
    await openNewAccount(page);
    const intro = page.locator("[data-testid=voici-intro]");
    await expect(intro).toBeVisible({ timeout: 15_000 });
    await expect(intro.locator("[data-testid=voici-intro-promo]")).toBeHidden();
    await page.waitForTimeout(400); // the sheet's fade-in
    await shot(page, testInfo, "voici-intro");
    await intro.locator("[data-testid=voici-intro-no]").click();
    await expect(intro).toHaveCount(0);
    await expect(page.locator("#view-home")).toBeVisible();
    expect(m.sent(/\/api\/voici\/pages\/[a-z0-9-]+\/publish$/)).toEqual([]);
  });

  // Opening an account used to re-wrap the device key under the account's
  // keystore record with a random passphrase it then dropped, so after a
  // reload the owner's passphrase no longer opened it, and the admin root
  // stayed behind on the bootstrap record.
  test("gym onboarding a new account unlocks again with its passphrase after a reload", async ({ page }, testInfo) => {
    const m = await mock(page);
    suggestions(m);
    accountsEndpoint(m);
    await openNewAccount(page);
    await expect(page.locator("#view-home")).toBeVisible({ timeout: 30_000 });
    // Reload: the account's key must open with the passphrase the owner chose.
    await page.goto("/index.html?view=home");
    await expect(page.locator("#view-unlock")).toBeVisible({ timeout: 15_000 });
    const opens = await page.evaluate(async (pass) => {
      const ks = await import("/keystore.js");
      const tryOpen = async (id?: string) => {
        try {
          await (id ? ks.unlockUmk(pass, id) : ks.unlockUmk(pass));
          return true;
        } catch {
          return false;
        }
      };
      return { activeRecord: await tryOpen(), defaultRecord: await tryOpen(ks._internal.DEFAULT_PROFILE_ID) };
    }, PASSPHRASE);
    // The account's own keystore record must open with the owner's passphrase.
    expect(opens).toEqual({ activeRecord: true, defaultRecord: true });
    const mark = await toastMark(page);
    await page.fill("#unlock-passphrase", PASSPHRASE);
    await page.click("#unlock-go");
    await sawToast(page, "Unlocked", 30_000, mark);
    const who = await page.evaluate(async () => (await import("/lib/state.js")).getSession().username);
    expect(who).toBe(SECOND);
    // Still the account's admin device after the reload.
    expect(await page.evaluate(async () => !!(await import("/lib/state.js")).getSession().adminRootSeed)).toBe(true);
    await shot(page, testInfo, "account-reopened");
  });

  test("gym onboarding Cancel on the passphrase prompt or the handle sheet opens no account", async ({ page }, testInfo) => {
    const m = await mock(page);
    suggestions(m);
    const open = accountsEndpoint(m);
    await watchToasts(page);
    await page.goto("/index.html");
    await expect(page.locator("#view-bootstrap a.pill")).toHaveAttribute("href", /^https?:\/\//);
    // Cancel at the first prompt: still on the cover, no key made.
    await page.click("#bootstrap-create");
    await page.click("[data-modal-cancel]");
    await expect(page.locator(".modal-title")).toHaveCount(0);
    await expect(page.locator("#view-bootstrap")).toBeVisible();
    expect(await page.evaluate(async () => !!(await import("/lib/state.js")).getSession().umk)).toBe(false);

    // A too-short passphrase is refused in the prompt; a mismatch in the second.
    await page.click("#bootstrap-create");
    await page.fill(".modal-input", "short");
    await page.click("[data-modal-ok]");
    await expect(page.locator("[data-modal-error]")).toHaveText("8+ characters");
    await page.fill(".modal-input", PASSPHRASE);
    await page.click("[data-modal-ok]");
    await page.fill(".modal-input", `${PASSPHRASE}x`);
    await page.click("[data-modal-ok]");
    await expect(page.locator("[data-modal-error]")).toHaveText("passphrases don't match");
    await page.click("[data-modal-cancel]");
    await expect(page.locator("#view-bootstrap")).toBeVisible();

    // Cancel on the handle sheet: no account is opened, and the key the
    // sign-up just made is dropped, so the next load shows the cover again.
    await passphrases(page);
    const sheet = page.locator(".modal-card", { has: page.locator("[data-suggest-name]") });
    await expect(sheet.locator("[data-suggest-name]")).toHaveText(FIRST, { timeout: 30_000 });
    await shot(page, testInfo, "handle-sheet-cancel");
    await sheet.locator("[data-modal-cancel]").click();
    await expect(sheet).toHaveCount(0);
    await expect(page.locator("#view-bootstrap")).toBeVisible();
    expect(open.bodies).toHaveLength(0);
    await expect.poll(() => page.evaluate(async () => {
      const ks = await import("/keystore.js");
      try {
        await ks.unlockUmk("x".repeat(8));
        return true;
      } catch (e) {
        return !/no identity/.test(String((e as Error).message));
      }
    })).toBe(false);
    expect(await page.evaluate(async () => !!(await import("/lib/state.js")).getSession().umk)).toBe(false);

    // Cancel at "Name this device": still nothing opened, no key left.
    await passphrases(page);
    await expect(sheet.locator("[data-suggest-name]")).toBeVisible({ timeout: 30_000 });
    await sheet.locator("[data-modal-ok]").click();
    await page.click("[data-modal-ok]");
    await expect(page.locator(".modal-title")).toHaveText("Name this device");
    await page.click("[data-modal-cancel]");
    await expect(page.locator(".modal-title")).toHaveCount(0);
    expect(open.bodies).toHaveLength(0);
    await expect.poll(() => page.evaluate(async () => {
      const ks = await import("/keystore.js");
      try {
        await ks.unlockUmk("x".repeat(8));
        return true;
      } catch (e) {
        return !/no identity/.test(String((e as Error).message));
      }
    })).toBe(false);
  });

  test("gym onboarding the secure step's Skip asks first, then each later step skips to Home", async ({ page }, testInfo) => {
    await reachHome(page, { kind: "admin" });
    const m = await mock(page);
    m.get("/api/users/", { pods: [] });
    await enterWizardAt(page, 2);
    await expect(await wizardTitle(page)).toHaveText("Secure your account");
    // Chromium has passkeys, so cloud is offered; cloud and file are two
    // independent ticks, both off, and Continue waits for one.
    await expect(page.locator("#wizard-secure-cloud")).not.toBeChecked();
    await expect(page.locator("#wizard-secure-file")).not.toBeChecked();
    await expect(page.locator("#wizard-secure-continue")).toBeDisabled();
    await page.locator("#wizard-secure-file").check();
    await expect(page.locator("#wizard-secure-continue")).toBeEnabled();
    await page.locator("#wizard-secure-cloud").check();
    await expect(page.locator("#wizard-secure-file")).toBeChecked();
    await expect(page.locator("#wizard-secure-cloud")).toBeChecked();
    await shot(page, testInfo, "wizard-secure");
    await page.locator("#wizard-secure-cloud").uncheck();
    await page.locator("#wizard-secure-file").uncheck();
    await expect(page.locator("#wizard-secure-continue")).toBeDisabled();

    // Skip asks first, in a popover at the Skip link; Back stays on the step.
    await page.click("#wizard-secure-skip");
    const pop = page.locator("#wizard-secure-skip-pop");
    await expect(pop).toContainText("Without a backup, losing this device means losing your account for good.");
    const linkBox = await page.locator("#wizard-secure-skip").boundingBox();
    const popBox = await pop.boundingBox();
    expect(linkBox && popBox && Math.abs(popBox.y + popBox.height - linkBox.y) < 40).toBeTruthy();
    await page.click("#wizard-secure-skip-back");
    await expect(pop).toHaveCount(0);
    await expect(await wizardTitle(page)).toHaveText("Secure your account");
    await page.click("#wizard-secure-skip");
    await expect(page.locator("#wizard-secure-skip-anyway")).toHaveText("Skip anyway");
    await page.click("#wizard-secure-skip-anyway");

    await expect(await wizardTitle(page)).toHaveText("Set recovery passphrase");
    await page.click("#wizard-skip-recovery");
    await expect(await wizardTitle(page)).toHaveText("Cloud recovery (WebAuthn)");
    await page.click("#wizard-skip-recovery");
    await expect(await wizardTitle(page)).toHaveText("Add your first server");
    await page.click("#wizard-skip-create-server");
    await expect(await wizardTitle(page)).toHaveText("Help others (peer-backup)");
    await page.click("#wizard-pb-later");
    await expect(await wizardTitle(page)).toHaveText("Try a demo app");
    await shot(page, testInfo, "wizard-finish");
    await page.click("#wizard-skip-demo");
    await expect(page.locator("#view-home")).toBeVisible({ timeout: 10_000 });

    const kept = await page.evaluate(async () => {
      const store = await import("/lib/profilesStore.js");
      return { warn: store.get("recoveryWarn"), pb: store.get("peerBackupChoice") };
    });
    // Skipping the backup leaves Home's reminder on; "Maybe later" records no "no".
    expect(kept).toEqual({ warn: "true", pb: "deferred" });
  });

  test("gym onboarding the secure step's backup file runs the key file ceremony and advances", async ({ page }, testInfo) => {
    await reachHome(page, { kind: "admin" });
    await mock(page);
    await enterWizardAt(page, 2);
    await page.locator("#wizard-secure-file").check();
    await page.click("#wizard-secure-continue");
    const card = page.locator(".modal-card");
    await expect(card.locator("[data-pass1]")).toBeVisible({ timeout: 10_000 });
    const BACKUP_PASS = "Gym-Backup-Passphrase-2026!";
    await card.locator("[data-pass1]").fill(BACKUP_PASS);
    await card.locator("[data-pass2]").fill(BACKUP_PASS);
    const acks = card.locator("[data-ack]");
    for (let i = 0; i < (await acks.count()); i++) await acks.nth(i).check();
    await expect(card.locator("[data-ok]")).toBeEnabled({ timeout: 5_000 });
    await shot(page, testInfo, "wizard-keyfile-ceremony");
    const download = page.waitForEvent("download", { timeout: 60_000 });
    await card.locator("[data-ok]").click();
    expect((await download).suggestedFilename()).toMatch(/\.(flagshipkey|json)$/);
    // The backup exists, so the step is done and no reminder is pinned.
    await expect(await wizardTitle(page)).toHaveText("Set recovery passphrase", { timeout: 30_000 });
    const warn = await page.evaluate(async () => (await import("/lib/profilesStore.js")).get("recoveryWarn"));
    expect(warn ?? null).toBeNull();
  });

  test("gym onboarding Set up recovery, Add a server, peer-backup Enable and No thanks open their screens", async ({ page }, testInfo) => {
    await reachHome(page, { kind: "admin" });
    const m = await mock(page);
    m.get("/api/users/", { pods: [] });
    // Set up recovery → the Recovery screen.
    await enterWizardAt(page, 3);
    await page.click("#wizard-go-recovery");
    await expect(page.locator("#view-recovery")).toBeVisible({ timeout: 10_000 });

    // Add a server → the create form (this device holds the account's admin root).
    await enterWizardAt(page, 5);
    await expect(await wizardTitle(page)).toHaveText("Add your first server");
    await page.click("#wizard-go-create-server");
    await expect(page.locator("#view-create-server")).toBeVisible({ timeout: 10_000 });
    await shot(page, testInfo, "wizard-add-server");

    // Peer-backup: Enable opens its screen and records the choice; No thanks records "declined".
    await enterWizardAt(page, 6);
    await page.click("#wizard-pb-enable");
    await expect(page.locator("#view-peer-backup")).toBeVisible({ timeout: 10_000 });
    expect(await page.evaluate(async () => (await import("/lib/profilesStore.js")).get("peerBackupChoice"))).toBe("enabled");
    await enterWizardAt(page, 6);
    await page.click("#wizard-pb-decline");
    await expect(await wizardTitle(page)).toHaveText("Try a demo app");
    expect(await page.evaluate(async () => (await import("/lib/profilesStore.js")).get("peerBackupChoice"))).toBe("declined");
  });

  test("gym onboarding the username step refuses a bad name, shows a taken one with the trademark link, then opens the account", async ({ page }, testInfo) => {
    await deviceOnly(page);
    const m = await mock(page);
    const open = accountsEndpoint(m);
    m.post("/api/users/check", (call) => ({ json: { username: call.body.username, available: call.body.username !== "taken" } }));

    // Step 1 (device key) moves on to the username step.
    await enterWizardAt(page, 0);
    await expect(await wizardTitle(page)).toHaveText("Generate device key");
    await page.click("#wizard-go-bootstrap");
    await expect(await wizardTitle(page)).toHaveText("Open your account", { timeout: 10_000 });

    await page.fill("#wizard-username-input", "AB");
    await page.click("#wizard-go-username");
    await sawToast(page, "At least 3 characters");
    expect(open.bodies).toHaveLength(0);

    await page.fill("#wizard-username-input", "taken");
    await page.click("#wizard-go-username");
    const takenPanel = page.locator("#wizard-username-taken");
    await expect(takenPanel).toContainText("The name taken is already taken. Try another.");
    await expect(page.locator("#wizard-trademark-claim")).toHaveAttribute("href", /^mailto:.*taken/);
    await shot(page, testInfo, "wizard-username-taken");
    expect(open.bodies).toHaveLength(0);

    await page.fill("#wizard-username-input", "ourhouse");
    await page.click("#wizard-go-username");
    await expect(takenPanel).toBeHidden();
    await expect(page.locator(".modal-title")).toHaveText("Name this account");
    await expect(page.locator(".modal-input")).toHaveValue("Ourhouse");
    await page.click("[data-modal-ok]");
    await expect(page.locator(".modal-title")).toHaveText("Name this device");
    await page.click("[data-modal-ok]");
    await sawToast(page, "Account opened — ourhouse", 30_000);
    await expect(await wizardTitle(page)).toHaveText("Secure your account");
    expect(open.bodies).toHaveLength(1);
    const v = await verifyOpenBody(page, open.bodies[0]);
    expect(v.claimOk && v.accountOk && v.deviceOk && v.adminRootIsThisDevices && !v.accountByIrk).toBe(true);
  });

  test("gym onboarding signing in: an unknown name, a taken name's access options, and a pairing code", async ({ page }, testInfo) => {
    await noSockets(page);
    const m = await mock(page);
    m.get("/api/account/resolve/nobodyhere", { username: "nobodyhere", exists: false, kind: "unknown", recovery: { present: false } });
    m.get("/api/account/resolve/harry", resolution("harry", {}));
    await watchToasts(page);
    await page.goto("/index.html");

    // A malformed name is refused before any lookup, from Enter as from the button.
    await openConnect(page);
    await page.fill("#bootstrap-username", "AB");
    await page.press("#bootstrap-username", "Enter");
    // The sentence shows under the field.
    await expect(page.locator("#connect-name-error")).toHaveText("At least 3 characters");
    expect(m.sent("/api/account/resolve", "GET")).toHaveLength(0);

    await signIn(page, "nobodyhere");
    await expect(page.locator(".modal-title")).toHaveText("No account by that name");
    await expect(page.locator(".modal-message")).toContainText('couldn\'t find an account called "nobodyhere"');
    await page.click("[data-modal-ok]");
    await expect(page.locator(".modal-title")).toHaveCount(0);
    await expect(page.locator("#bootstrap-access")).toBeHidden();

    // A taken name offers the ways back in; without cloud recovery the passkey is off and says why.
    await signIn(page, "harry");
    const access = page.locator("#bootstrap-access");
    await expect(access).toContainText('"harry" already exists');
    await expect(access.locator('[data-access="recover"]')).toBeDisabled();
    await expect(access).toContainText("No cloud recovery is set up on this account.");
    await shot(page, testInfo, "signin-access-options");

    // The same field takes a pairing link: another link is refused in a
    // sentence; a pairing link opens the join screen.
    await page.fill("#bootstrap-username", "https://flagshipserver.com/share#s=1");
    await page.click("#bootstrap-continue");
    await expect(page.locator("#connect-name-error")).toContainText("isn't a pairing link");
    await page.fill("#bootstrap-username", `https://flagshipserver.com/join?sid=${"ab".repeat(16)}&pk=${"cd".repeat(32)}`);
    await page.click("#bootstrap-continue");
    await expect(page.locator("#view-join")).toBeVisible({ timeout: 10_000 });
    await expect(page.locator("#join-confirm")).toBeDisabled();

    // Import a key file → its own key-file page (not Settings' recovery screen).
    await page.goto("/index.html");
    await signIn(page, "harry");
    await page.locator('#bootstrap-access [data-access="keyfile"]').click();
    await expect(page.locator("#view-keyfile-signin")).toBeVisible({ timeout: 10_000 });
  });

  test("gym onboarding signed out: the key file page's Back returns to Connect, and no app screen or sidebar shows", async ({ page }, testInfo) => {
    const m = await mock(page);
    m.get("/api/account/resolve/harry", resolution("harry", {}));
    await page.setViewportSize({ width: 1280, height: 900 });
    await watchToasts(page);
    await page.goto("/index.html");
    const tabBar = page.locator("#tab-bar");
    await expect(page.locator("#view-bootstrap")).toBeVisible();
    await expect(tabBar).toBeHidden();

    // The owner's path: Connect → a taken name → the key file → Back.
    await signIn(page, "harry");
    await page.locator('#bootstrap-access [data-access="keyfile"]').click();
    const keyPage = page.locator("#view-keyfile-signin");
    await expect(keyPage).toBeVisible({ timeout: 10_000 });
    await expect(keyPage.locator("h2")).toHaveText("Choose your key file");
    await expect(page.locator("#keyfile-signin-drop")).toContainText("Drop your key file here, or choose it");
    await expect(keyPage).toContainText("This is the backup key file you saved from Flagship.");
    await expect(page.locator("#view-recovery")).toBeHidden();
    await expect(tabBar).toBeHidden();
    await shot(page, testInfo, "signed-out-keyfile-page");

    await page.click("#keyfile-signin-back");
    await expect(page.locator("#bootstrap-connect-panel")).toBeVisible();
    await expect(page.locator("#bootstrap-access")).toContainText('"harry" already exists');
    await expect(page.locator("#view-settings-tab")).toBeHidden();
    await expect(tabBar).toBeHidden();

    // Any app screen asked for while signed out stays on the onboarding screen, without the sidebar.
    for (const view of ["view-settings-tab", "view-home", "view-services-list", "view-activity"]) {
      await page.evaluate(async (v) => {
        const { show } = await import("/lib/router.js");
        show(v);
      }, view);
      await expect(page.locator(`#${view}`)).toBeHidden();
      await expect(page.locator("#view-bootstrap")).toBeVisible();
      await expect(tabBar).toBeHidden();
    }

    // A deep link into the app while signed out lands on the welcome page.
    await page.goto("/index.html?view=settings");
    await expect(page.locator("#view-bootstrap")).toBeVisible();
    await expect(page.locator("#view-settings-tab")).toBeHidden();
    await expect(tabBar).toBeHidden();
    await page.goto("/index.html");
    await page.evaluate(async () => {
      const { show } = await import("/lib/router.js");
      show("view-settings-tab");
    });
    await expect(page.locator("#bootstrap-welcome")).toBeVisible();
    await expect(tabBar).toBeHidden();
  });

  test("gym onboarding a multi-device account asks for a recovery code before taking over, and Cancel sends nothing", async ({ page }, testInfo) => {
    const m = await mock(page);
    m.get("/api/account/resolve/harry", resolution("harry", { kind: "multi", recovery: { present: true, hasFetchGate: true }, graceModel: "24h" }));
    await watchToasts(page);
    await page.goto("/index.html");
    await signIn(page, "harry");
    const recover = page.locator('#bootstrap-access [data-access="recover"]');
    await expect(recover).toBeEnabled();

    // The take-over explainer: Cancel stops there.
    await recover.click();
    await expect(page.locator(".modal-title")).toHaveText("Take over this account (2FA)");
    await page.click("[data-modal-cancel]");
    await expect(page.locator(".modal-title")).toHaveCount(0);

    // Take over → the recovery code, required for a multi-device account.
    await recover.click();
    await page.click("[data-modal-ok]");
    await expect(page.locator(".modal-title")).toHaveText("Recovery code");
    await expect(page.locator(".modal-message")).toContainText("This account requires a second factor.");
    await shot(page, testInfo, "signin-recovery-code");
    await page.fill(".modal-input", " ");
    await page.click("[data-modal-ok]");
    await expect(page.locator("[data-modal-error]")).toHaveText("enter a 6-digit code or a recovery code");
    await page.click("[data-modal-cancel]");
    await expect(page.locator(".modal-title")).toHaveCount(0);
    await expect(page.locator("#view-bootstrap")).toBeVisible();
    // Nothing reached `.com` beyond the lookup.
    expect(m.calls.filter((c) => c.method === "POST")).toEqual([]);
    expect(await page.evaluate(async () => !!(await import("/lib/state.js")).getSession().umk)).toBe(false);
  });

  test("gym onboarding signing in to a demo account joins it and lands on Home", async ({ page }, testInfo) => {
    const m = await mock(page);
    const DEMO = "home.gymdemo.flagship.services";
    m.get("/api/account/resolve/gymdemo", resolution("gymdemo", {
      kind: "demo",
      demoServer: { fqdn: DEMO, status: "up", phase: "live" },
    }));
    m.get("/api/users/gymdemo/pods", { pods: [{ serverDomain: DEMO, liveness: "live" }] });
    await watchToasts(page);
    await page.goto("/index.html");
    await signIn(page, "gymdemo");
    await sawToast(page, "Joined gymdemo", 30_000);
    await expect(page.locator("#view-home")).toBeVisible({ timeout: 15_000 });
    const who = await page.evaluate(async () => {
      const profiles = await import("/lib/profiles.js");
      const p = profiles.getActiveProfile();
      return { user: (await import("/lib/state.js")).getSession().username, demo: p?.demoServer?.fqdn ?? null };
    });
    expect(who).toEqual({ user: "gymdemo", demo: DEMO });
    // No account is opened or claimed for a demo.
    expect(m.sent(/\/api\/(accounts|username\/claim)$/)).toEqual([]);
    await shot(page, testInfo, "signin-demo-home");
  });
});
