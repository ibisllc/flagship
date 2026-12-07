/**
 * APNs / FCM / Web Push forwarders. Built as a `forwardToProviders`
 * impl plugged into the existing /api/push/relay handler.
 *
 * Platform notes:
 *   - iOS uses APNs (HTTP/2 token-auth, ES256-signed JWT).
 *   - Android uses FCM (HTTP v1 with OAuth2 service-account).
 *   - Webapp uses Web Push (RFC 8030/8292). Same wire shape as the
 *     mobile flows — Worker mints a short-lived VAPID JWT, POSTs to
 *     the per-subscription endpoint URL, browser receives the push
 *     in its service worker.
 *   - Android without Google Play Services uses UnifiedPush: the phone's
 *     distributor hands out a Web Push endpoint, so it is the same
 *     RFC 8030 + RFC 8291 + VAPID send, carrying the FCM data map
 *     (category and display fields, never the sealed blob) encrypted to
 *     the phone and padded so its length doesn't tell categories apart.
 *     Endpoints pass `checkPushEndpointUrl` and redirects are not followed.
 *
 * Webapp v1 sends *empty-payload* pushes: the SW shows a generic
 * notification, the user opens the webapp to see which server is
 * asking. This sidesteps the RFC 8291 payload-encryption layer for
 * the first cut. Encrypted payloads are the right next step but the
 * empty-payload path matches our threat model (we don't want
 * server-identifying info in the push payload anyway).
 *
 * Worker secrets:
 *   APNS_KEY_ID, APNS_TEAM_ID, APNS_PRIVATE_KEY_PEM, APNS_BUNDLE_ID, APNS_HOST
 *   FCM_SERVICE_ACCOUNT_JSON, FCM_PROJECT_ID
 *   WEBPUSH_VAPID_PRIVATE_KEY_PEM (PKCS8 ES256)
 *   WEBPUSH_VAPID_PUBLIC_KEY_B64URL (uncompressed P-256, base64url)
 *   WEBPUSH_CONTACT (mailto:harry@flagship.services)
 *
 * Web Crypto + the Worker's native fetch are the only runtime deps —
 * no `apns2` / `firebase-admin` / `web-push` SDKs (those drag in
 * 5MB+ each).
 */

import { encodePushSeal, isPushSealKey, sealPushFields } from "@flagship/protocol";
import type { PushTokenRecord } from "@flagship/storage";
import { hexToBytes } from "./hex.js";
import { appRouteLink } from "./appLink.js";
import { checkPushEndpointUrl, webPushSealAdvertised, type PushEndpointPolicy } from "./pushEndpointGuard.js";

/**
 * Minimal fetch signature this module needs. Defined locally so control-plane
 * doesn't take a dependency on the LLM-providers package just for a fetch type
 * (the shape happens to match `@flagship/llm-providers`'s `FetchLike`; the body
 * union covers binary surfaces like RFC 8291 encrypted Web Push).
 */
export type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array | ArrayBuffer;
    redirect?: "follow" | "manual" | "error";
  },
) => Promise<{ ok: boolean; status: number; text(): Promise<string>; json(): Promise<unknown> }>;

export interface PushBridgeConfig {
  apns?: {
    keyId: string;
    teamId: string;
    privateKeyPem: string;
    bundleId: string;
    host?: string;
  };
  fcm?: {
    serviceAccountJson: string;
    projectId: string;
  };
  webpush?: {
    /** PKCS8 ES256 private key the Worker uses to sign VAPID JWTs. */
    vapidPrivateKeyPem: string;
    /** Uncompressed P-256 public key (65 bytes), base64url-encoded. */
    vapidPublicKeyB64Url: string;
    /** mailto: URI required by VAPID `sub` claim. */
    contact: string;
  };
  /** Extra hosts no Web Push / UnifiedPush endpoint may name (the deployment's own apexes). */
  endpointPolicy?: PushEndpointPolicy;
  fetchImpl?: FetchLike;
  /** Wall-clock for token caching. Tests inject. */
  now?: () => number;
}

export type PushTargetPlatform = "apns" | "fcm" | "webpush" | "unifiedpush";

export interface PushTarget {
  tokenId: string;
  platform: PushTargetPlatform;
  providerToken: string;
  pushSealKeyHex?: string;
}

export function pushTargetForToken(token: PushTokenRecord): PushTarget {
  const { tokenId, platform, providerToken } = token;
  const target: PushTarget = { tokenId, platform, providerToken };
  // Older browser registrations advertised keys whose seeds the browser discarded.
  if ((platform !== "webpush" || webPushSealAdvertised(providerToken)) && /^[0-9a-f]{64}$/.test(token.deviceId)
    && /^[0-9a-f]{2432}$/.test(token.pushX25519PubHex)
    && isPushSealKey(hexToBytes(token.pushX25519PubHex))) {
    target.pushSealKeyHex = token.pushX25519PubHex;
  }
  return target;
}

function providerTarget(token: PushTarget | PushTokenRecord): PushTarget {
  if ("deviceId" in token) return pushTargetForToken(token);
  const { tokenId, platform, providerToken, pushSealKeyHex } = token;
  return { tokenId, platform, providerToken, ...(pushSealKeyHex ? { pushSealKeyHex } : {}) };
}

export interface PushFanoutResult {
  ok: boolean;
  sent: number;
  failed: number;
}

/**
 * Build a `forwardToProviders` impl bound to the supplied credentials.
 * The function is what `handlePushRelay` calls — opaque sealed payload
 * goes in, fanout count out.
 *
 * Failure semantics: at-least-one-success returns ok:true. All
 * failures returns ok:false with the failed count. Per-target errors
 * are not surfaced to the caller — push errors should not leak token
 * registration state.
 */
/**
 * Workers' fetch throws "Illegal invocation" when called as a method of another object (`args.fetchImpl(...)`),
 * which is how every sender below calls it: wrap it so it is always called as a plain function.
 */
function plainFetch(f: FetchLike | undefined): FetchLike {
  const base = f ?? (globalThis.fetch as unknown as FetchLike);
  return (input, init) => base(input, init);
}

export function buildPushForwarder(cfg: PushBridgeConfig) {
  const fetchImpl = plainFetch(cfg.fetchImpl);
  const now = cfg.now ?? (() => Date.now());
  const apnsState: { token?: string; mintedAt?: number } = {};
  const fcmState: { token?: string; expiresAt?: number } = {};

  return async function forwardToProviders(args: {
    targets: PushTarget[];
    category: string;
    sealedPayloadHex: string;
    /**
     * Optional plaintext payload, used by the Web Push path to encrypt
     * via RFC 8291 so the SW can show server-specific notification
     * text. APNs and FCM ride the existing sealed-payload pattern
     * (encrypted by the daemon under the device's pushX25519Pub).
     */
    webpushPayloadBytes?: Uint8Array;
    /**
     * Optional NON-SECRET discrete fields echoed verbatim into the APNs
     * `userInfo` and the FCM `data` map. Use ONLY for display signals
     * that carry no user content — e.g. the demo-provisioning phase
     * (username + public demo FQDN + phase string). Most categories
     * leave this unset and ride the category-only wake pattern (the
     * device opens the app + fetches specifics). The phone's push
     * handler reads these keys directly so the install-progress Live
     * Activity / notification can advance without a round-trip.
     */
    displayData?: Record<string, string>;
  }): Promise<PushFanoutResult> {
    let sent = 0;
    let failed = 0;
    await Promise.all(
      args.targets.map(async (t) => {
        try {
          const fields = { ...args.displayData, category: args.category };
          const recipient = t.pushSealKeyHex ? hexToBytes(t.pushSealKeyHex) : undefined;
          const sealed = recipient && t.platform !== "webpush"
            ? sealPushFields(recipient, t.tokenId, fields, now())
            : undefined;
          const displayData = sealed ?? args.displayData;
          if (t.platform === "apns" && cfg.apns) {
            await sendApns({
              cfg: cfg.apns,
              providerToken: t.providerToken,
              category: args.category,
              sealedPayloadHex: args.sealedPayloadHex,
              fetchImpl,
              now,
              state: apnsState,
              ...(displayData ? { displayData } : {}),
            });
            sent++;
            return;
          }
          if (t.platform === "fcm" && cfg.fcm) {
            await sendFcm({
              cfg: cfg.fcm,
              providerToken: t.providerToken,
              category: args.category,
              sealedPayloadHex: args.sealedPayloadHex,
              fetchImpl,
              now,
              state: fcmState,
              ...(displayData ? { displayData } : {}),
            });
            sent++;
            return;
          }
          if (t.platform === "webpush" && cfg.webpush) {
            const encoder = new TextEncoder();
            const payloadBytes = recipient
              ? encoder.encode(JSON.stringify({
                tokenId: t.tokenId,
                ...encodePushSeal(recipient, t.tokenId, args.webpushPayloadBytes ?? encoder.encode(JSON.stringify(fields)), now()),
              }))
              : args.webpushPayloadBytes;
            await sendWebpush({
              cfg: cfg.webpush,
              providerToken: t.providerToken,
              payloadBytes,
              fetchImpl,
              now,
              ...(cfg.endpointPolicy ? { policy: cfg.endpointPolicy } : {}),
            });
            sent++;
            return;
          }
          if (t.platform === "unifiedpush" && cfg.webpush) {
            await sendWebpush({
              cfg: cfg.webpush,
              providerToken: t.providerToken,
              payloadBytes: unifiedPushPayload(args.category, displayData),
              padTo: UNIFIEDPUSH_PAD_BLOCK,
              urgency: "high",
              fetchImpl,
              now,
              ...(cfg.endpointPolicy ? { policy: cfg.endpointPolicy } : {}),
            });
            sent++;
            return;
          }
          // unconfigured platforms count as failed.
          console.warn(`push ${t.platform}: not configured`);
          failed++;
        } catch (e) {
          // The provider's status and reason only (never the token): without it a dead push is invisible.
          console.warn(`push ${t.platform} failed: ${String(e instanceof Error ? e.message : e).replace(/[A-Za-z0-9_:-]{60,}/g, "…").slice(0, 300)}`);
          failed++;
        }
      }),
    );
    return { ok: sent > 0, sent, failed };
  };
}

/**
 * v1.2 Plan B Phase 5 — wrap a `forwardToProviders` impl into the
 * `V12PushFanout` shape that the re-pair / deviceDisconnect / totp
 * handlers expect. Marshals (title, body, deepLink, meta) into a
 * JSON plaintext for Web Push (RFC 8291) and leaves the APNs/FCM
 * sealed-payload hex empty — those platforms wake the device on
 * the category alone and the device opens the audit feed for
 * specifics.
 */
export function wrapForwarderAsV12Fanout(
  forwarder: ReturnType<typeof buildPushForwarder>,
): (args: {
  username: string;
  targets: Array<{
    tokenId: string;
    platform: PushTargetPlatform;
    providerToken: string;
  }>;
  payload: {
    category: string;
    title: string;
    body: string;
    deepLink: string;
    meta?: Record<string, string | number>;
  };
}) => Promise<void> {
  return async (args) => {
    const payloadJson = JSON.stringify({
      title: args.payload.title,
      body: args.payload.body,
      deepLink: args.payload.deepLink,
      ...(args.payload.meta ? { meta: args.payload.meta } : {}),
    });
    // String-coerce meta into displayData so APNs/FCM also carry the
    // discrete fields (the device's notification handler reads them
    // directly). meta is constrained to string|number, and the fields
    // used this way (provision-phase) are non-secret display signals.
    // title/body/deepLink ride along too so the FCM service can build a
    // notification without re-deriving copy.
    let displayData: Record<string, string> | undefined;
    if (args.payload.meta) {
      displayData = {
        title: args.payload.title,
        body: args.payload.body,
        deepLink: args.payload.deepLink,
      };
      for (const [k, v] of Object.entries(args.payload.meta)) {
        displayData[k] = String(v);
      }
    }
    await forwarder({
      targets: args.targets,
      category: args.payload.category,
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode(payloadJson),
      ...(displayData ? { displayData } : {}),
    });
  };
}

// ────────────────────────────────────────────────────────────────────
// APNs
// ────────────────────────────────────────────────────────────────────

const APNS_TOKEN_TTL_MS = 50 * 60_000; // refresh well under Apple's 60-min cap

/**
 * What iOS shows for a push. Without `aps.alert` iOS displays nothing while
 * the app is closed, and the app has no notification extension to fill one
 * in, so every category carries a fixed text. Fixed on purpose: it can name
 * no server, app or host, because Apple and .com both see it; the phone reads
 * the details from the box once it's open.
 */
const APNS_ALERTS: Record<string, { title: string; body: string }> = {
  "secret-request": { title: "Flagship", body: "A server is waiting for your approval." },
  "server-registered": { title: "Flagship", body: "A new server was added to your account." },
  "cert-alert": { title: "Flagship", body: "One of your servers needs your attention." },
  "app-access": { title: "Flagship", body: "One of your apps wants to reach the internet." },
  // The owner's outbound proxy fails (docs/outbound-proxy.md "Failure handling"): names no server or proxy.
  "outbound-proxy": { title: "Flagship", body: "One of your servers can't use its outbound proxy. Open Flagship to see why." },
  "invite-created": { title: "Flagship", body: "A device on your account invited someone to one of your apps." },
  // voi.ci Messages (docs/voici-and-messages.md §8.3): content-free, kinds `message` and `message-request`.
  messages: { title: "Flagship", body: "New message" },
  "page-drafts": { title: "Flagship", body: "A device on your account has changes waiting to be published on your page." },
  // An operator's notice or a suspension (docs/abuse-handling.md): names no app, page or reason.
  "abuse-notice": { title: "Flagship", body: "There is a notice about your Flagship account. Open Flagship to read it." },
  "access-lists": { title: "Flagship", body: "Pro ended, so your apps use one access list on all your servers again." },
  // voi.ci calls (docs/voici-calls.md §4) on a device without VoIP ringing (the China storefront, no CallKit):
  // the call can still be answered while it rings if the app is opened. Names no caller.
  "voici-call": { title: "Flagship", body: "Someone is calling you. Open Flagship to answer." },
  // A page owner ringing a caller back (docs/voici-calls.md): the caller's own app dials out. Names no one.
  "voici-ring": { title: "Flagship", body: "Someone is calling you. Open Flagship to answer." },
  // Another device removed this one from the account (docs/revocation-ui.md). The app checks with `.com` before
  // it erases anything; the push itself proves nothing.
  "device-removed": { title: "Flagship", body: "This device was removed from your Flagship account." },
  // An admin device changed the account key (docs/account-key-rotation.md); this device fetches and checks its
  // new key itself. Names no device and no account.
  "account-key-rotated": { title: "Flagship", body: "Your account key was changed. Open Flagship to keep using this device." },
  // A device signed in with the account key alone (a key file or cloud recovery's instant path). Names no device.
  "device-signed-in": { title: "Flagship", body: "A new device was added to your account with your key file or recovery." },
};
const APNS_ALERT_DEFAULT = { title: "Flagship", body: "Open Flagship to see what's new." };

/** A `kind` that rides another category's wake but reads differently. */
const APNS_KIND_ALERTS: Record<string, { title: string; body: string }> = {
  "share-start-up": { title: "Flagship", body: "A server shared with you is asking you to unlock it." },
  // voi.ci comments (docs/voici-and-messages.md §15.2): rides the messages category; names no post or commenter.
  comment: { title: "Flagship", body: "Someone commented on your page." },
};

export function apnsAlertFor(category: string, kind?: string): { title: string; body: string } {
  return (kind ? APNS_KIND_ALERTS[kind] : undefined) ?? APNS_ALERTS[category] ?? APNS_ALERT_DEFAULT;
}

/**
 * The same alert with `loc-key` set to the English sentence. iOS looks that key up in the app's own
 * Localizable.strings, so the notification appears in the language the phone uses (the strings are
 * entries of i18n/ios, kept in step by scripts/i18n-server.mjs); an app build that lacks the key, or a
 * language with no translation yet, shows the key itself, which is this same English sentence. The
 * server never learns the phone's language.
 */
export function apnsLocalizedAlertFor(category: string, kind?: string): { title: string; body: string; "loc-key": string } {
  const a = apnsAlertFor(category, kind);
  return { ...a, "loc-key": a.body };
}

/**
 * What a boot/unlock approval wake carries to APNs and FCM besides its
 * category: a fixed `kind` and the app link of the approvals list. Nothing
 * names the server, the account or what it asks for; the phone fetches and
 * re-verifies the pending requests from the mailbox once it's open.
 */
export function secretRequestDisplayData(apex = "flagshipserver.com"): Record<string, string> {
  return { kind: "secret-request", deepLink: appRouteLink("secret-requests", {}, apex) };
}

/** The push a device gets when another device removes it from the account (docs/revocation-ui.md). */
export const DEVICE_REMOVED_CATEGORY = "device-removed";

/**
 * The push a kept device gets when an admin device changed the account key (docs/account-key-rotation.md):
 * it fetches its delivery from `.com` and verifies it itself.
 */
export const ACCOUNT_KEY_ROTATED_CATEGORY = "account-key-rotated";

/**
 * Categories whose APNs push also asks iOS to wake the app in the background (`content-available`), so it can
 * ask `.com` at once rather than when the person next opens it. The alert stays: iOS may not wake a closed app.
 */
/**
 * The push the account's other devices get when a device signed in with the account key alone (a key file or cloud
 * recovery's instant path): content-free, it opens Trusted devices.
 */
export const DEVICE_SIGNED_IN_KIND = "device-signed-in";

/**
 * The push an account's devices get when its authorization state moved in a way they must look at (a recovery started,
 * was cancelled, voided or took effect, or a fork was seen; pq-suites.md §28, §32): content-free, the fixed `kind`
 * only. The device fetches the chain from `.com` and verifies it itself.
 */
export const AUTH_STATE_CATEGORY = "auth-state";

const APNS_BACKGROUND_WAKE = new Set([DEVICE_REMOVED_CATEGORY, ACCOUNT_KEY_ROTATED_CATEGORY, AUTH_STATE_CATEGORY]);

/**
 * Wake a removed device on its own push tokens. Content-free: the fixed `kind` only (Web Push gets the same
 * two fields as its payload). The device never acts on the push: it asks `.com`, which answers
 * `403 device-removed` to that device's own signed request or read token, and erases on that answer.
 */
export function buildDeviceRemovedNotifier(
  forwarder: ReturnType<typeof buildPushForwarder>,
): (targets: PushTarget[]) => Promise<void> {
  return async (targets) => {
    if (targets.length === 0) return;
    await forwarder({
      targets: targets.map(providerTarget),
      category: DEVICE_REMOVED_CATEGORY,
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode(JSON.stringify({ category: DEVICE_REMOVED_CATEGORY, kind: DEVICE_REMOVED_CATEGORY })),
      displayData: { kind: DEVICE_REMOVED_CATEGORY },
    });
  };
}

/** Wake every device of an account after an authorization-state event, content-free (the fixed `kind` only). */
export function buildAuthStateNotifier(
  forwarder: ReturnType<typeof buildPushForwarder>,
): (targets: PushTarget[]) => Promise<void> {
  return async (targets) => {
    if (targets.length === 0) return;
    await forwarder({
      targets: targets.map(providerTarget),
      category: AUTH_STATE_CATEGORY,
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode(JSON.stringify({ category: AUTH_STATE_CATEGORY, kind: AUTH_STATE_CATEGORY })),
      displayData: { kind: AUTH_STATE_CATEGORY },
    });
  };
}

/** Wake the devices an account key rotation kept, content-free (the fixed `kind` only). */
export function buildAccountKeyRotatedNotifier(
  forwarder: ReturnType<typeof buildPushForwarder>,
): (targets: PushTarget[]) => Promise<void> {
  return async (targets) => {
    if (targets.length === 0) return;
    await forwarder({
      targets: targets.map(providerTarget),
      category: ACCOUNT_KEY_ROTATED_CATEGORY,
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode(JSON.stringify({ category: ACCOUNT_KEY_ROTATED_CATEGORY, kind: ACCOUNT_KEY_ROTATED_CATEGORY })),
      displayData: { kind: ACCOUNT_KEY_ROTATED_CATEGORY },
    });
  };
}

/** Tell the account's other devices that a device signed in with the account key. Names no device or account. */
export function buildDeviceSignedInNotifier(
  forwarder: ReturnType<typeof buildPushForwarder>,
  apex = "flagshipserver.com",
): (targets: PushTarget[]) => Promise<void> {
  return async (targets) => {
    if (targets.length === 0) return;
    const deepLink = appRouteLink("account/devices", {}, apex);
    await forwarder({
      targets: targets.map(providerTarget),
      category: DEVICE_SIGNED_IN_KIND,
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode(JSON.stringify({ category: DEVICE_SIGNED_IN_KIND, kind: DEVICE_SIGNED_IN_KIND, deepLink })),
      displayData: { kind: DEVICE_SIGNED_IN_KIND, deepLink },
    });
  };
}

const APNS_PRODUCTION_HOST = "api.push.apple.com";
const APNS_SANDBOX_HOST = "api.sandbox.push.apple.com";

/**
 * One APNs POST. A development-signed build (Xcode Debug) registers sandbox tokens, which production APNs refuses
 * with 400 BadDeviceToken; the same key works on the sandbox host, so that one refusal is retried there. A configured
 * `host` other than production is used as is.
 */
async function postApns(fetchImpl: FetchLike, host: string | undefined, token: string, init: Parameters<FetchLike>[1]): Promise<{ status: number; ok: boolean; text: string; host: string }> {
  const first = host ?? APNS_PRODUCTION_HOST;
  let answeredBy = first;
  let r = await fetchImpl(`https://${first}/3/device/${token}`, init);
  let text = r.ok ? "" : await r.text();
  if (r.status === 400 && first === APNS_PRODUCTION_HOST && text.includes("BadDeviceToken")) {
    answeredBy = APNS_SANDBOX_HOST;
    r = await fetchImpl(`https://${APNS_SANDBOX_HOST}/3/device/${token}`, init);
    text = r.ok ? "" : await r.text();
  }
  return { status: r.status, ok: r.ok, text, host: answeredBy };
}

async function sendApns(args: {
  cfg: NonNullable<PushBridgeConfig["apns"]>;
  providerToken: string;
  category: string;
  sealedPayloadHex: string;
  fetchImpl: FetchLike;
  now: () => number;
  state: { token?: string; mintedAt?: number };
  displayData?: Record<string, string>;
}): Promise<void> {
  const { cfg, state, now } = args;
  if (!state.token || (state.mintedAt && now() - state.mintedAt > APNS_TOKEN_TTL_MS)) {
    state.token = await mintApnsJwt(cfg, now);
    state.mintedAt = now();
  }
  const category = args.displayData?.sealedPush ? "flagship-wake" : args.category;
  const apsBody: Record<string, unknown> = {
    alert: apnsLocalizedAlertFor(category, args.displayData?.kind),
    "mutable-content": 1,
    category,
    "thread-id": category,
  };
  if (APNS_BACKGROUND_WAKE.has(args.category)) apsBody["content-available"] = 1;
  // Non-secret display fields (e.g. provision-phase) ride at the top
  // level of the APNs payload so they land in `userInfo` for the
  // device's notification handler. iOS reads `info["phase"]` etc.
  const bodyObj: Record<string, unknown> = {
    aps: apsBody,
    "flagship-sealed": args.sealedPayloadHex,
  };
  if (args.displayData) {
    for (const [k, v] of Object.entries(args.displayData)) bodyObj[k] = v;
  }
  const body = JSON.stringify(bodyObj);
  if (args.displayData?.sealedPush && new TextEncoder().encode(body).length > 4096) throw new Error("sealed APNs payload too large");
  const r = await postApns(args.fetchImpl, cfg.host, args.providerToken, {
    method: "POST",
    headers: {
      authorization: `bearer ${state.token}`,
      "apns-push-type": "alert",
      "apns-topic": cfg.bundleId,
      "content-type": "application/json",
    },
    body,
  });
  if (!r.ok) throw new Error(`apns ${r.status}: ${r.text}`);
}

/**
 * iOS VoIP pushes for voi.ci calls (docs/voici-calls.md §4, §6): PushKit token, topic `<bundleId>.voip`, push type
 * `voip`, priority 10, expiring with the ring. iOS wakes the app, which must report the call to CallKit at once.
 * The payload names no caller: `flagship-call` carries the call id, the room host and the caller sealed to the inbox
 * key. Returns how many tokens Apple accepted; a 410 (token gone) is reported through `gone`.
 */
export function buildVoipPushSender(cfg: { apns: NonNullable<PushBridgeConfig["apns"]>; fetchImpl?: FetchLike; now?: () => number }) {
  const fetchImpl = plainFetch(cfg.fetchImpl);
  const now = cfg.now ?? (() => Date.now());
  const state: { token?: string; mintedAt?: number } = {};
  return async function sendVoip(tokens: string[], call: Record<string, string>, expiresAtSec: number, gone?: (token: string) => void): Promise<number> {
    if (!state.token || (state.mintedAt && now() - state.mintedAt > APNS_TOKEN_TTL_MS)) {
      state.token = await mintApnsJwt(cfg.apns, now);
      state.mintedAt = now();
    }
    let sent = 0;
    await Promise.all(
      tokens.map(async (t) => {
        try {
          const r = await postApns(fetchImpl, cfg.apns.host, t, {
            method: "POST",
            headers: {
              authorization: `bearer ${state.token}`,
              "apns-push-type": "voip",
              "apns-topic": `${cfg.apns.bundleId}.voip`,
              "apns-priority": "10",
              "apns-expiration": String(expiresAtSec),
              "content-type": "application/json",
            },
            body: JSON.stringify({ "flagship-call": call }),
          });
          if (r.ok) sent++;
          else {
            if (r.status === 410) gone?.(t);
            console.warn(`push voip failed: ${r.host} ${r.status} ${r.text.replace(/[A-Za-z0-9_:-]{60,}/g, "…").slice(0, 200)}`);
          }
        } catch (e) {
          // One token failing is not the call failing.
          console.warn(`push voip failed: ${String(e instanceof Error ? e.message : e).slice(0, 200)}`);
        }
      }),
    );
    return sent;
  };
}

async function mintApnsJwt(
  cfg: NonNullable<PushBridgeConfig["apns"]>,
  now: () => number,
): Promise<string> {
  const header = { alg: "ES256", kid: cfg.keyId };
  const payload = { iss: cfg.teamId, iat: Math.floor(now() / 1000) };
  const headerB64 = base64UrlEncodeStr(JSON.stringify(header));
  const payloadB64 = base64UrlEncodeStr(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = await es256Sign(signingInput, cfg.privateKeyPem);
  return `${signingInput}.${sig}`;
}

// ────────────────────────────────────────────────────────────────────
// FCM (HTTP v1)
// ────────────────────────────────────────────────────────────────────

async function sendFcm(args: {
  cfg: NonNullable<PushBridgeConfig["fcm"]>;
  providerToken: string;
  category: string;
  sealedPayloadHex: string;
  fetchImpl: FetchLike;
  now: () => number;
  state: { token?: string; expiresAt?: number };
  displayData?: Record<string, string>;
}): Promise<void> {
  const { cfg, state, now } = args;
  if (!state.token || !state.expiresAt || now() > state.expiresAt) {
    const minted = await mintFcmAccessToken(cfg, args.fetchImpl, now);
    state.token = minted.token;
    // Refresh 5 minutes before nominal expiry.
    state.expiresAt = now() + (minted.expiresInSec - 300) * 1000;
  }
  const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(cfg.projectId)}/messages:send`;
  // FCM `data` values MUST be strings. Merge the non-secret display
  // fields (e.g. provision-phase) so the Android FCM service can build a
  // phase-aware notification + advance its progress model directly.
  const data: Record<string, string> = {
    ...(args.displayData?.sealedPush ? {} : { category: args.category }),
    sealed: args.sealedPayloadHex,
    ...(args.displayData ?? {}),
  };
  const body = JSON.stringify({
    message: {
      token: args.providerToken,
      data,
      android: { priority: "HIGH" },
      apns: { headers: { "apns-priority": "10" } },
    },
  });
  if (args.displayData?.sealedPush && new TextEncoder().encode(JSON.stringify(data)).length > 4096)
    throw new Error("sealed FCM payload too large");
  const r = await args.fetchImpl(url, {
    method: "POST",
    headers: {
      authorization: `Bearer ${state.token}`,
      "content-type": "application/json",
    },
    body,
  });
  if (!r.ok) throw new Error(`fcm ${r.status}: ${await r.text()}`);
}

async function mintFcmAccessToken(
  cfg: NonNullable<PushBridgeConfig["fcm"]>,
  fetchImpl: FetchLike,
  now: () => number,
): Promise<{ token: string; expiresInSec: number }> {
  const sa = JSON.parse(cfg.serviceAccountJson) as {
    client_email: string;
    private_key: string;
    token_uri?: string;
  };
  const tokenUri = sa.token_uri ?? "https://oauth2.googleapis.com/token";
  const iat = Math.floor(now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: tokenUri,
    iat,
    exp: iat + 3600,
  };
  const headerB64 = base64UrlEncodeStr(JSON.stringify(header));
  const payloadB64 = base64UrlEncodeStr(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = await rs256Sign(signingInput, sa.private_key);
  const jwt = `${signingInput}.${sig}`;
  const r = await fetchImpl(tokenUri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${encodeURIComponent(jwt)}`,
  });
  if (!r.ok) throw new Error(`fcm token ${r.status}: ${await r.text()}`);
  const tok = (await r.json()) as { access_token: string; expires_in: number };
  return { token: tok.access_token, expiresInSec: tok.expires_in };
}

// ────────────────────────────────────────────────────────────────────
// UnifiedPush (Web Push to the endpoint the phone's distributor gave it)
// ────────────────────────────────────────────────────────────────────

export const UNIFIEDPUSH_PAD_BLOCK = 512;
const UNIFIEDPUSH_MAX_PLAINTEXT = 3072;

/**
 * The same `data` map FCM gets, as JSON, so the Android app handles both
 * transports with one code path. The sealed blob is left out: the app never
 * reads it, and it could outgrow one Web Push record. Display fields that
 * would overflow are dropped down to the category alone.
 */
export function unifiedPushPayload(category: string, displayData?: Record<string, string>): Uint8Array {
  const enc = new TextEncoder();
  const full = enc.encode(JSON.stringify(displayData?.sealedPush ? displayData : { ...displayData, category }));
  if (full.length <= UNIFIEDPUSH_MAX_PLAINTEXT) return full;
  if (displayData?.sealedPush) throw new Error("sealed UnifiedPush payload too large");
  const kind = displayData?.kind;
  return enc.encode(JSON.stringify(kind ? { kind, category } : { category }));
}

// ────────────────────────────────────────────────────────────────────
// Web Push (RFC 8030 + VAPID per RFC 8292)
// ────────────────────────────────────────────────────────────────────

/**
 * VAPID JWTs are scoped to a single push-service origin and are
 * cheap to mint (one ES256 sign), so we re-mint per send rather
 * than caching. Spec allows up to 24h validity but we use 12h to be
 * conservative against clock skew.
 */
const VAPID_JWT_TTL_SEC = 12 * 60 * 60;

/** TTL the push service holds the message for if the device is offline. */
const WEBPUSH_DEFAULT_TTL_SEC = 60 * 60; // 1 hour

/**
 * The webapp registered a `PushSubscription` whose `.endpoint` is the
 * URL we POST to. `providerToken` carries the JSON-stringified
 * subscription `{endpoint, keys: {p256dh, auth}}`. For empty-payload
 * pushes only the endpoint matters; the keys are kept for future
 * payload-encryption (RFC 8291) without re-registering the user.
 */
async function sendWebpush(args: {
  cfg: NonNullable<PushBridgeConfig["webpush"]>;
  providerToken: string;
  /** Optional plaintext payload (RFC 8291). When omitted, an empty push is sent. */
  payloadBytes?: Uint8Array;
  /** Pad the plaintext up to a multiple of this many bytes (RFC 8188 padding). */
  padTo?: number;
  urgency?: "very-low" | "low" | "normal" | "high";
  policy?: PushEndpointPolicy;
  fetchImpl: FetchLike;
  now: () => number;
}): Promise<void> {
  let sub: { endpoint?: unknown; keys?: { p256dh?: unknown; auth?: unknown } };
  try {
    sub = JSON.parse(args.providerToken);
  } catch {
    throw new Error("webpush providerToken is not valid JSON");
  }
  if (typeof sub.endpoint !== "string") {
    throw new Error("webpush providerToken missing valid endpoint URL");
  }
  const checked = checkPushEndpointUrl(sub.endpoint, args.policy);
  if (!checked.ok) throw new Error(`webpush endpoint refused: ${checked.reason}`);
  const endpointUrl = checked.url;
  const audience = `${endpointUrl.protocol}//${endpointUrl.host}`;
  const jwt = await mintVapidJwt({
    audience,
    contact: args.cfg.contact,
    privateKeyPem: args.cfg.vapidPrivateKeyPem,
    now: args.now,
  });

  // Two paths:
  //   - empty payload (no keys needed): no body, no Content-Encoding.
  //   - encrypted payload (RFC 8291): need subscription's p256dh + auth
  //     keys; encrypt with AES-128-GCM per RFC 8188 framing.
  let body: ArrayBuffer | null = null;
  const headers: Record<string, string> = {
    authorization: `vapid t=${jwt}, k=${args.cfg.vapidPublicKeyB64Url}`,
    ttl: String(WEBPUSH_DEFAULT_TTL_SEC),
  };
  if (args.urgency) headers.urgency = args.urgency;
  if (args.payloadBytes && args.payloadBytes.length > 0) {
    if (typeof sub.keys?.p256dh !== "string" || typeof sub.keys?.auth !== "string") {
      throw new Error("webpush payload requested but subscription missing p256dh/auth keys");
    }
    const encrypted = await encryptWebPushPayload(
      args.payloadBytes,
      base64UrlDecode(sub.keys.p256dh),
      base64UrlDecode(sub.keys.auth),
      args.padTo,
    );
    body = encrypted.body.buffer.slice(
      encrypted.body.byteOffset,
      encrypted.body.byteOffset + encrypted.body.byteLength,
    ) as ArrayBuffer;
    headers["content-encoding"] = "aes128gcm";
    headers["content-type"] = "application/octet-stream";
    headers["content-length"] = String(encrypted.body.length);
  } else {
    headers["content-length"] = "0";
  }

  const r = await args.fetchImpl(endpointUrl.href, {
    method: "POST",
    headers,
    redirect: "manual",
    ...(body ? { body } : {}),
  });
  // 201 Created = queued. 410/404 = subscription revoked client-side
  // (caller can prune); otherwise non-2xx is a generic failure.
  if (r.status === 410 || r.status === 404) {
    throw new WebPushGoneError();
  }
  if (!r.ok) throw new Error(`webpush ${r.status}: ${await r.text()}`);
}

class WebPushGoneError extends Error {
  constructor() {
    super("webpush 410: subscription gone (prune)");
  }
}

export type WebPushOutcome = "sent" | "gone" | "failed";

/**
 * One Web Push to one subscription (`providerToken` = `{endpoint, keys}` JSON), telling the caller whether the push
 * service says the subscription is gone (404/410), so it can delete it. voi.ci reply alerts use it
 * (voiciAlerts.ts); the account push tokens keep `buildPushForwarder`.
 */
export function buildWebPushSender(cfg: { webpush: NonNullable<PushBridgeConfig["webpush"]>; fetchImpl?: FetchLike; now?: () => number }) {
  const fetchImpl = plainFetch(cfg.fetchImpl);
  const now = cfg.now ?? (() => Date.now());
  return async (providerToken: string, payloadBytes?: Uint8Array): Promise<WebPushOutcome> => {
    try {
      await sendWebpush({ cfg: cfg.webpush, providerToken, ...(payloadBytes ? { payloadBytes } : {}), fetchImpl, now });
      return "sent";
    } catch (e) {
      return e instanceof WebPushGoneError ? "gone" : "failed";
    }
  };
}

// ────────────────────────────────────────────────────────────────────
// RFC 8291 (Web Push Message Encryption) + RFC 8188 (aes128gcm framing)
// ────────────────────────────────────────────────────────────────────

/**
 * Encrypt a Web Push payload per RFC 8291 / RFC 8188.
 *
 * Wire format (single record, max 4078 bytes plaintext):
 *   [salt(16) | rs(4 BE) | idlen(1) | server_eph_pub(65) | ciphertext+tag]
 *
 * Key derivation:
 *   1. Generate ephemeral P-256 keypair on the application server.
 *   2. ECDH shared = ECDH(eph_priv, ua_p256dh).
 *   3. IKM = HKDF-SHA256(salt=auth_secret, info="WebPush: info\0" || ua_p256dh || eph_pub, IKM_len=32, key=shared).
 *   4. CEK = HKDF-SHA256(salt=salt, info="Content-Encoding: aes128gcm\0", L=16, key=IKM).
 *   5. NONCE = HKDF-SHA256(salt=salt, info="Content-Encoding: nonce\0", L=12, key=IKM).
 *
 * Plaintext is appended with the per-record delimiter byte (0x02 for
 * the last record; this implementation is single-record so always
 * 0x02). No length-obfuscation padding for v1.
 */
export async function encryptWebPushPayload(
  plaintext: Uint8Array,
  uaP256dh: Uint8Array,        // 65-byte uncompressed P-256 pubkey
  authSecret: Uint8Array,      // 16-byte secret from subscription.keys.auth
  padTo?: number,
): Promise<{ body: Uint8Array }> {
  if (uaP256dh.length !== 65 || uaP256dh[0] !== 0x04) {
    throw new Error("ua p256dh must be 65-byte uncompressed P-256 pubkey");
  }
  if (authSecret.length !== 16) {
    throw new Error("auth secret must be 16 bytes");
  }
  // RFC 8188 single-record limit: rs - 16 (tag) - 1 (delimiter) bytes.
  // Default rs=4096, so 4079 plaintext.
  const RECORD_SIZE = 4096;
  if (plaintext.length > RECORD_SIZE - 17) {
    throw new Error(`plaintext too large (${plaintext.length} > ${RECORD_SIZE - 17})`);
  }

  // 1. Server ephemeral keypair. Some lib targets in this build don't
  // expose CryptoKeyPair / CryptoKey by name, so we let TS infer
  // through the SubtleCrypto surface and skip the named annotations.
  const ephKp = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const ephPubKey =
    "publicKey" in ephKp ? ephKp.publicKey : (ephKp as { publicKey: typeof ephKp }).publicKey;
  const ephPrivKey =
    "privateKey" in ephKp ? ephKp.privateKey : (ephKp as { privateKey: typeof ephKp }).privateKey;
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", ephPubKey));
  if (ephPub.length !== 65 || ephPub[0] !== 0x04) {
    throw new Error("unexpected ephemeral pubkey shape");
  }

  // 2. ECDH shared secret. Import the UA's pubkey as a CryptoKey.
  const uaKey = await crypto.subtle.importKey(
    "raw", uaP256dh,
    { name: "ECDH", namedCurve: "P-256" },
    false, [],
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: uaKey },
    ephPrivKey,
    256,
  );
  const shared = new Uint8Array(sharedBits);

  // 3. IKM per RFC 8291.
  const ikmInfo = concatBytes(
    new TextEncoder().encode("WebPush: info\0"),
    uaP256dh,
    ephPub,
  );
  const ikm = await hkdfSha256(authSecret, shared, ikmInfo, 32);

  // 4 + 5. CEK + NONCE per RFC 8188.
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdfSha256(
    salt,
    ikm,
    new TextEncoder().encode("Content-Encoding: aes128gcm\0"),
    16,
  );
  const nonce = await hkdfSha256(
    salt,
    ikm,
    new TextEncoder().encode("Content-Encoding: nonce\0"),
    12,
  );

  // Encrypt: plaintext || 0x02 (last-record delimiter) → AES-128-GCM.
  const paddedLength = padTo && padTo > 0
    ? Math.min(RECORD_SIZE - 16, Math.ceil((plaintext.length + 1) / padTo) * padTo)
    : plaintext.length + 1;
  const padded = new Uint8Array(paddedLength);
  padded.set(plaintext, 0);
  padded[plaintext.length] = 0x02;
  const aesKey = await crypto.subtle.importKey(
    "raw", cek,
    { name: "AES-GCM" },
    false, ["encrypt"],
  );
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, padded),
  );

  // Header per RFC 8188:
  //   salt(16) | rs(4 BE) | idlen(1) | keyid(idlen)  → followed by ciphertext.
  const header = new Uint8Array(16 + 4 + 1 + 65);
  header.set(salt, 0);
  // rs = 4096 (record size)
  header[16] = (RECORD_SIZE >>> 24) & 0xff;
  header[17] = (RECORD_SIZE >>> 16) & 0xff;
  header[18] = (RECORD_SIZE >>> 8) & 0xff;
  header[19] = RECORD_SIZE & 0xff;
  header[20] = 65; // idlen
  header.set(ephPub, 21);

  return { body: concatBytes(header, ciphertext) };
}

async function hkdfSha256(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    baseKey,
    length * 8,
  );
  return new Uint8Array(bits);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function base64UrlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function mintVapidJwt(args: {
  audience: string;
  contact: string;
  privateKeyPem: string;
  now: () => number;
}): Promise<string> {
  const header = { alg: "ES256", typ: "JWT" };
  const payload = {
    aud: args.audience,
    exp: Math.floor(args.now() / 1000) + VAPID_JWT_TTL_SEC,
    sub: args.contact,
  };
  const headerB64 = base64UrlEncodeStr(JSON.stringify(header));
  const payloadB64 = base64UrlEncodeStr(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = await es256Sign(signingInput, args.privateKeyPem);
  return `${signingInput}.${sig}`;
}

// ────────────────────────────────────────────────────────────────────
// JWT signing helpers (Web Crypto)
// ────────────────────────────────────────────────────────────────────

async function es256Sign(input: string, pkcs8Pem: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(pkcs8Pem),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(input),
  );
  return base64UrlEncodeBytes(new Uint8Array(sigBuf));
}

async function rs256Sign(input: string, pkcs8Pem: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(pkcs8Pem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(input),
  );
  return base64UrlEncodeBytes(new Uint8Array(sigBuf));
}

function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(body);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function base64UrlEncodeStr(s: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(s));
}

function base64UrlEncodeBytes(b: Uint8Array): string {
  let bin = "";
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
