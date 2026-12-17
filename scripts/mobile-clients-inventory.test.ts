/**
 * Every HTTP client the mobile apps build (SECURITY-HARDENING-PLAN.md 7.1): a client that can reach
 * a box must come from the pinning factory, so a new one cannot quietly skip the pin. Adding a raw
 * `OkHttpClient()` or `URLSession(...)` needs a line here saying why it never talks to a box.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = new URL("..", import.meta.url).pathname;
const DIRS = [
  "apps/mobile/android/app/src/main",
  "apps/mobile/android/wear/src/main",
  "apps/mobile/ios/Sources",
  "apps/mobile/ios/App/Sources",
  "apps/mobile/shared/Sources",
];

function walk(dir: string): string[] {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names.flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : /\.(kt|swift)$/.test(n) ? [p] : [];
  });
}

const CONSTRUCT = /\bOkHttpClient\s*\(\s*\)|\bOkHttpClient\.Builder\s*\(\s*\)|\bURLSession\s*\(|URLSession\.shared/;

/** file (relative) -> why a raw client there never carries a box request */
const ALLOWED: Record<string, string> = {
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/HttpClientFactory.kt": "the one factory: pin verifier + interceptor are installed here",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/SecurityNoticeCenter.kt": "anonymous GET to the control apex for signed notices",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/HttpTransport.kt": "default for control-apex transports; box clients are given the factory's client",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/QrRelayClient.kt": "default for the control apex's QR relay",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/BuilderPairClient.kt": "default for the control apex's pairing endpoints",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/pq/QrRelayV3.kt": "default for the control apex's QR pipe v3 relay (Join, Add a device)",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/pq/AuthStateClient.kt": "default for the control apex's authorization-state routes",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/api/PhoneAlertClient.kt": "default for the control apex's alert inbox",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/builder/iso/OkHttpBuilderHttp.kt": "downloads installer media from the public mirrors",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/builder/iso/ArtifactPreflight.kt": "HEAD to the control apex for the box-release manifest before a burn; never a box",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/viewmodels/PeerRestoreSources.kt": "reads one record from the control apex",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/RescueTransport.kt": "the rescue connection to the owner's own box on the LAN: it trusts the box's pinned KEY, not the CA pin the factory enforces (accepts any certificate only to read its hash, then requires the signed hello to name it, then that exact hash)",
  "apps/mobile/ios/Sources/FlagshipUI/Services/RescueTransport.swift": "the rescue connection to the owner's own box on the LAN: key-bound trust (certificate hash named by the signed hello), see the Android twin",
  "apps/mobile/shared/Sources/FlagshipAPI/Client/BoxCertPinning.swift": "the pinned session factory itself",
  "apps/mobile/shared/Sources/FlagshipAPI/Client/LanDirect.swift": "LAN session built with the pinning delegate",
  "apps/mobile/shared/Sources/FlagshipAPI/Client/UdpDirect.swift": "overlay udp-direct session built with the pinning delegate: requests go through a loopback forwarder into a QUIC stream to the box, whose outer key the STK binding names; the inner TLS is still checked against the box pin",
  "apps/mobile/shared/Sources/FlagshipAPI/Client/RelayFallback.swift": "relay session built with the pinning delegate; the other is the anonymous apex fetch",
  "apps/mobile/shared/Sources/FlagshipCore/SecurityNoticeCenter.swift": "anonymous GET to the control apex for signed notices",
  "apps/mobile/shared/Sources/FlagshipCore/AuthStateClient.swift": "the default transport for the control apex's auth-state, read-token and receipt-key routes (Q01 P07); never a box",
  "apps/mobile/ios/Sources/FlagshipUI/Services/RecoveredDeviceAdoption.swift": "reads the account's device list from the control apex with an account read token; never a box",
  "apps/mobile/ios/Sources/FlagshipUI/ViewModels/TrustOverrideViewModel.swift": "posts to the control apex",
  "apps/mobile/ios/Sources/FlagshipUI/ViewModels/ServerArchiveViewModels.swift": "reads one record from the control apex",
  "apps/mobile/ios/Sources/FlagshipUI/Notices/AccountGoneViews.swift": "the rename check: signed requests to the control apex only (Endpoints.controlBaseUrl); never a box",
  "apps/mobile/ios/Sources/FlagshipUI/ViewModels/RestoreCopiesModel.swift": "downloads a vault copy from the https URL the vault hands out (object storage, not a box); the file is sealed under the account's keys and opened only after it is fetched",
  "apps/mobile/ios/Sources/Flagship/PhoneEndpoint.swift": "the phone-route tunnel to the relay (wss only): visitors' TLS ends on the phone's own key and the claim is signed over a relay nonce, so the relay is never trusted with content",
  "apps/mobile/ios/Sources/FlagshipUI/ViewModels/PhoneRouteController.swift": "anonymous GET of the relay's endpoints from the control apex; the route tunnel itself checks the relay's pinned key",
  "apps/mobile/ios/Sources/FlagshipUI/Services/MessagesPhone.swift": "a draft to the account's own phone at its bare name (not a box); delivery counts only with an ack signed by a key holding the account's admin grant",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/voici/VoiciIntro.kt": "anonymous, cookie-less GET of the voi.ci intro promo from the control apex; never a box",
  "apps/mobile/ios/Sources/FlagshipUI/Screens/Messages/VoiciIntroSheet.swift": "anonymous GET of the voi.ci intro promo from the control apex; never a box",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/desk/DeskSession.kt": "a rep phone's requests to the control apex and voi.ci (its queue); callers connect in to it, it never calls a box",
  "apps/mobile/ios/Sources/FlagshipUI/Services/VoiciMedia.swift":"an ephemeral, cookie-less session for a post's link card on a third-party site; hosts under the data apex (boxes) are never fetched",
};

describe("mobile HTTP clients", () => {
  const found = new Map<string, number>();
  for (const d of DIRS) {
    for (const f of walk(join(ROOT, d))) {
      const text = readFileSync(f, "utf8").split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");
      const n = text.split("\n").filter((l) => CONSTRUCT.test(l)).length;
      if (n > 0) found.set(relative(ROOT, f), n);
    }
  }

  it("builds a raw client only in the places listed above", () => {
    const unlisted = [...found.keys()].filter((f) => !(f in ALLOWED));
    expect(unlisted, `a raw HTTP client was added; route it through the pinning factory or list why it never reaches a box:\n${unlisted.join("\n")}`).toEqual([]);
  });

  it("does not keep a listing for a file that no longer builds one", () => {
    const stale = Object.keys(ALLOWED).filter((f) => !found.has(f));
    expect(stale).toEqual([]);
  });

  it("gives the clients that talk to a box no default client of their own", () => {
    const base = join(ROOT, "apps/mobile/android/app/src/main/java/com/flagshipserver/app/api");
    for (const f of ["LiveScreensClient.kt", "LiveBuildClient.kt"]) {
      const text = readFileSync(join(base, f), "utf8");
      expect(text, f).not.toMatch(/val client: OkHttpClient = /);
    }
  });

  it("installs the pin verifier, the interceptor and the known-box rule in the one factory", () => {
    const f = readFileSync(join(ROOT, "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/HttpClientFactory.kt"), "utf8");
    expect(f).toContain("CertPinHostnameVerifier(CertPinRegistry.shared::pinFor, isKnownBox");
    expect(f).toContain("CertPinInterceptor(CertPinRegistry.shared::pinFor, isKnownBox");
    const ios = readFileSync(join(ROOT, "apps/mobile/ios/App/Sources/FlagshipApp.swift"), "utf8");
    expect(ios).toContain("BoxPinPolicy.install(isKnownBox:");
  });
});
