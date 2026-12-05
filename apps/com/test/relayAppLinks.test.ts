// test-vectors/relay-app-links.json: the /remote link (and QR pipe v3's /join) carry their relay session in the
// fragment, which the browser never sends, so `.com` must route them on the path alone: both are
// app-link paths (the open-in-app page), and the AASA claims them without a query, or iOS would
// open a fragment link in Safari instead of the app.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { APP_LINK_PATHS } from "../src/route.js";

const ROOT = join(__dirname, "..", "..", "..");
const V = JSON.parse(readFileSync(join(ROOT, "test-vectors", "relay-app-links.json"), "utf8")) as {
  remote: { build: string; valid: string[] };
};
const AASA = JSON.parse(readFileSync(join(ROOT, "apps/web/public/.well-known/apple-app-site-association"), "utf8")) as {
  applinks: { details: { components: { "/": string; "?"?: unknown }[] }[] };
};

describe("relay app links", () => {
  it("the built links keep the session out of the query", () => {
    for (const link of [V.remote.build, "https://flagshipserver.com/join#v=3&c=enrol&s=AAAAAAAAAAAAAAAAAAAAAA&k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]) {
      const u = new URL(link);
      expect(u.search).toBe("");
      expect(u.hash.length).toBeGreaterThan(1);
      expect(APP_LINK_PATHS.has(u.pathname)).toBe(true);
    }
  });

  it("every https form is an app-link path the AASA claims without a query", () => {
    const components = AASA.applinks.details.flatMap((d) => d.components);
    for (const link of [...V.remote.valid, V.remote.build.replace(/\/remote#.*/, "/join#v=3")].filter((l) => l.startsWith("https://"))) {
      const path = new URL(link).pathname;
      expect(APP_LINK_PATHS.has(path), link).toBe(true);
      const claim = components.find((c) => c["/"] === path);
      expect(claim, link).toBeDefined();
      expect(claim?.["?"], link).toBeUndefined();
    }
  });
});
