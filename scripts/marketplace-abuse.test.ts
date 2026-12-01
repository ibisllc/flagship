import { describe, expect, it } from "vitest";
// @ts-expect-error plain .mjs
import { client, parseArgs, run } from "./marketplace-abuse.mjs";

describe("marketplace-abuse", () => {
  it("parses the verbs and refuses wrong arity", () => {
    expect(parseArgs(["takedown", "alice", "notes", "malware"]).args).toEqual(["alice", "notes", "malware"]);
    expect(() => parseArgs(["takedown", "alice"])).toThrow();
    expect(() => parseArgs(["nuke"])).toThrow();
  });

  it("sends the admin secret and the listing to the takedown route", async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    const fetchFn = async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      return new Response(JSON.stringify({ ok: true, resolvedReports: 2 }), { status: 200 });
    };
    const lines: string[] = [];
    await run(parseArgs(["takedown", "alice", "notes", "malware"]), client({ base: "https://x/", secret: "s", fetchFn }), (l: string) => lines.push(l));
    expect(seen[0]!.url).toBe("https://x/api/admin/marketplace/takedown");
    expect((seen[0]!.init.headers as Record<string, string>)["x-admin-secret"]).toBe("s");
    expect(JSON.parse(seen[0]!.init.body as string)).toEqual({ creator: "alice", slug: "notes", reason: "malware" });
    expect(lines[0]).toContain("2 report(s) closed");
  });
});
