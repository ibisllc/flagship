import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  VoiciNameError,
  checkVoiciName,
  saveVoiciName,
  voiciNameKey,
  voiciNameProblem,
} from "../public/webapp/lib/voiciName.js";

const V = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../packages/protocol/test-vectors/voici-name/vectors.json"), "utf8"),
);
const signSessionCommand = async (_session: unknown, input: unknown) => input;
const deps = (extra = {}) => ({ signSessionCommand, origin: "https://flagshipserver.com", ...extra });

describe("webapp voici-name (shared vectors)", () => {
  it("the name rules give the pinned answers", () => {
    for (const n of V.names) {
      expect(voiciNameProblem(n.typed), n.typed).toBe(n.problem);
      if (n.problem === null) expect(voiciNameKey(n.typed), n.typed).toBe(n.key);
    }
  });

});

describe("webapp voici-name requests", () => {
  const reply = (status: number, body: unknown) => async () => ({ ok: status < 400, status, json: async () => body });

  it("saveVoiciName posts the signed order and returns the new link state", async () => {
    const calls: Array<{ url: string; init: any }> = [];
    const fetch = async (url: string, init: any) => (calls.push({ url, init }), { ok: true, status: 200, json: async () => ({ ok: true, link: { name: "party", held: 1 } }) });
    const link = await saveVoiciName({ username: "alice", serviceId: "alice--party", name: "Party-Time" }, deps({ fetch }));
    expect(link).toEqual({ name: "party", held: 1 });
    expect(calls[0]!.url).toBe("https://flagshipserver.com/api/users/alice/apps/alice--party/voici-name");
    expect(JSON.parse(calls[0]!.init.body).command).toEqual({
      op: "com.voici-name", payload: { ref: "alice--party", name: "party-time", change: "claim" },
    });
    await saveVoiciName({ username: "alice", serviceId: "alice--party", name: "" }, deps({ fetch }));
    expect(JSON.parse(calls[1]!.init.body).command.payload).toEqual({ ref: "alice--party", name: "", change: "release" });
  });

  it("a refusal throws with its code and data", async () => {
    const fetch = reply(409, { error: "x", code: "dibs", domain: "nike.com", until: 5 });
    await expect(saveVoiciName({ username: "alice", serviceId: "alice--party", name: "nike" }, deps({ fetch }))).rejects.toMatchObject({
      status: 409,
      code: "dibs",
      data: { domain: "nike.com", until: 5 },
    });
    expect(new VoiciNameError(429, { code: "change-limit", nextChangeAt: 9 }).data.nextChangeAt).toBe(9);
  });

  it("checkVoiciName asks the account's check route with the service and the lower-cased name", async () => {
    const seen: string[] = [];
    const accountReadFetch = async (url: string) => (seen.push(url), { ok: true, status: 200, json: async () => ({ status: "available" }) });
    expect(await checkVoiciName({ username: "alice", serviceId: "alice--party", name: "Party-Time" }, deps({ accountReadFetch }))).toEqual({ status: "available" });
    expect(seen[0]).toBe("https://flagshipserver.com/api/users/alice/voici-name-check?name=party-time&service=alice--party");
  });
});
