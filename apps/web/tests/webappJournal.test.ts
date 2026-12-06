// Owner diagnostics (Q01 P30): the webapp reads a server's journal with a `server.journal-read` command.
import { describe, expect, it } from "vitest";
import { fetchJournal, JOURNAL_MAX_LINES } from "../public/webapp/lib/journal.js";

const POD = "https://home.harry.flagship.services";
const session = { receipt: { raw: { r: 1 } }, authState: { body: { servers: [{ serverId: "ab".repeat(32), domain: "home.harry.flagship.services" }] } } };

describe("fetchJournal", () => {
  it("POSTs the signed command and the receipt to <pod>/api/journal and returns the lines", async () => {
    let captured: { url: string; body: any } | null = null;
    const f = async (url: string, init: RequestInit) => {
      captured = { url, body: JSON.parse(String(init.body)) };
      return { ok: true, json: async () => ({ ok: true, lines: ["a", "b"] }) } as Response;
    };
    const r = await fetchJournal({ baseUrl: POD, unit: "flagship-daemon", lines: 50 }, { fetch: f as never, session, sign: async (payload: unknown) => ({ op: "server.journal-read", payload }) });
    expect(captured!.url).toBe(`${POD}/api/journal`);
    expect(captured!.body.command).toEqual({ op: "server.journal-read", payload: { unit: "flagship-daemon", lines: 50 } });
    expect(captured!.body.receipt).toEqual({ r: 1 });
    expect(r).toEqual({ ok: true, unit: "flagship-daemon", lines: ["a", "b"] });
  });

  it("clamps lines to JOURNAL_MAX_LINES", async () => {
    let sent: any = null;
    await fetchJournal({ baseUrl: POD, lines: 99999 }, { fetch: (async () => ({ ok: true, json: async () => ({}) })) as never, session, sign: async (p: unknown) => ((sent = p), {}) });
    expect(sent.lines).toBe(JOURNAL_MAX_LINES);
  });

  it("refuses a server that is not in the account, and surfaces a non-200 with its status", async () => {
    await expect(fetchJournal({ baseUrl: "https://other.harry.flagship.services" }, { session, sign: async () => ({}) })).rejects.toThrow(/isn't in the account/);
    await expect(fetchJournal({ baseUrl: POD }, { fetch: (async () => ({ ok: false, status: 409, text: async () => "already-read" })) as never, session, sign: async () => ({}) })).rejects.toMatchObject({ code: "409" });
  });
});
