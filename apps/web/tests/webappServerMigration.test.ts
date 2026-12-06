// Webapp client for "Migrate to a new server" (docs/server-migration.md).
//
// Contracts pinned here (Q01 P29c: the owner's orders are commands):
//   1. DEPOSIT SHAPES — start (`server.migrate`), confirm-ready / abort (`com.migration-control`) and freeze (the
//      `server.decommission` command) POST `{ command }` to the routes `.com` parses, signed by this device's
//      credential for the server ids the account's state lists.
//   2. SWK CONTRACT — the migration's attached new box gets the SWK of the MIGRATING serverDomain (DOTS derivation),
//      an unattached live migration DEFERS the deposit, and an unrelated pod derives normally.

import { describe, expect, it } from "vitest";
import {
  startMigration,
  fetchMigration,
  confirmMigrationReady,
  freezeMigration,
  abortMigration,
  migrationSwkServerId,
  migrationSteps,
  migrationWaitCopy,
  MIGRATE_LABEL,
  PRESEED_STUCK_MS,
} from "../public/webapp/lib/serverMigration.js";

function captureFetch(responses: Record<string, unknown> = {}) {
  const calls: Array<{ url: string; body: any }> = [];
  const fetchImpl = async (url: string, init?: { body?: string }) => {
    calls.push({ url, body: init?.body ? JSON.parse(init.body) : null });
    return {
      ok: true,
      status: 200,
      json: async () => responses[url] ?? { ok: true },
    };
  };
  return { calls, fetchImpl };
}

const SERVER = "home.alice.flagship.services";
const NEWBOX = "attic.alice.flagship.services";
const OLD_SID = "ab".repeat(32);
const NEW_SID = "cd".repeat(32);
const account = { accountId: "acct", authState: { body: { servers: [{ serverId: OLD_SID, domain: SERVER, stkEd: "aa".repeat(32) }, { serverId: NEW_SID, domain: NEWBOX, stkEd: "bb".repeat(32) }] } } };
const baseArgs = () => ({ serverDomain: SERVER });
const signer = (signed: any[]) => async (o: any) => {
  signed.push(o);
  return { op: o.op, serverId: o.serverId, payload: { ...o.payload, opId: "x" } };
};

describe("startMigration deposit", () => {
  it("signs server.migrate for the migrating server naming the target the account lists, and POSTs { command }", async () => {
    const { calls, fetchImpl } = captureFetch();
    const signed: any[] = [];
    const out = await startMigration(
      { ...baseArgs(), targetDomain: NEWBOX },
      { fetch: fetchImpl, origin: "https://c.example", accountSession: account, sign: signer(signed) },
    );
    expect(signed).toEqual([{ op: "server.migrate", serverId: OLD_SID, payload: { target: NEW_SID } }]);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`https://c.example/api/server/${SERVER}/migration`);
    expect(Object.keys(calls[0]!.body)).toEqual(["command"]);
    expect(calls[0]!.body.command.op).toBe("server.migrate");
    expect(out.ok).toBe(true);
  });

  it("refuses a target the account's state does not list, before signing anything", async () => {
    const { calls, fetchImpl } = captureFetch();
    const signed: any[] = [];
    await expect(
      startMigration({ ...baseArgs(), targetDomain: "ghost.alice.flagship.services" }, { fetch: fetchImpl, origin: "https://c.example", accountSession: account, sign: signer(signed) }),
    ).rejects.toThrow(/isn't in the account/);
    expect(signed).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it("a refusal carries .com's own sentence for the dialog", async () => {
    const fetchImpl = async () =>
      new Response(JSON.stringify({ error: "this server isn't backed up to your other servers yet" }), { status: 409 });
    const e = await startMigration(
      { ...baseArgs(), targetDomain: NEWBOX },
      { fetch: fetchImpl as never, origin: "https://c.example", accountSession: account, sign: signer([]) },
    ).catch((x: unknown) => x);
    const { boxErrorText } = await import("../public/webapp/lib/humanError.js");
    expect((e as { status: number }).status).toBe(409);
    expect(boxErrorText(e)).toBe("This server isn't backed up to your other servers yet.");
  });
});

describe("confirm-ready / abort control deposits", () => {
  it("confirm-ready signs com.migration-control for the migrating server and POSTs { command }", async () => {
    const { calls, fetchImpl } = captureFetch();
    const signed: any[] = [];
    await confirmMigrationReady(baseArgs(), { fetch: fetchImpl, origin: "https://c.example", accountSession: account, sign: signer(signed) });
    expect(signed).toEqual([{ op: "com.migration-control", serverId: "*", payload: { server: OLD_SID, action: "confirm-ready" } }]);
    expect(calls[0]!.url).toBe(`https://c.example/api/server/${SERVER}/migration/confirm-ready`);
    expect(Object.keys(calls[0]!.body)).toEqual(["command"]);
  });

  it("abort POSTs to /migration/abort with action=abort", async () => {
    const { calls, fetchImpl } = captureFetch();
    const signed: any[] = [];
    await abortMigration(baseArgs(), { fetch: fetchImpl, origin: "https://c.example", accountSession: account, sign: signer(signed) });
    expect(calls[0]!.url).toBe(`https://c.example/api/server/${SERVER}/migration/abort`);
    expect(signed[0].payload).toEqual({ server: OLD_SID, action: "abort" });
  });

  it("refuses a server the account's state does not list", async () => {
    const { calls, fetchImpl } = captureFetch();
    await expect(
      abortMigration(baseArgs(), { fetch: fetchImpl, origin: "https://c.example", accountSession: { accountId: "acct", authState: { body: { servers: [] } } }, sign: signer([]) }),
    ).rejects.toThrow(/isn't in the account/);
    expect(calls).toHaveLength(0);
  });
});

describe("freezeMigration — the server.decommission command, session-validated", () => {
  it("signs an after-migrate server.decommission command for the migrating server and posts { command }", async () => {
    const { calls, fetchImpl } = captureFetch();
    const signed: any[] = [];
    const out = await freezeMigration(
      { ...baseArgs(), session: { oldStkPubHex: "AA".repeat(32), disposition: "wipe-after-handoff" } },
      {
        fetch: fetchImpl, origin: "https://c.example", accountSession: account,
        sign: async (p: any) => { signed.push(p); return { op: "server.decommission", serverId: OLD_SID, payload: { ...p, opId: "x" } }; },
      },
    );
    expect(calls[0]!.url).toBe(`https://c.example/api/server/${SERVER}/migration/freeze`);
    expect(signed).toEqual([{ mode: "after-migrate" }]);
    expect(Object.keys(calls[0]!.body)).toEqual(["command"]);
    expect(calls[0]!.body.command.op).toBe("server.decommission");
    expect(calls[0]!.body.command.serverId).toBe(OLD_SID);
    expect(out.command.payload.mode).toBe("after-migrate");
  });

  it("refuses a server the account's state does not list, and a disposition that keeps the old box", async () => {
    const { calls, fetchImpl } = captureFetch();
    await expect(
      freezeMigration(
        { ...baseArgs(), session: { oldStkPubHex: "aa".repeat(32), disposition: "wipe-after-handoff" } },
        { fetch: fetchImpl, origin: "https://c.example", accountSession: { accountId: "acct", authState: { body: { servers: [] } } } },
      ),
    ).rejects.toThrow(/isn't in the account/);
    await expect(
      freezeMigration(
        { ...baseArgs(), session: { oldStkPubHex: "bb".repeat(32), disposition: "keep" } },
        { fetch: fetchImpl, origin: "https://c.example", accountSession: account },
      ),
    ).rejects.toThrow(/disposition/);
    expect(calls.length).toBe(0);
  });
});

describe("fetchMigration", () => {
  it("returns null on 404 (no session), the body otherwise", async () => {
    const f404 = async () => ({ ok: false, status: 404, json: async () => ({}) });
    expect(await fetchMigration(SERVER, { fetch: f404 as any, origin: "https://c" })).toBeNull();
    const fOk = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ phase: "initiated" }),
    });
    expect(await fetchMigration(SERVER, { fetch: fOk as any, origin: "https://c" })).toEqual({
      phase: "initiated",
    });
  });
});

describe("SWK contract — migrationSwkServerId", () => {
  const MIGRATING = "home.alice.flagship.services";
  const NEWPOD = "attic.alice.flagship.services";

  it("the attached new box derives the MIGRATING domain's SWK", async () => {
    const out = await migrationSwkServerId(
      { podDomain: NEWPOD.toUpperCase(), holds: [MIGRATING] },
      {
        fetchSession: async () => ({ phase: "provisioned", newServerDomain: NEWPOD }),
      },
    );
    expect(out).toEqual({ serverId: MIGRATING });
  });

  it("a live-but-unattached migration DEFERS the deposit", async () => {
    const out = await migrationSwkServerId(
      { podDomain: NEWPOD, holds: [MIGRATING] },
      { fetchSession: async () => ({ phase: "initiated", newServerDomain: null }) },
    );
    expect(out).toEqual({ defer: true });
  });

  it("an unrelated pod (a different box attached) derives normally", async () => {
    const out = await migrationSwkServerId(
      { podDomain: "other.alice.flagship.services", holds: [MIGRATING] },
      {
        fetchSession: async () => ({ phase: "provisioned", newServerDomain: NEWPOD }),
      },
    );
    expect(out).toBeNull();
  });

  it("the migrating box itself and a no-holds account derive normally", async () => {
    expect(
      await migrationSwkServerId({ podDomain: MIGRATING, holds: [MIGRATING] }, {}),
    ).toBeNull();
    expect(await migrationSwkServerId({ podDomain: NEWPOD, holds: [] }, {})).toBeNull();
  });

  it("an unreachable .com defers (never risks a wrong-name SWK)", async () => {
    const out = await migrationSwkServerId(
      { podDomain: NEWPOD, holds: [MIGRATING] },
      {
        fetchSession: async () => {
          throw new Error("offline");
        },
      },
    );
    expect(out).toEqual({ defer: true });
  });
});

describe("timeline mapping (the spec's 8 steps)", () => {
  const base = {
    phase: "provisioned",
    initiatedAt: 1000,
    attachedAt: 2000,
    preSeededAt: null,
    readyAt: null,
    freezeAt: null,
    finalDeltaAt: null,
    takenOverAt: null,
    abortedAt: null,
    oldClosedOutAt: null,
    done: false,
  };

  it("stamps map to done/active/pending in order", () => {
    const steps = migrationSteps(base, 3000);
    expect(steps.map((s: any) => s.state)).toEqual([
      "done",
      "done",
      "active",
      "pending",
      "pending",
      "pending",
      "pending",
      "pending",
    ]);
  });

  it("aborted sessions show no active step", () => {
    const steps = migrationSteps({ ...base, abortedAt: 2500 }, 3000);
    expect(steps.some((s: any) => s.state === "active")).toBe(false);
  });

  it("asks for the data move once the new box attached, never for peer backup", () => {
    const later = migrationWaitCopy(base, base.attachedAt + PRESEED_STUCK_MS + 1);
    expect(later).toMatch(/Move the data when you're ready/);
    expect(later).not.toMatch(/enable backup/i);
  });

  it("abort copy is honest — the old server stays active with its data", () => {
    expect(migrationWaitCopy({ ...base, abortedAt: 1 }, 2)).toMatch(
      /old server stays active with all its data/i,
    );
  });
});

describe("the server page's Backup / Migrate card", () => {
  it("holds only the backup and migrate buttons, under one title, before Update", async () => {
    const { readFileSync } = await import("node:fs");
    const { resolve } = await import("node:path");
    const src = readFileSync(resolve(__dirname, "../public/webapp/views/server-detail.js"), "utf8");
    expect(MIGRATE_LABEL).toBe("Migrate to a new server");
    const card = src.match(/<h2 class="mt-4">\$\{tr\("Backup \/ Migrate"\)\}<\/h2>\s*<div class="card" id="backup-migrate-card"[^>]*>([\s\S]*?)<\/div>/);
    expect(card).not.toBeNull();
    const inner = card![1]!;
    expect(inner).toContain('id="backup-start-btn"');
    expect(inner).toContain('id="migrate-start-btn"');
    expect(inner).toContain("${escapeHtml(MIGRATE_LABEL)}");
    expect(inner).not.toMatch(/<p\b/);
    expect(src).not.toContain('id="backup-card"');
    expect(src).not.toContain('id="migrate-card"');
    // The Software update card is built once (`updateSection`) and placed after Backup / Migrate, or at the top
    // under the "needs an update" banner (lib/updateRequired.js).
    expect(src.indexOf("Backup / Migrate")).toBeLessThan(src.indexOf('${updateRequiredBanner ? "" : updateSection}'));
    expect(src).toContain('${updateRequiredBanner ? updateSection : ""}');
  });

  it("Diagnostics opens straight on its controls, with no explainer", async () => {
    const { readFileSync } = await import("node:fs");
    const { resolve } = await import("node:path");
    const src = readFileSync(resolve(__dirname, "../public/webapp/views/server-detail.js"), "utf8");
    const card = src.match(/<div class="card" id="journal-card">\s*([\s\S]*?)<button id="journal-fetch-btn"/);
    expect(card).not.toBeNull();
    expect(card![1]).not.toMatch(/<p\b/);
  });
});
