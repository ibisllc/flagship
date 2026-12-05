// The owner's server order on the webapp (docs/server-order.md; Q01 P29: a `server.order` command v1 deposited in
// `.com`'s box command lane): saving (deposit, put back on failure, demo kept local), the order `.com` returns, Home
// ranking with the Leader badge and "standing in", handing the command to the online boxes, and Make leader on a
// server's page moving the server to the top of Home.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

class MemStorage {
  private m = new Map<string, string>();
  getItem(k: string) {
    return this.m.has(k) ? this.m.get(k)! : null;
  }
  setItem(k: string, v: string) {
    this.m.set(k, String(v));
  }
  removeItem(k: string) {
    this.m.delete(k);
  }
  clear() {
    this.m.clear();
  }
  key(i: number) {
    return [...this.m.keys()][i] ?? null;
  }
  get length() {
    return this.m.size;
  }
}

async function load(rel: string) {
  return import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", rel)).href);
}

const USER = "plucky-avocet";
const ACCOUNT = "ac".repeat(16);
const [A, B, C] = ["a1".repeat(32), "b2".repeat(32), "c3".repeat(32)];
const SID: Record<string, string> = { [A]: "1a".repeat(32), [B]: "2b".repeat(32), [C]: "3c".repeat(32) };
const STATE = { body: { accountId: ACCOUNT, version: 2, servers: [A, B, C].map((stk) => ({ serverId: SID[stk], stkEd: stk, domain: `x${stk.slice(0, 4)}.${USER}.flagship.services` })) } };
/** A stand-in for the signed command: the box and `.com` verify; the webapp only builds the payload. */
const fakeSign = vi.fn(async (payload: Record<string, unknown>) => ({ v: 1, op: "server.order", accountId: ACCOUNT, serverId: "*", payload: { ...payload, opId: "00".repeat(16) }, nonce: "11".repeat(16), issuedAt: NOW, expiresAt: NOW + 60_000 }));
const orderWire = (stks: string[], issuedAt: number) => ({ command: { op: "server.order", accountId: ACCOUNT, payload: { order: stks.map((s) => SID[s]) }, issuedAt } });
const HOME3 = `home3.${USER}.flagship.services`;
const LETICIA = `leticia.${USER}.flagship.services`;
const OFFICE = `office.${USER}.flagship.services`;
const NOW = 1_760_000_000_000;

const pod = (fqdn: string, stk: string, registeredAt: number, liveness = "live") => ({
  serverDomain: fqdn,
  identityPubKey: stk,
  registeredAt,
  liveness,
  lastReported: NOW,
});

const ok = (body: unknown = { ok: true }) => ({ ok: true, status: 200, json: async () => body }) as unknown as Response;
const fail = (status: number, error: string) => ({ ok: false, status, json: async () => ({ error }) }) as unknown as Response;

beforeEach(async () => {
  (globalThis as { localStorage?: unknown }).localStorage = new MemStorage();
  (globalThis as { document?: unknown }).document = { getElementById: () => null, addEventListener: () => {}, removeEventListener: () => {} };
  const { _resetServerOrdersForTests } = await load("lib/serverOrder.js");
  _resetServerOrdersForTests();
  const { getSession } = await load("lib/state.js");
  Object.assign(getSession(), { username: USER, accountId: ACCOUNT, authState: STATE, umk: null, adminRootSeed: null });
});

afterEach(() => {
  delete (globalThis as { document?: unknown }).document;
});

describe("saving the order", () => {
  it("deposits a server.order naming the serverIds and keeps it", async () => {
    const { saveServerOrder, currentServerOrder } = await load("lib/serverOrder.js");
    const fetch = vi.fn(async () => ok());
    await saveServerOrder({ stks: [B, A] }, { fetch, comBase: "https://com", now: () => NOW, sign: fakeSign, demo: false });
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`https://com/api/accounts/${ACCOUNT}/box-commands`);
    const body = JSON.parse(String(init.body));
    expect(body.command.op).toBe("server.order");
    expect(body.command.payload.order).toEqual([SID[B], SID[A]]);
    expect(currentServerOrder()).toEqual([B, A]);
  });

  it("puts the previous order back when the deposit is refused, with the reason", async () => {
    const { saveServerOrder, currentServerOrder, rememberServerOrder } = await load("lib/serverOrder.js");
    rememberServerOrder(USER, orderWire([A, B], 5));
    const fetch = vi.fn(async () => ({ ok: false, status: 403, json: async () => ({ code: "bad-signature" }) }) as unknown as Response);
    await expect(saveServerOrder({ stks: [B, A] }, { fetch, comBase: "https://com", sign: fakeSign, demo: false })).rejects.toThrow(/refused/);
    expect(currentServerOrder()).toEqual([A, B]);
  });

  it("refuses an order naming a server the account's state does not list, and puts the order back", async () => {
    const { saveServerOrder, currentServerOrder } = await load("lib/serverOrder.js");
    const fetch = vi.fn();
    await expect(saveServerOrder({ stks: ["dd".repeat(32)] }, { fetch, sign: fakeSign, demo: false })).rejects.toThrow(/isn't in the account/);
    expect(fetch).not.toHaveBeenCalled();
    expect(currentServerOrder()).toEqual([]);
  });

  it("keeps a demo account's order on this browser only", async () => {
    const { saveServerOrder, currentServerOrder } = await load("lib/serverOrder.js");
    const fetch = vi.fn();
    const out = await saveServerOrder({ stks: [B, A] }, { fetch, demo: true });
    expect(out.local).toBe(true);
    expect(fetch).not.toHaveBeenCalled();
    expect(currentServerOrder()).toEqual([B, A]);
  });

  it("takes the newest order `.com` returns and ignores an older one or another account's", async () => {
    const { rememberServerOrder, currentServerOrder } = await load("lib/serverOrder.js");
    rememberServerOrder(USER, orderWire([A, B], 10));
    rememberServerOrder(USER, orderWire([B, A], 5));
    expect(currentServerOrder()).toEqual([A, B]);
    rememberServerOrder(USER, orderWire([C, A], 11));
    expect(currentServerOrder()).toEqual([C, A]);
    rememberServerOrder(USER, { command: { ...orderWire([B], 99).command, accountId: "ff".repeat(16) } });
    expect(currentServerOrder()).toEqual([C, A]);
  });
});

describe("the leader follows the order", () => {
  it("is the first server in the order that's online, and returns when it's back", async () => {
    const { leaderOf } = await load("lib/appPlacement.js");
    const pods = [pod(HOME3, A, 1), pod(LETICIA, B, 2), pod(OFFICE, C, 3)];
    expect(leaderOf(pods, [], NOW)).toBe(HOME3);
    expect(leaderOf(pods, [C, B], NOW)).toBe(OFFICE);
    const officeDown = [pod(HOME3, A, 1), pod(LETICIA, B, 2), pod(OFFICE, C, 3, "unreachable")];
    expect(leaderOf(officeDown, [C, B], NOW)).toBe(LETICIA);
  });

  it("Home badges only the leader, says who it stands in for, and numbers nothing", async () => {
    const { registeredEntries } = await load("views/home.js");
    const { rankByServerOrder } = await load("lib/serverOrder.js");
    const rows = [
      { server: { serverId: OFFICE }, pod: pod(OFFICE, C, 3, "unreachable"), bucket: "offline" },
      { server: { serverId: HOME3 }, pod: pod(HOME3, A, 1), bucket: "online" },
      { server: { serverId: LETICIA }, pod: pod(LETICIA, B, 2), bucket: "online" },
    ];
    const ranked = rankByServerOrder(rows, [C, B, A], (r: (typeof rows)[number]) => ({
      stk: r.pod.identityPubKey,
      birthDate: r.pod.registeredAt,
      domain: r.server.serverId,
    }));
    const entries = registeredEntries(ranked);
    expect(entries.map((e: { fields: { fqdn: string } }) => e.fields.fqdn)).toEqual([OFFICE, LETICIA, HOME3]);
    for (const e of entries as Array<{ html: string }>) {
      expect(e.html).not.toMatch(/#\d/);
      expect(e.html).not.toContain("Next in line");
      expect(e.html).toContain("fs-listrow-title-icon");
      expect(e.html).toContain("js-order-handle");
      expect(e.html).toContain("js-order-up");
      expect(e.html).toContain("js-order-down");
      expect(e.html).not.toContain("fs-listrow-icon--");
    }
    expect(entries[0].html).not.toContain("data-order-leader");
    expect(entries[1].html).toContain("data-order-leader");
    expect(entries[1].html).toContain("standing in for office");
    expect(entries[2].html).not.toContain("data-order-leader");
    // The handle is the row's first element, ahead of the name.
    const html = entries[1].html as string;
    expect(html.indexOf("js-order-handle")).toBeLessThan(html.indexOf("fs-listrow-body"));
  });

  it("a device that can't sign the order sees it without the controls to change it", async () => {
    const { registeredEntries } = await load("views/home.js");
    const { SERVER_ORDER_ADMIN_ONLY } = await load("lib/serverOrder.js");
    const rows = [
      { server: { serverId: HOME3 }, pod: pod(HOME3, A, 1), bucket: "online" },
      { server: { serverId: LETICIA }, pod: pod(LETICIA, B, 2), bucket: "online" },
    ];
    const entries = registeredEntries(rows, { canReorder: false });
    for (const e of entries as Array<{ html: string; orderStk: string }>) {
      expect(e.html).not.toContain("js-order-handle");
      expect(e.html).not.toContain("js-order-up");
      expect(e.orderStk).toBe("");
    }
    // The leader still wears its badge.
    expect(entries[0].html).toContain("data-order-leader");
    expect(SERVER_ORDER_ADMIN_ONLY).toBe("Only an admin device can change the server order.");
  });

  it("skips pending and revoked servers when saying who the leader stands in for", async () => {
    const { registeredEntries } = await load("views/home.js");
    const rows = [
      { server: { serverId: OFFICE, revoked: { reason: "lost", at: 1 } }, pod: { ...pod(OFFICE, C, 3, "unreachable"), revokedAt: 1 }, bucket: "offline" },
      { server: { serverId: LETICIA }, pod: pod(LETICIA, B, 2, "never"), bucket: "pending" },
      { server: { serverId: HOME3 }, pod: pod(HOME3, A, 1), bucket: "online" },
    ];
    const entries = registeredEntries(rows);
    expect(entries[2].html).toContain("data-order-leader");
    expect(entries[2].html).not.toContain("standing in for");
    // A revoked server can't be dragged into the order.
    expect(entries[0].orderStk).toBe("");
  });

  it("keeps the Leader badge gray until the leader holds the order on screen", async () => {
    const { registeredEntries } = await load("views/home.js");
    const rows = (acked?: number) => [
      { server: { serverId: HOME3 }, pod: { ...pod(HOME3, A, 1), ...(acked ? { orderIssuedAt: acked } : {}) }, bucket: "online" },
      { server: { serverId: LETICIA }, pod: pod(LETICIA, B, 2), bucket: "online" },
    ];
    const pending = registeredEntries(rows(), { orderIssuedAt: 50 })[0].html;
    expect(pending).toContain("data-order-leader-pending");
    expect(pending).toContain('title="Leader, waiting for the server to confirm"');
    expect(pending).not.toContain("pill ok\" data-order-leader");
    expect(registeredEntries(rows(49), { orderIssuedAt: 50 })[0].html).toContain("data-order-leader-pending");
    const confirmed = registeredEntries(rows(50), { orderIssuedAt: 50 })[0].html;
    expect(confirmed).toContain('class="pill ok" data-order-leader');
    expect(confirmed).not.toContain("data-order-leader-pending");
    expect(registeredEntries(rows(), { orderIssuedAt: 0 })[0].html).not.toContain("data-order-leader-pending");
    expect(registeredEntries(rows(50), { orderIssuedAt: 50, dragging: true })[0].html).toContain("data-order-leader-pending");
  });

  it("isLeaderConfirmed: no drag, and no order or the leader holds it", async () => {
    const { isLeaderConfirmed } = await load("lib/serverOrder.js");
    expect(isLeaderConfirmed({})).toBe(true);
    expect(isLeaderConfirmed({ orderIssuedAt: 0, leaderOrderIssuedAt: null })).toBe(true);
    expect(isLeaderConfirmed({ dragging: true })).toBe(false);
    expect(isLeaderConfirmed({ orderIssuedAt: 10, leaderOrderIssuedAt: null })).toBe(false);
    expect(isLeaderConfirmed({ orderIssuedAt: 10, leaderOrderIssuedAt: 9 })).toBe(false);
    expect(isLeaderConfirmed({ orderIssuedAt: 10, leaderOrderIssuedAt: 10 })).toBe(true);
    expect(isLeaderConfirmed({ orderIssuedAt: 10, leaderOrderIssuedAt: 11 })).toBe(true);
  });
});

describe("dragging on Home", () => {
  const pods = [pod(HOME3, A, 1), pod(LETICIA, B, 2), pod(OFFICE, C, 3)];
  const rows = pods.map((p) => ({ server: { serverId: p.serverDomain }, pod: p, bucket: "online" }));

  it("shows the draft while dragging, labels included, and saves it on the drop", async () => {
    const home = await load("views/home.js");
    home._setHomeServersForTests(rows, { demo: true });
    const drag = home._orderDragForTests;
    expect(drag.start(A)).toBe(true);
    drag.moveTo([B, C, A]);
    expect(drag.state().draft).toEqual([B, C, A]);
    expect(home.homeOrderView()).toEqual([
      { fqdn: LETICIA, leader: true },
      { fqdn: OFFICE, leader: false },
      { fqdn: HOME3, leader: false },
    ]);
    drag.end(true);
    await vi.waitFor(() => expect(drag.state().saving).toBe(false));
    expect(drag.state()).toMatchObject({ draft: null, dragging: "" });
    expect(home.homeOrderStks()).toEqual([B, C, A]);
    expect(home.homeOrderView()[0]).toEqual({ fqdn: LETICIA, leader: true });
  });

  it("a cancelled drag or a drop where nothing moved leaves no draft", async () => {
    const home = await load("views/home.js");
    home._setHomeServersForTests(rows, { demo: true });
    const drag = home._orderDragForTests;
    drag.start(A);
    drag.moveTo([B, A, C]);
    drag.end(false);
    expect(drag.state()).toMatchObject({ draft: null, dragging: "" });
    expect(home.homeOrderStks()).toEqual([A, B, C]);
    drag.start(B);
    drag.moveTo([B, A, C]);
    drag.moveTo([A, B, C]);
    drag.end(true);
    expect(drag.state()).toMatchObject({ draft: null, dragging: "", saving: false });
    expect(home.homeOrderStks()).toEqual([A, B, C]);
  });

  it("a failed save puts the committed order back with no draft left", async () => {
    const home = await load("views/home.js");
    const { getSession } = await load("lib/state.js");
    home._setHomeServersForTests(rows, { demo: false });
    getSession().umk = null;
    const drag = home._orderDragForTests;
    drag.start(C);
    drag.moveTo([C, A, B]);
    drag.end(true);
    await vi.waitFor(() => expect(drag.state().saving).toBe(false));
    expect(drag.state().draft).toBeNull();
    expect(home.homeOrderStks()).toEqual([A, B, C]);
    expect(home.homeOrderView()[0]).toEqual({ fqdn: HOME3, leader: true });
  });

  it("only one drag runs at a time", async () => {
    const home = await load("views/home.js");
    home._setHomeServersForTests(rows, { demo: true });
    const drag = home._orderDragForTests;
    drag.start(A);
    expect(drag.start(B)).toBe(false);
    drag.end(false);
  });
});

describe("handing the order to the boxes", () => {
  const command = { op: "server.order", issuedAt: 200, payload: { order: [SID[A], SID[B], SID[C]] } };

  const fakePost = (answers: Record<string, () => Promise<unknown>>) => {
    const calls: string[] = [];
    const post = async (fqdn: string) => {
      calls.push(fqdn);
      return answers[fqdn]!();
    };
    return { calls, post };
  };

  it("posts the command to every online box and records each that took it", async () => {
    const { deliverServerOrder, orderAckOf } = await load("lib/serverOrder.js");
    const { calls, post } = fakePost({
      [HOME3]: async () => ({ ok: true, state: "done", outcome: { adopted: true } }),
      [LETICIA]: async () => {
        throw new Error("auth-state-stale");
      },
      [OFFICE]: async () => ({ ok: false, code: "unsupported-version" }),
    });
    const pods = [
      pod(HOME3, A, 1),
      { ...pod(LETICIA, B, 2), orderIssuedAt: 100 },
      pod(OFFICE, C, 3),
      pod(`down.${USER}.flagship.services`, "dd".repeat(32), 4, "unreachable"),
      { ...pod(`gone.${USER}.flagship.services`, "ee".repeat(32), 5), revokedAt: 1 },
    ];
    const out = await deliverServerOrder(command, pods, { post, now: () => NOW });
    expect(calls.sort()).toEqual([HOME3, LETICIA, OFFICE].sort());
    expect(out).toEqual(expect.arrayContaining([
      { fqdn: HOME3, heldIssuedAt: 200 },
      { fqdn: LETICIA, heldIssuedAt: null },
      { fqdn: OFFICE, heldIssuedAt: null },
    ]));
    expect(orderAckOf(pods[0])).toBe(200);
    expect(orderAckOf(pods[1])).toBe(100);
    expect(orderAckOf({ ...pods[1], orderIssuedAt: 300 })).toBe(300);
  });

  it("acks only move forward", async () => {
    const { orderAckOf, recordServerOrderAck } = await load("lib/serverOrder.js");
    recordServerOrderAck(HOME3, 200);
    recordServerOrderAck(HOME3, 120);
    expect(orderAckOf(pod(HOME3, A, 1))).toBe(200);
  });

  it("a save hands the order on after `.com` takes it, without waiting, and repaints Home's badge", async () => {
    const { saveServerOrder } = await load("lib/serverOrder.js");
    const home = await load("views/home.js");
    const pods = [pod(HOME3, A, 1), pod(LETICIA, B, 2)];
    home._setHomeServersForTests(pods.map((p) => ({ server: { serverId: p.serverDomain }, pod: p, bucket: "online" })));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { calls, post } = fakePost({
      [HOME3]: async () => {
        await gate;
        return { ok: true };
      },
      [LETICIA]: async () => ({ ok: true }),
    });
    const fetch = vi.fn(async () => ok());
    const out = await saveServerOrder({ stks: [A, B] }, { fetch, comBase: "https://com", now: () => NOW, sign: fakeSign, demo: false, pods, post });
    expect(out.local).toBe(false);
    expect(calls.sort()).toEqual([HOME3, LETICIA].sort());
    expect(home._homeLeaderConfirmedForTests()).toBe(false);
    release();
    await out.delivered;
    expect(home._homeLeaderConfirmedForTests()).toBe(true);
  });

  it("a demo save or a refused save hands nothing to the boxes", async () => {
    const { saveServerOrder } = await load("lib/serverOrder.js");
    const { calls, post } = fakePost({ [HOME3]: async () => ({ ok: true }) });
    await saveServerOrder({ stks: [A] }, { demo: true, pods: [pod(HOME3, A, 1)], post });
    const fetch = vi.fn(async () => fail(403, "invalid signature"));
    await expect(saveServerOrder({ stks: [A] }, { fetch, comBase: "https://com", sign: fakeSign, demo: false, pods: [pod(HOME3, A, 1)], post })).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });
});

describe("the server page's order card", () => {
  it("says who a server takes over from, never a number", async () => {
    const { successionLine } = await load("views/server-detail.js");
    expect(successionLine([])).toBe("First in line to lead");
    expect(successionLine([HOME3])).toBe("Takes over while home3 is down");
    expect(successionLine([HOME3, LETICIA])).toBe("Takes over while home3 and leticia are down");
    expect(successionLine([HOME3, LETICIA, OFFICE])).toBe("Takes over while home3, leticia and office are down");
  });

  it("gives each server its line and the leader a caption until it confirms", async () => {
    const { leaderStatus } = await load("views/server-detail.js");
    const { rememberServerOrder } = await load("lib/serverOrder.js");
    rememberServerOrder(USER, orderWire([A, B, C], 500));
    const pods = [pod(HOME3, A, 1, "unreachable"), { ...pod(LETICIA, B, 2), orderIssuedAt: 400 }, pod(OFFICE, C, 3)];
    const deps = { loadAccountPods: async () => pods, demo: false };
    expect(await leaderStatus(HOME3, deps)).toMatchObject({ text: "First in line to lead", waiting: false });
    expect(await leaderStatus(LETICIA, deps)).toMatchObject({ text: "Leader", pill: "pill", waiting: true });
    expect(await leaderStatus(OFFICE, deps)).toMatchObject({ text: "Takes over while home3 and leticia are down", waiting: false });
    pods[1] = { ...pods[1], orderIssuedAt: 500 };
    expect(await leaderStatus(LETICIA, deps)).toMatchObject({ text: "Leader", pill: "pill ok", waiting: false });
  });
});

describe("Home's layout", () => {
  it("puts Add / Restore a server under the heading, above the filters, with no reorder hint", () => {
    const src = readFileSync(resolve(__dirname, "../public/webapp/views/home.js"), "utf8");
    const add = src.indexOf('${addRestoreButtonHtml("secondary")}');
    expect(add).toBeGreaterThan(src.indexOf("data-home-title>Servers</h2>"));
    expect(add).toBeLessThan(src.indexOf("${chipRow({ items: chips"));
    expect(add).toBeLessThan(src.indexOf("${searchField({ value: homeQuery"));
    expect(src).not.toContain("home-order-hint");
    expect(src).not.toMatch(/Drag servers to choose|Touch and hold/);
    expect(src).toContain("Save a passkey so you can recover your account if you get a new device.");
  });
});

describe("Make leader on a server's page", () => {
  const pods = [pod(HOME3, A, 1), pod(LETICIA, B, 2), pod(OFFICE, C, 3)];
  const rows = pods.map((p) => ({ server: { serverId: p.serverDomain }, pod: p, bucket: "online" }));

  it("moves the server to the top of Home with the Leader badge before the post returns", async () => {
    const home = await load("views/home.js");
    const { makeServerLeader } = await load("views/server-detail.js");
    home._setHomeServersForTests(rows);
    expect(home.homeOrderView()[0]).toEqual({ fqdn: HOME3, leader: true });

    let release!: () => void;
    const posted = new Promise<void>((r) => (release = r));
    const fetch = vi.fn(async () => {
      await posted;
      return ok();
    });
    const saving = makeServerLeader(OFFICE, { loadAccountPods: async () => pods, fetch, comBase: "https://com", sign: fakeSign, demo: false });
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(home.homeOrderView()).toEqual([
      { fqdn: OFFICE, leader: true },
      { fqdn: HOME3, leader: false },
      { fqdn: LETICIA, leader: false },
    ]);
    release();
    await saving;
    expect(home.homeOrderStks()).toEqual([C, A, B]);
    const body = JSON.parse(String((fetch.mock.calls[0] as unknown as [string, RequestInit])[1].body));
    expect(body.command.payload.order).toEqual([SID[C], SID[A], SID[B]]);
  });

  it("puts Home back when the save fails", async () => {
    const home = await load("views/home.js");
    const { makeServerLeader } = await load("views/server-detail.js");
    home._setHomeServersForTests(rows);
    const fetch = vi.fn(async () => fail(403, "invalid signature"));
    await expect(
      makeServerLeader(LETICIA, { loadAccountPods: async () => pods, fetch, comBase: "https://com", sign: fakeSign, demo: false }),
    ).rejects.toThrow(/refused/);
    expect(home.homeOrderView().map((r: { fqdn: string }) => r.fqdn)).toEqual([HOME3, LETICIA, OFFICE]);
    expect(home.homeOrderView()[0].leader).toBe(true);
  });
});
