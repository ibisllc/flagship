/** The server join (q01-plan-v2 P47): the admin's `change` adds the box's entry, and only that box recognises it. */
import { describe, expect, it } from "vitest";
import { serverJoinChange, verifyHop, type AuthState, type AuthStateBody } from "@flagship/protocol";
import { serverIdForDomain } from "../../src/commandRoute.js";
import { Chain, newServer } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);

function accepted(c: Chain, over: Partial<AuthStateBody>, at: number): AuthState {
  const prev = c.states().at(-1)!;
  const hop = c.change(over, at);
  const r = verifyHop(prev, hop, undefined, hop.body.issuedAt);
  if (!r.ok) throw new Error(r.code);
  return r.state;
}

function join(c: Chain, entry: AuthStateBody["servers"][number], replace = false) {
  return serverJoinChange(c.head.body as AuthStateBody, entry, { signer: c.admin.id, replace });
}

describe("serverJoinChange", () => {
  it("adds a server the head accepts, with the signer's lease grant on an unattended one", () => {
    const c = new Chain(T0);
    const office = newServer("office").entry;
    const next = join(c, { ...office, unlockMode: "lease" })!;
    expect(next.servers.map((s) => s.domain).sort()).toEqual([c.server.entry.domain, office.domain].sort());
    expect(next.credentials.find((x) => x.id === c.admin.id)!.permissions).toContain(`lease:${office.serverId}`);
    const head = accepted(c, next, T0 + 1000);
    expect(head.body.servers).toHaveLength(2);
  });

  it("changes nothing when the state already holds the entry", () => {
    const c = new Chain(T0);
    expect(join(c, c.server.entry)).toBeNull();
  });

  it("refuses another key for a known name unless the owner replaced the server", () => {
    const c = new Chain(T0);
    const other = newServer("home").entry;
    expect(() => join(c, other)).toThrow("server-key-changed");
    const next = join(c, other, true)!;
    expect(next.servers).toEqual([other]);
    accepted(c, next, T0 + 1000);
  });

  it("takes the replaced server's id out of every grant", () => {
    const c = new Chain(T0);
    const old = c.server.entry.serverId;
    accepted(c, { credentials: [c.entry(c.admin, ["admin", `unlock:${old}`, `lease:${old}`])] }, T0 + 1000);
    const next = join(c, newServer("home").entry, true)!;
    expect(next.credentials.flatMap((x) => x.permissions)).toEqual(["admin"]);
    accepted(c, next, T0 + 2000);
  });

  it("refuses a signer the state does not name", () => {
    const c = new Chain(T0);
    expect(() => serverJoinChange(c.head.body as AuthStateBody, newServer("office").entry, { signer: "00".repeat(32) })).toThrow("signer-unknown");
  });
});

describe("the box recognising its own entry", () => {
  const c = new Chain(T0);
  const head = { body: { servers: [c.server.entry] } };
  const { domain, serverId, stkEd, stkMldsa } = c.server.entry;

  it("takes the id only when the entry names its own keys", () => {
    expect(serverIdForDomain(head, domain, { stkEd, stkMldsa })).toBe(serverId);
    expect(serverIdForDomain(head, domain, { stkEd, stkMldsa: null })).toBe(serverId);
    const other = newServer("home").entry;
    expect(serverIdForDomain(head, domain, { stkEd: other.stkEd, stkMldsa: null })).toBeNull();
    expect(serverIdForDomain(head, domain, { stkEd, stkMldsa: other.stkMldsa })).toBeNull();
    expect(serverIdForDomain(head, domain, null)).toBeNull();
  });
});
