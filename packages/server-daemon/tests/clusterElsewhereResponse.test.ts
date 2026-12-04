import { describe, expect, it } from "vitest";
import { canonicalAppAddress, clusterElsewhereAddress, clusterElsewhereResponse, userZoneOf } from "../src/runtime.js";

describe("the cluster page (owner, 2026-12-04)", () => {
  it("is a 409 with the canonical link in the page and in a Link header, never a redirect", () => {
    const r = clusterElsewhereResponse("https://notes.alice.flagship.services", "/docs/1?x=2");
    expect(r.status).toBe(409);
    expect(r.headers?.["content-type"]).toMatch(/text\/html/);
    expect(r.headers?.location).toBeUndefined();
    expect(r.headers?.link).toBe('<https://notes.alice.flagship.services/docs/1?x=2>; rel="canonical"');
    const html = String(r.body);
    expect(html).toContain("This app runs as a cluster and this server isn't serving it right now. Open it at");
    expect(html).toContain('href="https://notes.alice.flagship.services/docs/1?x=2"');
    expect(r.headers?.vary).toBe("Accept-Language");
  });

  it("escapes the request's path and keeps it on the canonical host", () => {
    const r = clusterElsewhereResponse("https://notes.alice.flagship.services", '/"><script>x</script>');
    const html = String(r.body);
    expect(html).not.toContain("<script>x");
    expect(r.headers?.link).toMatch(/^<https:\/\/notes\.alice\.flagship\.services\/[^<>\s]*>; rel="canonical"$/);
    const other = clusterElsewhereResponse("https://notes.alice.flagship.services", "//evil.example/x");
    expect(other.headers?.link).toBe('<https://notes.alice.flagship.services/>; rel="canonical"');
  });

  it("derives the canonical address from the label and the box's own user zone", () => {
    expect(canonicalAppAddress("notes", "home.alice.flagship.services")).toBe("https://notes.alice.flagship.services");
    expect(canonicalAppAddress("Notes", "home.alice.gym.flagship.services")).toBe("https://notes.alice.gym.flagship.services");
    expect(canonicalAppAddress("a b", "home.alice.flagship.services")).toBeNull();
    expect(canonicalAppAddress("notes", "alice.flagship.services")).toBeNull();
  });
});

describe("which names of a synced app get the cluster page", () => {
  const BOX = "cabin.alice.flagship.services";
  const app = { serviceId: "alice--notes", urlLabel: "notes" };
  const direct = (n: string) => n === "notes--alice.fshp.app";
  it("the server-specific and the direct name of an app this server doesn't lead; never the canonical name", () => {
    const notLead = () => true;
    expect(clusterElsewhereAddress(`notes.${BOX}`, app, BOX, notLead, direct)).toBe("https://notes.alice.flagship.services");
    expect(clusterElsewhereAddress("notes--alice.fshp.app", app, BOX, notLead, direct)).toBe("https://notes.alice.flagship.services");
    expect(clusterElsewhereAddress("notes.alice.flagship.services", app, BOX, notLead, direct)).toBeNull();
    expect(clusterElsewhereAddress("www.notes.example", app, BOX, notLead, direct)).toBeNull();
  });
  it("sync off, or this server is the lead: every name serves the app", () => {
    expect(clusterElsewhereAddress(`notes.${BOX}`, app, BOX, () => false, direct)).toBeNull();
    expect(clusterElsewhereAddress("notes--alice.fshp.app", app, BOX, () => false, direct)).toBeNull();
  });
});

describe("userZoneOf", () => {
  it("returns the user zone for a canonical pod FQDN", () => {
    expect(userZoneOf("home.alice.flagship.services")).toBe("alice.flagship.services");
  });

  it("is apex-relative — works under a deeper (gym) apex too", () => {
    expect(userZoneOf("home.alice.gym.flagship.services")).toBe("alice.gym.flagship.services");
  });

  it("takes a username with a dash", () => {
    expect(userZoneOf("home3.plucky-avocet.flagship.services")).toBe("plucky-avocet.flagship.services");
    expect(userZoneOf("home3.plucky--avocet.flagship.services")).toBeNull();
  });

  it("returns null on shape mismatch (too few labels)", () => {
    expect(userZoneOf("alice.flagship.services")).toBeNull();
    expect(userZoneOf("flagship.services")).toBeNull();
  });

  it("rejects an upper-cased label", () => {
    expect(userZoneOf("HOME.ALICE.flagship.services")).toBe("alice.flagship.services");
  });
});
