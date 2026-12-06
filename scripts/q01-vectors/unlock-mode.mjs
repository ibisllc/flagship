// Generator of packages/protocol/test-vectors/unlock-mode (pq-suites.md §28.13, §30.7; Q01 P29c).
// Run: npx tsx scripts/q01-vectors.mjs --write unlock-mode   (tsx: it imports the TypeScript sources)
// Pure list logic: the next `servers` and `credentials` of the `change` that sets a server's `unlockMode`
// ("Require my phone each boot" is `approve`; an admin's consent to unattended starts is `lease`).
import { unlockModeEdit, UnlockModeError } from "../../packages/protocol/src/unlockMode.ts";

const hex = (b) => Buffer.from(b).toString("hex");

export async function generate({ fixtures: F, fx, now }) {
  const id = (n) => hex(fx(`${n}/cred-id`));
  const rh = (n) => hex(fx(`${n}/record-hash`));
  const home = hex(fx("server/home"));
  const work = hex(fx("server/work"));
  const entry = (n, kind, custody, permissions, extra = {}) => ({ id: id(n), kind, recordHash: rh(n), custody, permissions: [...permissions].sort(), ...extra });
  const credentials = [
    entry("admin-phone", "phone", "hardware-wrapped", ["admin", "order:lifecycle", "unlock:*", `lease:${home}`], { person: F.people.a }),
    entry("member-phone", "phone", "hardware-wrapped", ["order:apps", "unlock:*", `lease:${home}`], { person: F.people.m }),
    entry("lease-only", "browser", "software", [`lease:${home}`], { person: F.people.a }),
    entry("browser", "browser", "software", ["order:apps", `unlock:${home}`], { person: F.people.a }),
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const server = (serverId, unlockMode, n) => ({
    serverId, domain: `${n}.q01-fixture.flagship.services`, stkEd: "0".repeat(64), stkMldsa: "0".repeat(10), bootKeyId: "1".repeat(32), boxKemId: "2".repeat(32), custody: "software", unlockMode,
  });
  const servers = [server(home, "lease", "home"), server(work, "approve", "work")].sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
  const body = { servers, credentials };
  const cases = [];
  const edit = (name, serverId, mode, signer) => {
    const input = { body, serverId, mode, signer: id(signer) };
    try {
      const out = unlockModeEdit(body, serverId, mode, id(signer));
      cases.push({ name, kind: "edit", input, expect: "ok", output: out });
    } catch (e) {
      if (!(e instanceof UnlockModeError)) throw e;
      cases.push({ name, kind: "edit", input, expect: e.code, ...(e.code === "no-change" ? { output: {} } : {}) });
    }
  };
  // The kill switch: every lease goes, a credential with nothing else left goes with them.
  edit("kill-switch-drops-every-lease", home, "approve", "admin-phone");
  edit("consent-gives-the-signer-the-lease", work, "lease", "admin-phone");
  edit("consent-by-a-credential-that-has-it", work, "lease", "member-phone");
  edit("already-attended", work, "approve", "admin-phone");
  edit("already-unattended", home, "lease", "admin-phone");
  edit("unknown-server", hex(fx("server/ghost")), "approve", "admin-phone");
  edit("unknown-signer", home, "approve", "watch");
  return {
    set: "unlock-mode",
    spec: "pq-suites.md §28.13, §30.7",
    generator: "scripts/q01-vectors/unlock-mode.mjs",
    about: "A server's unattended-start switch as a `change` (P29c): `unlockModeEdit` gives the next servers and credentials of the change that sets one server's unlockMode (approve = Require my phone each boot, lease = an admin's consent to unattended starts). The hop itself is checked by auth-state vectors `server-mode-*`.",
    statuses: ["no-change"],
    now,
    fixtures: { home, work },
    cases,
  };
}
