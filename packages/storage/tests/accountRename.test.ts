import { afterEach, describe, expect, it } from "vitest";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";
import {
  D1NameChangeStorage,
  D1UsernameStorage,
  DROPPED_ON_RENAME_COLUMNS,
  NOT_RENAMED_ACCOUNT_COLUMNS,
  NOT_RENAMED_SERVER_DOMAIN_COLUMNS,
  RENAMED_ACCOUNT_COLUMNS,
  RENAMED_SERVER_DOMAIN_COLUMNS,
  RENAMED_SERVER_DOMAIN_JSON_COLUMNS,
  RENAMED_SERVER_URL_COLUMNS,
} from "../src/index.js";

// The account rename over real sqlite with every migration applied (D1's batch
// is one transaction; the harness mirrors that). Covers the schema guard (no
// username-like column may be left unclassified), the FK-linked move, the
// all-or-nothing rollback, and the clean-up of a previous holder's leftovers.

const AID = "aa".repeat(32);
const DEVICE = "0123456789abcdef0123456789abcdef";
let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});

function seed(d: SqliteD1, username: string) {
  d.raw.exec(`
    INSERT INTO usernames (username, irk_pub_hex, claimed_at, account_type, aid_pub_hex, admin_root_pub_hex, totp_enrolled_at)
      VALUES ('${username}', '${"11".repeat(32)}', 1, 'multi', '${AID}', '${"22".repeat(32)}', 77);
    INSERT INTO device_identities (account_id, device_id, device_pub_hex, platform_class, created_at, last_seen_at)
      VALUES ('${username}', '${DEVICE}', '${"33".repeat(32)}', 'ios', 1, 1);
    INSERT INTO account_profiles (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
      VALUES ('${username}', 1, 1, '${"00".repeat(12)}', 'ab', '${"22".repeat(32)}', '${"44".repeat(64)}', 1, 1);
    INSERT INTO push_tokens (token_id, username, device_id, platform, provider_token, push_x25519_pub_hex, registration_signature_hex, registered_at, last_seen_at)
      VALUES ('tok-1', '${username}', '${DEVICE}', 'apns', 'pt', '${"55".repeat(32)}', '${"66".repeat(64)}', 1, 1);
    INSERT INTO usage_counters (username, period, bytes_egress, updated_at) VALUES ('${username}', '2026-10', 123, 1);
  `);
}

describe("account rename — schema coverage", () => {
  it("every username-like column is either renamed or excluded with a reason", () => {
    db = createSqliteD1();
    const tables = db.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>;
    const classified = new Set([
      ...RENAMED_ACCOUNT_COLUMNS.map(([t, c]) => `${t}.${c}`),
      ...NOT_RENAMED_ACCOUNT_COLUMNS.map(([t, c]) => `${t}.${c}`),
      ...DROPPED_ON_RENAME_COLUMNS.map(([t, c]) => `${t}.${c}`),
    ]);
    const looksLikeAnAccount = /(^|_)(username|account_id|user_id|creator|account|owner|redeemed_by|username_hash|giver_username|acquirer_username)$/;
    const unclassified: string[] = [];
    const existing = new Set<string>();
    for (const { name } of tables) {
      const cols = db.raw.prepare(`PRAGMA table_info(${name})`).all() as Array<{ name: string }>;
      for (const c of cols) {
        existing.add(`${name}.${c.name}`);
        if ((looksLikeAnAccount.test(c.name) || (name === "username_offer" && c.name === "name")) && !classified.has(`${name}.${c.name}`)) {
          unclassified.push(`${name}.${c.name}`);
        }
      }
    }
    expect(unclassified).toEqual([]);
    // …and no list entry names a column that doesn't exist.
    expect([...classified].filter((k) => !existing.has(k))).toEqual([]);
  });
});

describe("account rename — server names", () => {
  it("every column that holds a server name is either moved or excluded with a reason", () => {
    db = createSqliteD1();
    const tables = db.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>;
    const lists = [
      ...RENAMED_SERVER_DOMAIN_COLUMNS.map(([t, c]) => `${t}.${c}`),
      ...NOT_RENAMED_SERVER_DOMAIN_COLUMNS.map(([t, c]) => `${t}.${c}`),
    ];
    expect(new Set(lists).size).toBe(lists.length);
    const classified = new Set(lists);
    const looksLikeAServer = /(^|_)(server_domain|subdomain|fqdn|pod_canonical|server_fqdn|old_domain|new_domain|server_host)$/;
    const unclassified: string[] = [];
    const existing = new Set<string>();
    for (const { name } of tables) {
      for (const c of db.raw.prepare(`PRAGMA table_info(${name})`).all() as Array<{ name: string }>) {
        existing.add(`${name}.${c.name}`);
        if (looksLikeAServer.test(c.name) && !classified.has(`${name}.${c.name}`)) unclassified.push(`${name}.${c.name}`);
      }
    }
    expect(unclassified).toEqual([]);
    expect([...classified, ...[...RENAMED_SERVER_DOMAIN_JSON_COLUMNS, ...RENAMED_SERVER_URL_COLUMNS].map(([t, c]) => `${t}.${c}`)].filter((k) => !existing.has(k))).toEqual([]);
  });

  const STK = "77".repeat(32);
  function seedServers(d: SqliteD1) {
    d.raw.exec(`
      INSERT INTO servers (server_domain, username, identity_pubkey_hex, registered_at) VALUES ('home.fresh-poppy.flagship.services', 'fresh-poppy', '${STK}', 1);
      INSERT INTO servers (server_domain, username, identity_pubkey_hex, registered_at, revoked_at) VALUES ('old.fresh-poppy.flagship.services', 'fresh-poppy', '${"78".repeat(32)}', 1, 5);
      INSERT INTO routing (subdomain, username, rck_pubkey_hex, registered_at) VALUES ('home.fresh-poppy.flagship.services', 'fresh-poppy', '${"79".repeat(32)}', 1);
      INSERT INTO daemon_status (server_domain, last_reported) VALUES ('home.fresh-poppy.flagship.services', 3);
      INSERT INTO daemon_status (server_domain, last_reported) VALUES ('chat.home.fresh-poppy.flagship.services', 3);
      INSERT INTO server_orders (username, order_json, signature_hex, issued_at) VALUES ('fresh-poppy', '{}', 'aa', 1);
      INSERT INTO server_boot_keys (server_domain, stk_pub_hex, boot_key_pub_hex, issued_at, signature_hex, stored_at) VALUES ('home.fresh-poppy.flagship.services', '${STK}', '${"7a".repeat(32)}', 1, 'bb', 1);
      INSERT INTO voici_links (code, username, target_url, created_at) VALUES ('abc123', 'fresh-poppy', 'https://chat.home.fresh-poppy.flagship.services/room?x=1', 1);
      INSERT INTO voici_links (code, username, target_url, created_at) VALUES ('abc124', 'fresh-poppy', 'https://home.fresh-poppy.flagship.services', 1);
      INSERT INTO voici_links (code, username, target_url, created_at) VALUES ('abc125', 'fresh-poppy', 'https://example.com/a.fresh-poppy.flagship.services', 1);
      INSERT INTO service_aliases (username, slug, full_label, server_domain, replication_set, declared_at, declared_by_irk_pub_hex, declared_irk_signature_hex) VALUES ('fresh-poppy', 'chat', 'chat', 'home.fresh-poppy.flagship.services', '["home.fresh-poppy.flagship.services","x.other.flagship.services"]', 1, 'aa', 'bb');
    `);
  }

  it("moves every server to <server>.<new>, keeps the old name as a boot alias, and drops records signed over the old names", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    seedServers(db);
    // A previous holder of the new name left a revoked server and a daemon report behind.
    db.raw.exec(`
      INSERT INTO servers (server_domain, username, identity_pubkey_hex, registered_at, revoked_at) VALUES ('home.acme.flagship.services', 'acme', '${"99".repeat(32)}', 1, 2);
      INSERT INTO daemon_status (server_domain, last_reported) VALUES ('home.acme.flagship.services', 1);
    `);
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).toEqual({ ok: true });
    const all = (sql: string) => db!.raw.prepare(sql).all();
    expect(all("SELECT server_domain, username, identity_pubkey_hex FROM servers ORDER BY server_domain")).toEqual([
      { server_domain: "home.acme.flagship.services", username: "acme", identity_pubkey_hex: STK },
      { server_domain: "old.acme.flagship.services", username: "acme", identity_pubkey_hex: "78".repeat(32) },
    ]);
    expect(all("SELECT subdomain, username FROM routing")).toEqual([{ subdomain: "home.acme.flagship.services", username: "acme" }]);
    // Only server names move: an app host under the server keeps its (now unused) row.
    expect(all("SELECT server_domain, last_reported FROM daemon_status ORDER BY server_domain")).toEqual([
      { server_domain: "chat.home.fresh-poppy.flagship.services", last_reported: 3 },
      { server_domain: "home.acme.flagship.services", last_reported: 3 },
    ]);
    expect(all("SELECT server_domain, replication_set FROM service_aliases")).toEqual([
      { server_domain: "home.acme.flagship.services", replication_set: '["home.acme.flagship.services","x.other.flagship.services"]' },
    ]);
    expect(all("SELECT code, username, target_url FROM voici_links ORDER BY code")).toEqual([
      { code: "abc123", username: "acme", target_url: "https://chat.home.acme.flagship.services/room?x=1" },
      { code: "abc124", username: "acme", target_url: "https://home.acme.flagship.services" },
      { code: "abc125", username: "acme", target_url: "https://example.com/a.fresh-poppy.flagship.services" },
    ]);
    expect(all("SELECT * FROM server_orders")).toEqual([]);
    expect(all("SELECT server_domain FROM server_boot_keys")).toEqual([{ server_domain: "home.fresh-poppy.flagship.services" }]);
    expect(await s.serverRenamedTo("home.fresh-poppy.flagship.services")).toBe("home.acme.flagship.services");
    expect(await s.serverRenamedTo("HOME.fresh-poppy.flagship.services")).toBe("home.acme.flagship.services");
    expect(await s.serverRenamedTo("home.someone.flagship.services")).toBeNull();
    expect(all("SELECT kind, account, src FROM relay_log WHERE account = 'acme' AND kind = 'box-register'")).toEqual([
      { kind: "box-register", account: "acme", src: "home.acme.flagship.services" },
    ]);
  });

  it("moves an app's sync crown with its term, and its holder to the server's new name", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    seedServers(db);
    db.raw.exec(`
      INSERT INTO app_sync_crowns (username, service_id, term, holder, granted_at, confirmed_at)
        VALUES ('fresh-poppy', 'notes', 4, 'home.fresh-poppy.flagship.services', 1, 2);
      INSERT INTO app_sync_crowns (username, service_id, term, holder, granted_at, confirmed_at)
        VALUES ('acme', 'notes', 9, 'home.acme.flagship.services', 1, 2);
    `);
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).toEqual({ ok: true });
    expect(db.raw.prepare("SELECT username, service_id, term, holder FROM app_sync_crowns").all()).toEqual([
      { username: "acme", service_id: "notes", term: 4, holder: "home.acme.flagship.services" },
    ]);
  });

  it("follows a second rename in the alias, and drops the alias of a name the server is back at", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    seedServers(db);
    const s = new D1NameChangeStorage(db);
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).ok).toBe(true);
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "acme", newUsername: "zeta", at: 10, oldNameHoldMs: 0 })).ok).toBe(true);
    expect(await s.serverRenamedTo("home.fresh-poppy.flagship.services")).toBe("home.zeta.flagship.services");
    expect(await s.serverRenamedTo("home.acme.flagship.services")).toBe("home.zeta.flagship.services");
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "zeta", newUsername: "fresh-poppy", at: 11, oldNameHoldMs: 0 })).ok).toBe(true);
    expect(await s.serverRenamedTo("home.fresh-poppy.flagship.services")).toBeNull();
    expect(await s.serverRenamedTo("home.acme.flagship.services")).toBe("home.fresh-poppy.flagship.services");
  });

  it("uses the apex it is given", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    db.raw.exec(`INSERT INTO servers (server_domain, username, identity_pubkey_hex, registered_at) VALUES ('home.fresh-poppy.gym.flagship.services', 'fresh-poppy', '${STK}', 1)`);
    const s = new D1NameChangeStorage(db);
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9, serverApex: "gym.flagship.services" })).ok).toBe(true);
    expect(db.raw.prepare("SELECT server_domain FROM servers").all()).toEqual([{ server_domain: "home.acme.gym.flagship.services" }]);
  });
});

describe("D1NameChangeStorage.renameAccount", () => {
  it("moves the account and every FK-linked row, keeping every usernames column", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).toEqual({ ok: true });

    const u = await new D1UsernameStorage(db).get("acme");
    expect(u).toMatchObject({
      username: "acme",
      irkPubHex: "11".repeat(32),
      accountType: "multi",
      aidPubHex: AID,
      adminRootPubHex: "22".repeat(32),
      totpEnrolledAt: 77,
    });
    expect(await new D1UsernameStorage(db).get("fresh-poppy")).toBeUndefined();
    const one = (sql: string) => db!.raw.prepare(sql).get() as Record<string, unknown> | undefined;
    expect(one("SELECT account_id FROM device_identities")).toEqual({ account_id: "acme" });
    expect(one("SELECT account_id FROM account_profiles")).toEqual({ account_id: "acme" });
    expect(one("SELECT username FROM push_tokens")).toEqual({ username: "acme" });
    expect(one("SELECT username, bytes_egress FROM usage_counters")).toEqual({ username: "acme", bytes_egress: 123 });
    expect(one("PRAGMA foreign_key_check")).toBeUndefined();
    expect(await s.history(AID)).toEqual([{ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 }]);
    expect(await s.countSince(AID, 0)).toBe(1);
    expect(await s.countSince(AID, 10)).toBe(0);
  });

  it("is all-or-nothing: a taken name changes nothing", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    db.raw.exec(`INSERT INTO usernames (username, irk_pub_hex, claimed_at) VALUES ('acme', '${"99".repeat(32)}', 1)`);
    const s = new D1NameChangeStorage(db);
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).ok).toBe(false);
    const one = (sql: string) => db!.raw.prepare(sql).get() as Record<string, unknown> | undefined;
    expect(one("SELECT account_id FROM device_identities")).toEqual({ account_id: "fresh-poppy" });
    expect(one("SELECT irk_pub_hex FROM usernames WHERE username = 'acme'")).toEqual({ irk_pub_hex: "99".repeat(32) });
    expect(await s.history(AID)).toEqual([]);
  });

  it("clears a previous holder's leftover rows under the new name", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    db.raw.exec(`INSERT INTO usage_counters (username, period, bytes_egress, updated_at) VALUES ('acme', '2026-10', 999, 1)`);
    const s = new D1NameChangeStorage(db);
    expect((await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).ok).toBe(true);
    const rows = db.raw.prepare("SELECT bytes_egress FROM usage_counters WHERE username = 'acme'").all();
    expect(rows).toEqual([{ bytes_egress: 123 }]);
  });

  it("moves each server's policy chains to its new name and keeps the signed bindings, clearing a previous holder's", async () => {
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    const S = "home.fresh-poppy.flagship.services";
    const ins = (t: "assurance_policy_states" | "assurance_policy_changes", kind: string, id: string, account = "fresh-poppy") =>
      t === "assurance_policy_states"
        ? `INSERT INTO assurance_policy_states (scope_kind, scope_id, profile, rollout, generation, head_digest, enforced_ever, updated_at) VALUES ('${kind}', '${id}', 'strict', 'enforced', 1, '${"cc".repeat(32)}', 1, 1);`
        : `INSERT INTO assurance_policy_changes (scope_kind, scope_id, generation, account, change_json, suite, signature_hex, digest, prev_digest, stored_at) VALUES ('${kind}', '${id}', 1, '${account}', '{}', 's', 'bb', '${"cc".repeat(32)}', '${"00".repeat(32)}', 1);`;
    db.raw.exec([
      ins("assurance_policy_states", "installation", S),
      ins("assurance_policy_changes", "installation", S),
      ins("assurance_policy_states", "service", `${S}:notes`),
      ins("assurance_policy_changes", "service", `${S}:notes`),
      ins("assurance_policy_states", "device", "d1"),
      ins("assurance_policy_changes", "device", "d1"),
      // A previous holder of the new name left a chain and an account-irk binding behind.
      ins("assurance_policy_states", "installation", "home.acme.flagship.services"),
      ins("assurance_policy_changes", "installation", "home.acme.flagship.services", "acme"),
      `INSERT INTO pq_key_bindings (role, subject_id, ed25519_pub_hex, mldsa_pub_hex, issued_at, signature_hex, stored_at) VALUES ('account-irk', 'acme', '${"44".repeat(32)}', 'aa', 1, 'bb', 1);`,
      `INSERT INTO pq_key_bindings (role, subject_id, ed25519_pub_hex, mldsa_pub_hex, issued_at, signature_hex, stored_at) VALUES ('admin-root', 'fresh-poppy', '${"22".repeat(32)}', 'aa', 1, 'bb', 1);`,
      // Another account's server with a look-alike name, and an app host, stay put.
      ins("assurance_policy_states", "installation", "home.fresh-poppy2.flagship.services"),
    ].join("\n"));
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).toEqual({ ok: true });
    const all = (sql: string) => db!.raw.prepare(sql).all();
    expect(all("SELECT scope_kind, scope_id FROM assurance_policy_states ORDER BY scope_kind, scope_id")).toEqual([
      { scope_kind: "device", scope_id: "d1" },
      { scope_kind: "installation", scope_id: "home.acme.flagship.services" },
      { scope_kind: "installation", scope_id: "home.fresh-poppy2.flagship.services" },
      { scope_kind: "service", scope_id: "home.acme.flagship.services:notes" },
    ]);
    // The rows keep the account they were signed under; the previous holder's chain is gone.
    expect(all("SELECT scope_kind, scope_id, account FROM assurance_policy_changes ORDER BY scope_kind, scope_id")).toEqual([
      { scope_kind: "device", scope_id: "d1", account: "fresh-poppy" },
      { scope_kind: "installation", scope_id: "home.acme.flagship.services", account: "fresh-poppy" },
      { scope_kind: "service", scope_id: "home.acme.flagship.services:notes", account: "fresh-poppy" },
    ]);
    expect(all("SELECT role, subject_id FROM pq_key_bindings ORDER BY role")).toEqual([{ role: "admin-root", subject_id: "fresh-poppy" }]);
  });

  it("moves the voi.ci page, its pieces and the Messages state; refuses while drafts wait, changing nothing", async () => {
    const one = (d: NonNullable<typeof db>, sql: string) => d.raw.prepare(sql).get() as Record<string, unknown> | undefined;
    db = createSqliteD1();
    seed(db, "fresh-poppy");
    db.raw.exec(
      `INSERT INTO voici_pages (username, page_id, seq, issued_at, accepts_messages, inbox_epoch, owner_sign_pub, index_json, published_at) VALUES ('fresh-poppy', 'p1', 3, 1, 0, 1, 'aa', '{"seq":3}', 1);
       INSERT INTO voici_pieces (page_id, sha256, username, size, jpeg, uploaded_at) VALUES ('p1', '${"ab".repeat(32)}', 'fresh-poppy', 10, 0, 1);
       INSERT INTO messages_state (username, version, blob, updated_at) VALUES ('fresh-poppy', 4, 'x', 1);`,
    );
    expect((await new D1NameChangeStorage(db).renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).ok).toBe(true);
    expect(one(db, "SELECT username, page_id, seq, index_json FROM voici_pages")).toEqual({ username: "acme", page_id: "p1", seq: 3, index_json: '{"seq":3}' });
    expect(one(db, "SELECT username FROM voici_pieces")).toEqual({ username: "acme" });
    expect(one(db, "SELECT username, version FROM messages_state")).toEqual({ username: "acme", version: 4 });

    db = createSqliteD1();
    seed(db, "fresh-poppy");
    db.raw.exec(`INSERT INTO voici_drafts (username, op_id, device_pub, envelope, size, created_at) VALUES ('fresh-poppy', 'op1', 'aa', '{}', 2, 1)`);
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).toEqual({
      ok: false,
      reason: "drafts-pending: publish or discard the posts waiting for your voi.ci page first",
    });
    expect(await s.history(AID)).toEqual([]);
  });

  describe("the names registry moves in the same batch", () => {
    const claimName = (d: SqliteD1, name: string) =>
      d.raw.exec(
        `INSERT INTO names (name, safety_key, kind, status, owner, warned, created_at, status_changed_at) VALUES ('${name}', '${name.replace(/-/g, "").replace(/0/g, "o").replace(/1/g, "l")}', 'username', 'active', '${name}', 0, 1, 1)`,
      );
    const rows = (d: SqliteD1) =>
      d.raw.prepare("SELECT name, status, owner, held_until FROM names WHERE kind = 'username' ORDER BY id").all();

    it("holds the old name for 30 days, redirecting to the new owner, and claims the new one", async () => {
      db = createSqliteD1();
      seed(db, "fresh-poppy");
      claimName(db, "fresh-poppy");
      expect((await new D1NameChangeStorage(db).renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme", at: 9 })).ok).toBe(true);
      expect(rows(db)).toEqual([
        { name: "fresh-poppy", status: "held", owner: "acme", held_until: 9 + 30 * 86_400_000 },
        { name: "acme", status: "active", owner: "acme", held_until: null },
      ]);
    });

    it("releases the old name at once when asked (a sign-up's suggested name), so its look-alike is free", async () => {
      db = createSqliteD1();
      seed(db, "fresh-poppy");
      claimName(db, "fresh-poppy");
      const r = await new D1NameChangeStorage(db).renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "freshpoppy", at: 9, oldNameHoldMs: 0 });
      expect(r.ok).toBe(true);
      expect(rows(db)).toEqual([
        { name: "fresh-poppy", status: "released", owner: "freshpoppy", held_until: null },
        { name: "freshpoppy", status: "active", owner: "freshpoppy", held_until: null },
      ]);
    });

    it("a held old name still blocks its own look-alike", async () => {
      db = createSqliteD1();
      seed(db, "fresh-poppy");
      claimName(db, "fresh-poppy");
      expect((await new D1NameChangeStorage(db).renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "freshpoppy", at: 9 })).ok).toBe(false);
      expect(rows(db)).toEqual([{ name: "fresh-poppy", status: "active", owner: "fresh-poppy", held_until: null }]);
    });

    it("refuses a look-alike of another account's name, changing nothing", async () => {
      db = createSqliteD1();
      seed(db, "fresh-poppy");
      claimName(db, "fresh-poppy");
      claimName(db, "acme-tools");
      const s = new D1NameChangeStorage(db);
      expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acmetoo1s", at: 9, oldNameHoldMs: 0 })).toEqual({
        ok: false,
        reason: "name already taken",
      });
      const one = (sql: string) => db!.raw.prepare(sql).get() as Record<string, unknown> | undefined;
      expect(one("SELECT account_id FROM device_identities")).toEqual({ account_id: "fresh-poppy" });
      expect(rows(db)).toEqual([
        { name: "fresh-poppy", status: "active", owner: "fresh-poppy", held_until: null },
        { name: "acme-tools", status: "active", owner: "acme-tools", held_until: null },
      ]);
      expect(await s.history(AID)).toEqual([]);
    });
  });

  it("refuses an unknown account", async () => {
    db = createSqliteD1();
    const s = new D1NameChangeStorage(db);
    expect(await s.renameAccount({ aidPubHex: AID, oldUsername: "nobody", newUsername: "acme", at: 1 })).toEqual({
      ok: false,
      reason: "account not found",
    });
  });
});
