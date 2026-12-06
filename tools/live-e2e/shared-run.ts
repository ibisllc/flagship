#!/usr/bin/env -S npx tsx
/**
 * The live gym runner: provisions ONE shared fleet per run, runs the scenario
 * groups against it, and always tears the fleet down.
 *
 *   account A: `home` (demo flow) + `home2` (gym provision, same account)
 *   account B: `home` (demo flow) — a second, unrelated account; `home2` (unpaired) takes its backup
 *   account R: `home` + `home2` (a REAL account: admin root pinned, read tokens, admin-only
 *              add-server; both boxes share the SWK a phone derives for `home`, so `home`
 *              can migrate onto `home2`)
 *   A3: account A's `home3` (gym provision), left unpaired: the `archive` group restores onto it
 *
 * Groups declare which boxes they need; only those are provisioned. Groups in
 * the same phase run in parallel (each uses its own app slugs); later phases
 * hold the box-wide or destructive scenarios and run one after another.
 *
 *   npx tsx tools/live-e2e/shared-run.ts                       # every group
 *   npx tsx tools/live-e2e/shared-run.ts --groups core,gating  # a subset
 *   npx tsx tools/live-e2e/shared-run.ts --keep                # leave the fleet up (prints --reuse)
 *   npx tsx tools/live-e2e/shared-run.ts --reuse gym-results/<run>/fleet.json
 *   npx tsx tools/live-e2e/shared-run.ts --teardown --reuse gym-results/<run>/fleet.json   # tear a kept fleet down
 *   npx tsx tools/live-e2e/shared-run.ts --no-dns-probe        # skip the DNS timeline of the first box's issuance (and its "never went dark" check, docs/wildcard-dns.md)
 *   npx tsx tools/live-e2e/shared-run.ts --no-tail             # skip `wrangler tail flagship-com-gym` (it records every Worker outcome and FAILS the run on exceededCpu / 1102)
 *   npx tsx tools/live-e2e/shared-run.ts --list
 *   npx tsx tools/live-e2e/shared-run.ts --all-boxes --keep    # provision the whole fleet whatever the groups need
 *
 * Env: GYM_ADMIN_SECRET, GYM_DEMO_IRK_KEK (both required), GYM_LIVE_CONTROL_APEX,
 *      GYM_LIVE_SERVICES_APEX, GYM_RUN_DIR (artifact dir).
 *
 * Exit: 0 all green · 1 a check failed · 3 nothing failed but something was
 * skipped (inconclusive) · 2 the harness crashed.
 */
import { BOX_RELEASE } from "@flagship/protocol";
import { readFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { deriveSWK, ed } from "@flagship/protocol";
import { dirname, join } from "node:path";
import { ADMIN, CONTROL, KEK, Recorder, SERVICES, SkipError, runDir, tryHttp, writeJson } from "./lib/harness.js";
import { ISSUANCE_CA_ENV, NOT_LETS_ENCRYPT } from "./lib/acmeCa.js";
import { REEXEC_ENV, prepareAcmeTrust, testCaRootUnchanged, type AcmeTrust } from "./lib/acmeTrust.js";
import { dnsRecordsNeeded } from "./lib/dnsBudget.js";
import { startDnsProbe, type DnsProbe } from "./lib/dnsProbe.js";

/** The shared flagship.services DNS zone's record cap (gym and prod together). */
const DNS_ZONE_CAP = Number(process.env.GYM_DNS_ZONE_CAP || 200);
import {
  Account,
  addBox,
  createDemoAccount,
  createRealAccount,
  rememberRealAccount,
  demoServerId,
  freshUsername,
  stallReport,
  sweep,
  teardown,
  waitOnline,
  type Box,
} from "./lib/fleet.js";
import { GROUPS, type Group, type GroupCtx, type Slot } from "./groups/index.js";
import { acmeBudget } from "./lib/acmeProbe.js";
import { WorkerTail, setCurrentTail } from "./lib/workerTail.js";

/**
 * The release the update group's box (B3) starts on. An update needs somewhere to go, so it starts one release behind: the
 * newest earlier artifact in the gym's release index (the index keeps every artifact the gym built), else this release.
 * GYM_UPDATE_FROM (a 40-hex commit) overrides it.
 */
async function updateFromCommit(): Promise<string> {
  const pinned = process.env.GYM_UPDATE_FROM;
  if (pinned && /^[0-9a-f]{40}$/.test(pinned)) return pinned;
  const thisRelease = process.env.GYM_INSTALLER_GIT_REF || BOX_RELEASE.commit;
  try {
    const r = await fetch(`https://${CONTROL}/build/iso/releases.json`);
    const j = (await r.json()) as { releases?: Array<{ commit: string; sequence: number; arch?: string[] }> };
    const earlier = (j.releases ?? [])
      .filter((e) => /^[0-9a-f]{40}$/.test(e.commit) && e.commit !== thisRelease && (e.arch ?? []).includes("amd64"))
      .sort((a, b) => b.sequence - a.sequence)[0];
    if (earlier) return earlier.commit;
  } catch {
    // The index is advice; without it the box starts on this release and the group reports that there is nothing to update to.
  }
  return thisRelease;
}

const args = process.argv.slice(2);
const flag = (name: string): boolean => args.includes(name);
const opt = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

function log(s: string): void {
  process.stdout.write(`[runner] ${s}\n`);
}

interface FleetFile {
  /** A real account carries its (throwaway, gym-only) key seeds so `--reuse` can sign for it. */
  accounts: Array<{ username: string; boxes: Box[]; real?: Record<string, string> }>;
}

const SEEDED = ["irk", "aid", "adminRoot", "delegated", "rck", "primaryDevice"] as const;

function saveFleet(dir: string, accounts: Account[]): void {
  const data: FleetFile = {
    accounts: accounts.map((a) => ({
      username: a.username,
      boxes: a.boxes,
      ...(a.demo ? {} : { real: { umk: bytesToHex(a.keys.umk), ...Object.fromEntries(SEEDED.map((k) => [k, bytesToHex(a.keys[k].privateKey)])),
        ...(a.keys.authCred ? { authCred: JSON.stringify(Object.fromEntries(Object.entries(a.keys.authCred).map(([k, v]) => [k, bytesToHex(v!)]))) } : {}) } }),
    })),
  };
  writeJson(dir, "fleet.json", data);
}

function loadFleet(path: string): Account[] {
  const data = JSON.parse(readFileSync(path, "utf8")) as FleetFile;
  return data.accounts.map((a) => {
    let acct: Account;
    if (a.real) {
      const kp = (h: string) => ({ privateKey: hexToBytes(h), publicKey: ed.getPublicKey(hexToBytes(h)) });
      const keys = { umk: hexToBytes(a.real.umk!), ...Object.fromEntries(SEEDED.map((k) => [k, kp(a.real![k]!)])) } as Account["keys"];
      if (a.real.authCred) keys.authCred = Object.fromEntries(Object.entries(JSON.parse(a.real.authCred) as Record<string, string>).map(([k, v]) => [k, hexToBytes(v)])) as Account["keys"]["authCred"];
      acct = new Account(a.username, keys, false);
      rememberRealAccount(acct);
    } else {
      acct = new Account(a.username);
    }
    acct.boxes.push(...a.boxes.map((b) => ({ ...b, session: undefined })));
    return acct;
  });
}

async function main(): Promise<number> {
  if (flag("--list")) {
    for (const g of GROUPS) log(`${g.name.padEnd(14)} phase ${g.phase}  needs ${g.needs.join(",")}  — ${g.title}`);
    return 0;
  }
  if (!ADMIN || !KEK) {
    log("GYM_ADMIN_SECRET and GYM_DEMO_IRK_KEK are required (load .gym-secrets.env)");
    return 2;
  }
  if (flag("--teardown")) {
    const path = opt("--reuse");
    if (!path) {
      log("--teardown needs --reuse <fleet.json>");
      return 2;
    }
    const rep = await teardown(loadFleet(path));
    log(`teardown: ${JSON.stringify(rep).slice(0, 600)}`);
    const left = await sweep(false);
    log(`gym servers left: ${Array.isArray(left.body?.servers) ? left.body.servers.length : "?"}; gym DNS records left: ${left.body?.dnsWouldDelete}`);
    return 0;
  }
  const wanted = (opt("--groups") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const unknown = wanted.filter((w) => !GROUPS.some((g) => g.name === w));
  if (unknown.length) {
    log(`unknown group(s): ${unknown.join(", ")} (see --list)`);
    return 2;
  }
  const groups: Group[] = wanted.length ? GROUPS.filter((g) => wanted.includes(g.name)) : GROUPS;
  const needs = new Set<Slot>(flag("--all-boxes") ? ["A1", "A2", "A3", "B1", "B2", "B3", "R1", "R2"] : groups.flatMap((g) => g.needs));
  const keep = flag("--keep");
  const reusePath = opt("--reuse");
  const dir = runDir("live-run");
  log(`control=${CONTROL} services=${SERVICES} groups=${groups.map((g) => g.name).join(",")}`);
  log(`artifacts: ${dir}`);

  // docs/gym-test-acme.md: the gym issues from a private test CA (Pebble) except on the real-Let's-Encrypt lane.
  let acmeTrust: AcmeTrust;
  try {
    acmeTrust = await prepareAcmeTrust(CONTROL, dir, process.env, fetch, reusePath ? join(dirname(reusePath), "acme-roots.pem") : undefined);
  } catch (e) {
    log(`the gym's test CA is not usable: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
  if (acmeTrust.kind === "test" && acmeTrust.reexec) {
    log(`issuing CA: ${acmeTrust.ca.directory} (test CA, root ${acmeTrust.rootFingerprint.slice(0, 16)}…); running again trusting ${acmeTrust.rootsFile}`);
    return reexecWith({ NODE_EXTRA_CA_CERTS: acmeTrust.rootsFile, [REEXEC_ENV]: "1", GYM_RUN_DIR: dir });
  }
  process.env[ISSUANCE_CA_ENV] = acmeTrust.kind === "test" ? "test" : "letsencrypt";
  if (acmeTrust.kind === "test") {
    log(`issuing CA: ${acmeTrust.ca.directory} (test CA, root ${acmeTrust.rootFingerprint.slice(0, 16)}…): no Let's Encrypt budget is spent and nothing reaches a CT log; the CAA and budget checks skip, and Playwright live specs run with ignoreHTTPSErrors (weaker)`);
  } else if (acmeTrust.kind === "letsencrypt") {
    log(`issuing CA: Let's Encrypt (${acmeTrust.ca.directory}): this run spends flagship.services' certificate budget`);
  }

  let accounts: Account[] = [];
  let tornDown = false;
  const doTeardown = async (why: string): Promise<void> => {
    if (tornDown || reusePath || keep) return;
    tornDown = true;
    log(`teardown (${why})…`);
    const rep = await teardown(accounts).catch((e) => ({ error: String(e) }));
    writeJson(dir, "teardown.json", rep);
    log(`teardown: ${JSON.stringify(rep).slice(0, 400)}`);
  };
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
    process.on(sig, () => {
      log(`${sig} — tearing down before exit`);
      void doTeardown(sig).finally(() => process.exit(130));
    });
  }

  if (acmeTrust.kind === "test") {
    log(`Let's Encrypt budget probe skipped: ${NOT_LETS_ENCRYPT}`);
  } else if (!reusePath && !flag("--skip-acme-check")) {
    // Gym and prod certificates share flagship.services' Let's Encrypt budget.
    const budget = await acmeBudget(SERVICES);
    log(`Let's Encrypt budget for ${SERVICES}: ${budget.ok ? "room" : "EXHAUSTED"} (${budget.detail})`);
    if (!budget.ok) {
      log("not provisioning: every new box (gym or prod) would fail to get a certificate; try again in a few hours");
      return 3;
    }
  }
  let tail: WorkerTail | undefined;
  if (!flag("--no-tail") && !reusePath) {
    tail = new WorkerTail({ cwd: new URL("../../apps/com", import.meta.url).pathname, config: "wrangler.gym.toml", script: "flagship-com-gym" });
    const ok = await tail.start().catch(() => false);
    if (ok) setCurrentTail(tail);
    log(ok ? "worker tail: watching flagship-com-gym for exceededCpu / 1102" : `worker tail: not available (${tail.summary().reason ?? "unknown"}); CPU outcomes will not be checked`);
  }
  const startedAt = new Date();
  const summary: Record<string, { pass: number; fail: number; skip: number }> = {};
  const fleetRec = new Recorder("fleet");
  const phases = [...new Set(groups.map((g) => g.phase))].sort((x, y) => x - y);
  const firstPhase = (s: Slot) => Math.min(...groups.filter((g) => g.needs.includes(s)).map((g) => g.phase));
  const lastPhase = (s: Slot) => Math.max(...groups.filter((g) => g.needs.includes(s)).map((g) => g.phase));
  // A1 and B1 are their demo accounts' first box (released only with the
  // account); the others are gym-provisioned and can go as soon as no later
  // group needs them. A box is provisioned up front unless a released box's
  // last phase comes before its first one: then it starts once that box is
  // gone, so the fleet's DNS records never peak above what the shared zone holds.
  const RELEASABLE: Slot[] = ["A2", "A3", "B2", "B3", "R1", "R2"];
  const plan = new Map<Slot, number>();
  for (const s of needs) {
    const before = flag("--all-boxes") || !RELEASABLE.includes(s) ? [] : [...needs].filter((r) => r !== s && RELEASABLE.includes(r) && lastPhase(r) < firstPhase(s));
    plan.set(s, before.length ? Math.max(...before.map(lastPhase)) : -Infinity);
  }
  // Boxes up at once, phase by phase: up from its kick (start, or the end of
  // phase plan(s)) until released after its last phase.
  const alive = (s: Slot, p: number) => plan.get(s)! < p && (!RELEASABLE.includes(s) || flag("--all-boxes") || p <= lastPhase(s));
  const alivePeak = Math.max(0, ...phases.map((p) => [...needs].filter((s) => alive(s, p)).length));
  const accountsNeeded = new Set([...needs].map((s) => s[0]));

  if (!reusePath) {
    const z = await sweep(false).catch(() => null);
    const zoneRecords = typeof z?.body?.zoneRecords === "number" ? z.body.zoneRecords : null;
    const leftover = Number(z?.body?.dnsWouldDelete ?? 0) + (Array.isArray(z?.body?.servers) ? z.body.servers.length : 0);
    if (leftover) {
      log(`another run's gym servers or DNS records are still up (${leftover}); reap them with tools/live-e2e/sweep-cli.ts --destroy once no gym run is in progress`);
      // Not 3 ("something skipped"): nothing ran, and gym 19's classic pass read as green.
      return 4;
    }
    if (zoneRecords !== null) {
      // Root wildcard (docs/wildcard-dns.md): the zone holds 4 records at rest and an
      // account none, whatever its box count; a box only adds its 2 challenge TXT
      // while its certificate is being issued. (Before it was 4 per account.)
      const need = dnsRecordsNeeded(alivePeak, accountsNeeded.size);
      log(`DNS zone: ${zoneRecords} of ${DNS_ZONE_CAP} records; this run adds up to ~${need} (peak ${alivePeak} boxes)`);
      if (zoneRecords + need > DNS_ZONE_CAP - 5) {
        log("not provisioning: the shared zone would fill and new boxes (prod's too) couldn't get their DNS-01 records; run fewer groups (--groups) or free prod records");
        return 3;
      }
    }
  }

  let dnsProbe: DnsProbe | undefined;
  let A: Account | undefined;
  let B: Account | undefined;
  let R: Account | undefined;
  const SLOT_NAME: Record<Slot, string> = { A1: "home", A2: "home2", A3: "home3", B1: "home", B2: "home2", B3: "home3", R1: "home", R2: "home2" };
  const accountOf = (s: Slot) => (s[0] === "A" ? A : s[0] === "B" ? B : R);
  const slotBox = (s: Slot): Box | undefined => accountOf(s)?.boxes.find((b) => b.serverName === SLOT_NAME[s]);
  const accountMade = new Map<string, Promise<Account>>();
  const ensureAccount = (letter: string): Promise<Account> => {
    let p = accountMade.get(letter);
    if (!p) {
      p = (async () => {
        let acct: Account;
        if (letter === "R") {
          acct = await createRealAccount();
          R = acct;
        } else {
          const username = freshUsername(letter === "A" ? "ga" : "gb");
          // Before the account exists, so the probe sees the box name from its first answer.
          if (letter === "A" && !flag("--no-dns-probe")) {
            dnsProbe = await startDnsProbe({ box: `home.${username}.${SERVICES}`, account: `${username}.${SERVICES}`, apex: SERVICES }, dir).catch((e) => {
              log(`dns probe not started: ${e instanceof Error ? e.message : String(e)}`);
              return undefined;
            });
            if (dnsProbe) log(`dns probe on home.${username}.${SERVICES} (${dir}/dns-probe.jsonl)`);
          }
          acct = await createDemoAccount(username);
          if (letter === "A") A = acct;
          else B = acct;
        }
        accounts.push(acct);
        saveFleet(dir, accounts);
        return acct;
      })();
      accountMade.set(letter, p);
    }
    return p;
  };
  const provisioned = new Map<Slot, Promise<void>>();
  const provision = (s: Slot): Promise<void> => {
    let p = provisioned.get(s);
    if (!p) {
      p = (async () => {
        const made = await fleetRec.check(`provision ${s} (${SLOT_NAME[s]} of account ${s[0]})`, async () => {
          const acct = await ensureAccount(s[0]!);
          if (s === "A1" || s === "B1") return `${acct.username}: ${acct.box("home").fqdn} (demo flow)`;
          const extras = s[0] === "R"
            ? { provisionExtras: { swkHex: bytesToHex(deriveSWK({ seed: acct.keys.umk }, `home.${acct.username}.${SERVICES}`)), backupIntervalMs: 60_000 } }
            : s === "B3"
              ? { installerGitRef: await updateFromCommit() }
              : s === "A2"
                ? // A public IPv6 (free on UpCloud): sync-failover makes home2 direct-capable for the direct link's failover.
                  { provisionExtras: { ipv6: true } }
                : {};
          const b = await addBox(acct, SLOT_NAME[s], extras);
          saveFleet(dir, accounts);
          return `${b.fqdn} (${b.serverId})`;
        });
        const b = slotBox(s);
        if (!made || !b) return;
        await fleetRec.check(`${b.serverName}.${b.account} online + serving (≤20 min)`, async () => {
          try {
            const r = await waitOnline(b, 20, (m) => fleetRec.log(m));
            if (dnsProbe && s === "A1") setTimeout(() => dnsProbe?.endIssuance(), 120_000);
            if (!b.serverId) b.serverId = await demoServerId(b.account).catch(() => null);
            saveFleet(dir, accounts);
            return r;
          } catch (e) {
            writeJson(dir, `stall-${b.fqdn}.json`, await stallReport(b).catch((x) => ({ error: String(x) })));
            throw e;
          }
        });
      })();
      provisioned.set(s, p);
    }
    return p;
  };
  const release = async (s: Slot): Promise<void> => {
    const b = slotBox(s);
    if (!b || keep || reusePath || b.via !== "gym-provision" || !b.serverId) return;
    const r = await tryHttp(`https://${CONTROL}/api/gym/teardown`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-admin-secret": ADMIN },
      body: JSON.stringify({ serverIds: [b.serverId], serverDomains: [b.fqdn] }),
    }, 300_000);
    b.online = false;
    log(`released ${s} (${b.fqdn}): ${r.status} ${JSON.stringify(r.json ?? r.text).slice(0, 160)}`);
  };

  try {
    // ── provision ────────────────────────────────────────────────────────
    if (reusePath) {
      accounts = loadFleet(reusePath);
      A = accounts.find((a) => a.demo && a.username.startsWith("ga"));
      B = accounts.find((a) => a.demo && a.username.startsWith("gb"));
      R = accounts.find((a) => !a.demo);
      log(`reusing fleet from ${reusePath}: ${accounts.map((a) => a.boxes.map((b) => b.fqdn).join(" ")).join(" ")}`);
      await Promise.all(
        accounts.flatMap((a) => a.boxes).map((b) =>
          fleetRec.check(`${b.serverName}.${b.account} online + serving`, () => waitOnline(b, 3)),
        ),
      );
    } else {
      // Every account the run needs exists up front (its demo box with it).
      for (const letter of accountsNeeded) void ensureAccount(letter).catch(() => undefined);
      if (accountsNeeded.has("A")) void provision("A1");
      if (accountsNeeded.has("B")) void provision("B1");
      for (const s of needs) if (plan.get(s) === -Infinity) void provision(s);
    }

    // ── groups, phase by phase ───────────────────────────────────────────
    for (const phase of phases) {
      const inPhase = groups.filter((g) => g.phase === phase);
      if (!reusePath) await Promise.all([...new Set(inPhase.flatMap((g) => g.needs))].map(provision));
      log(`phase ${phase}: ${inPhase.map((g) => g.name).join(", ")}`);
      const runOne = async (g: Group): Promise<void> => {
        const rec = new Recorder(g.name);
        const missing = g.needs.filter((s) => !slotBox(s)?.online);
        if (missing.length) {
          rec.skip(g.title, `box(es) ${missing.join(",")} not online`);
        } else {
          const ctx: GroupCtx = {
            groupOk: (name) => {
              const s = summary[name];
              return !!s && s.fail === 0 && s.skip === 0 && s.pass > 0;
            },
            A: A!,
            B,
            R,
            rec,
            dir,
            box: (s) => slotBox(s)!,
            adopt: (acct, b) => {
              if (!accounts.includes(acct)) accounts.push(acct);
              if (!acct.boxes.includes(b)) acct.boxes.push(b);
              saveFleet(dir, accounts);
            },
          };
          try {
            await g.run(ctx);
          } catch (e) {
            rec.results.push({ name: `${g.name} crashed`, ok: false, detail: e instanceof Error ? (e.stack ?? e.message) : String(e), ms: 0 });
            rec.log(`✗ crashed: ${e instanceof Error ? e.message : String(e)}`);
          }
        }
        writeJson(dir, `${g.name}.json`, { group: g.name, title: g.title, results: rec.results });
        summary[g.name] = { pass: rec.passed, fail: rec.failed, skip: rec.skipped };
      };
      if (inPhase.every((g) => g.parallel !== false)) await Promise.all(inPhase.map(runOne));
      else for (const g of inPhase) await runOne(g);
      if (!reusePath) {
        await Promise.all([...needs].filter((s) => RELEASABLE.includes(s) && lastPhase(s) === phase).map(release));
        for (const s of needs) if (plan.get(s) === phase) void provision(s);
      }
    }
  } finally {
    if (dnsProbe) {
      // Issuance is over (or the run is ending): nothing after this counts, and a teardown removes records one by one.
      dnsProbe.endIssuance();
      await fleetRec.check("DNS: the box name and every label under it kept answering through issuance", async () => {
        const dark = dnsProbe!.dark();
        if (dark.length) throw new Error(dark.slice(0, 6).join("; "));
        return "no NODATA or NXDOMAIN on the box name or a random label under it (authoritative, 1.1.1.1, 8.8.8.8)";
      });
      await fleetRec.check("DNS: no address or CAA record was ever written for the account or its boxes", async () => {
        const written = dnsProbe!.recordsWritten();
        if (written.length) throw new Error(`records appeared under the account: ${written.slice(0, 6).join("; ")}`);
        return "the zone wildcard answered everything; only challenge TXT came and went";
      });
    }
    if (tail && tail.summary().available) {
      await fleetRec.check("Worker tail: no request ran out of CPU or resources (exceededCpu / 1102) on the gym Worker", async () => {
        const s = tail!.summary();
        if (s.events === 0) throw new Error("the tail connected but saw no request at all, so nothing was checked (wrangler's output format changed, or the tail dropped)");
        if (s.exceeded.length || s.error1102) throw new Error(`${s.exceeded.length} request(s): ${s.exceeded.slice(0, 5).map((e) => `${e.method} ${e.route} ${e.outcome}`).join("; ")}`);
        return `${s.events} Worker invocations, outcomes ${JSON.stringify(s.outcomes)}${s.nearBudget.length ? `; over 8 ms CPU: ${s.nearBudget.slice(0, 5).map((r) => `${r.method} ${r.route} ${r.cpuMsMax} ms`).join(", ")}` : ""}`;
      });
    }
    if (tail && tail.summary().available) {
      // The outcome label says "ok" for a request that used 100 ms of CPU on a Worker without a
      // CPU cap, so this reads the CPU itself (docs/runbooks/workers-cpu-budget.md). One slow first
      // request on a cold isolate is only reported; a route that is over often enough is a failure.
      await fleetRec.check("Worker tail: no route is systematically over the Free plan's 10 ms CPU", async () => {
        const s = tail!.summary();
        // On Workers Paid the cap is 30 s, so 10 ms is a number to watch, not a limit: set WORKERS_PLAN=paid.
        if (s.systematicOver.length && process.env.WORKERS_PLAN === "paid") {
          return `Workers Paid (no 10 ms cap); routes over 10 ms: ${s.systematicOver.slice(0, 5).map((r) => `${r.method} ${r.route} ${r.over10}/${r.n}`).join(", ")}`;
        }
        if (s.systematicOver.length) {
          throw new Error(s.systematicOver.slice(0, 5).map((r) => `${r.method} ${r.route} ${r.over10}/${r.n} over 10 ms`).join("; "));
        }
        const once = s.nearBudget.filter((r) => r.cpuMsMax > 10);
        return once.length
          ? `only single slow requests (cold isolates): ${once.slice(0, 5).map((r) => `${r.method} ${r.route} ${r.cpuMsMax} ms`).join(", ")}`
          : "every route stayed within 10 ms";
      });
    }
    if (acmeTrust.kind === "test") {
      const trust = acmeTrust;
      await fleetRec.check("the test CA kept the root this run started with (a new root means Pebble restarted mid-run)", async () => {
        const r = await testCaRootUnchanged(trust).catch((e) => {
          throw new SkipError(`the test CA did not answer at the end of the run: ${e instanceof Error ? e.message : String(e)}`);
        });
        if (!r.same) {
          throw new Error(`root ${trust.rootFingerprint.slice(0, 16)}… became ${r.now.slice(0, 16)}…: rerun the failed groups (the new root is in ${trust.rootsFile})`);
        }
        return `root ${r.now.slice(0, 16)}…`;
      });
    }
    writeJson(dir, "fleet-checks.json", fleetRec.results);
    summary.fleet = { pass: fleetRec.passed, fail: fleetRec.failed, skip: fleetRec.skipped };
    await doTeardown("end of run");
    if (dnsProbe) {
      await new Promise((r) => setTimeout(r, 15_000));
      dnsProbe.stop();
      writeJson(dir, "dns-probe-summary.json", dnsProbe.summary());
    }
    if (tail) {
      const s = tail.summary();
      tail.stop();
      setCurrentTail(null);
      writeJson(dir, "worker-tail.json", s);
      if (s.available && s.exceeded.length) log(`worker tail: ${s.exceeded.length} request(s) exceeded CPU or resources in total (see worker-tail.json)`);
    }
    if (keep && !reusePath) log(`--keep: fleet left up. Reuse: --reuse ${join(dir, "fleet.json")}`);
  }

  let left = await sweep(false).catch((e) => ({ status: 0, body: String(e) }));
  let leftServers = Array.isArray(left.body?.servers) ? left.body.servers : [];
  let leftDns = Number(left.body?.dnsWouldDelete ?? 0);
  if (!reusePath && !keep && (leftServers.length || leftDns)) {
    log(`after teardown: ${leftServers.length} gym server(s) and ${leftDns} gym DNS record(s) left — sweeping`);
    const swept = await sweep(true).catch((e) => ({ status: 0, body: String(e) }));
    writeJson(dir, "sweep.json", swept);
    left = await sweep(false).catch((e) => ({ status: 0, body: String(e) }));
    leftServers = Array.isArray(left.body?.servers) ? left.body.servers : [];
    leftDns = Number(left.body?.dnsWouldDelete ?? 0);
  }
  const issuanceCa =
    acmeTrust.kind === "no-account"
      ? null
      : { directory: acmeTrust.ca.directory, letsEncrypt: acmeTrust.kind === "letsencrypt", ...(acmeTrust.kind === "test" ? { rootFingerprint: acmeTrust.rootFingerprint } : {}) };
  writeJson(dir, "summary.json", { control: CONTROL, issuanceCa, startedAt, finishedAt: new Date(), summary, gymServersLeft: leftServers, gymDnsLeft: leftDns });
  log("──────── summary");
  let fail = 0;
  let skip = 0;
  for (const [name, s] of Object.entries(summary)) {
    log(`${s.fail ? "✗" : s.skip ? "·" : "✓"} ${name.padEnd(14)} ${s.pass} passed, ${s.fail} failed, ${s.skip} skipped`);
    fail += s.fail;
    skip += s.skip;
  }
  log(`gym-labelled servers still on UpCloud: ${leftServers.length}${leftServers.length ? " — " + leftServers.map((s: { title: string }) => s.title).join(", ") : ""}; gym DNS records left: ${leftDns}`);
  log(`checks: ${Object.values(summary).reduce((n, s) => n + s.pass + s.fail + s.skip, 0)} in ${Math.round((Date.now() - startedAt.getTime()) / 60_000)} min`);
  log(`artifacts: ${dir}/summary.json`);
  return fail ? 1 : skip ? 3 : 0;
}

/** Runs this same command again with `extra` in its environment (tsx's loader is in execArgv) and returns its exit code. */
function reexecWith(extra: Record<string, string>): Promise<number> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], { stdio: "inherit", env: { ...process.env, ...extra } });
    // The terminal sends SIGINT to both; the child tears its fleet down and exits, and this one waits for it.
    for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(sig, () => child.kill(sig));
    child.on("exit", (code, signal) => resolve(code ?? (signal ? 130 : 2)));
  });
}

main()
  .then((code) => process.exit(code))
  .catch((e) => {
    process.stdout.write(`[runner] crashed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
    process.exit(2);
  });
