// scripts/release.sh is the owner's interactive release script (docs/runbooks/
// final-deploy.md). Nothing here runs a real step: the modes under test are
// --list, --dry-run, --status and the phase-order refusal, all of which run with
// shims for every network tool on PATH that record any call.
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = resolve(__dirname, "..");
const SCRIPT = join(ROOT, "scripts/release.sh");
const SOURCE = readFileSync(SCRIPT, "utf8");
const RUNBOOK = readFileSync(join(ROOT, "docs/runbooks/final-deploy.md"), "utf8");
const REAL_GIT = spawnSync("bash", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();

type Env = { dir: string; home: string; calls: string };

function sandbox(): Env {
  const dir = mkdtempSync(join(tmpdir(), "release-test-"));
  const bin = join(dir, "bin");
  const home = join(dir, "home");
  mkdirSync(bin);
  mkdirSync(home);
  const calls = join(dir, "calls.log");
  writeFileSync(calls, "");
  for (const tool of ["gh", "wrangler", "flyctl", "curl", "npm", "npx", "dig", "xcodebuild", "openssl"]) {
    writeFileSync(join(bin, tool), `#!/bin/sh\necho "${tool} $*" >> "${calls}"\nexit 99\n`);
    chmodSync(join(bin, tool), 0o755);
  }
  // git: local reads work, anything that talks to a remote is recorded and refused
  writeFileSync(
    join(bin, "git"),
    `#!/bin/sh
for a in "$@"; do
  case "$a" in
    fetch|push|pull|clone|ls-remote|remote) echo "git $*" >> "${calls}"; exit 98 ;;
  esac
done
exec "${REAL_GIT}" "$@"
`,
  );
  chmodSync(join(bin, "git"), 0o755);
  return { dir, home, calls };
}

function run(env: Env, args: string[], extra: Record<string, string> = {}) {
  const r = spawnSync("bash", [SCRIPT, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    stdin: "ignore",
    env: {
      PATH: `${join(env.dir, "bin")}:/usr/bin:/bin:${process.execPath.replace(/\/node$/, "")}`,
      HOME: env.home,
      FLAGSHIP_RELEASE_HOME: join(env.home, ".flagship-release"),
      NO_COLOR: "1",
      ...extra,
    },
    timeout: 60_000,
  } as Parameters<typeof spawnSync>[2]);
  return { code: r.status, out: String(r.stdout), err: String(r.stderr) };
}
const calls = (env: Env) => readFileSync(env.calls, "utf8").trim();

const STEP_RE = /^(\d\d)\. (.+)$/gm;
function planSteps(out: string) {
  return [...out.matchAll(STEP_RE)].map((m) => ({ n: Number(m[1]), title: m[2]! }));
}

describe("release.sh", () => {
  it("is valid bash and bash 3.2 friendly", () => {
    const r = spawnSync("bash", ["-n", SCRIPT], { encoding: "utf8" });
    expect(r.status, r.stderr).toBe(0);
    expect(SOURCE).not.toMatch(/declare -A|mapfile|readarray|\$\{[A-Za-z_]+(,,|\^\^)\}/);
    expect(SOURCE.startsWith("#!/usr/bin/env bash")).toBe(true);
    expect(SOURCE).toContain("set -Eeuo pipefail");
    expect(SOURCE).toContain("trap on_exit EXIT");
  });

  it("--list prints the plan in two phases, every step with phase, commands, gate and rollback", () => {
    const env = sandbox();
    const r = run(env, ["--list"]);
    expect(r.code).toBe(0);
    const steps = planSteps(r.out);
    expect(steps).toHaveLength(32);
    expect(steps.map((s) => s.n)).toEqual(Array.from({ length: 32 }, (_, i) => i + 1));
    const phases = [...r.out.matchAll(/^ {4}phase ([AB]) \|/gm)].map((m) => m[1]);
    expect(phases).toHaveLength(32);
    expect(phases.slice(0, 21).every((p) => p === "A")).toBe(true);
    expect(phases.slice(21).every((p) => p === "B")).toBe(true);
    expect([...r.out.matchAll(/^ {4}gate: /gm)]).toHaveLength(32);
    expect([...r.out.matchAll(/^ {4}rollback: /gm)]).toHaveLength(32);
    // the plan is this release's: no one-time 0.3 step and nothing a person must know to skip
    for (const gone of ["Pre-GA scrub", "wipe", "hall of fame", "feat/UX", "Experimental", "PQ release key ceremony", "0.3 TS hub"])
      expect(steps.map((s) => s.title).join("\n"), gone).not.toContain(gone);
    expect(r.out).toContain("re-opens when the webapp shell version moved");
    expect(calls(env)).toBe("");
  });

  it("orders the steps as the runbook sections, with only the documented moves", () => {
    const env = sandbox();
    const r = run(env, ["--list"]);
    const sections = [...r.out.matchAll(/runbook: (\S+?)\. /g)].map((m) => m[1]);
    // 0 ready | 0b version | 1 plan | 1f one-time setup (read-only) | 2 lease | 3 endorse | 3b-3e artifacts, catalog,
    // runtime manifest, shell | 9 appliance builds start | 5 secrets | 6 gym | 4 migrations (after the gym gate)
    // | 7a DNS broker | 7 .com | 8 relay mesh check | 8e Rust relay (+ watch) | 14 cpu watch | 9 publish | 9 status
    // | 9b canary | 12 notice, reap | 10 Studios | 9 redeploy | 7 store art... | 11 stores | 11d older apps | 13 final
    expect(sections).toEqual([
      "0", "0b", "1", "1f", "2", "3", "3b", "3c", "3d", "3e", "9", "5", "6", "4", "7a", "7", "8", "8e", "14", "9", "9",
      "9b", "12", "12", "10", "10", "7", "11c", "11", "11", "11d", "13",
    ]);
    // every referenced heading exists verbatim in the runbook
    for (const m of r.out.matchAll(/runbook: (.+)$/gm)) {
      expect(RUNBOOK, m[1]).toContain(`## ${m[1]}`);
    }
    const idx = (needle: string) => planSteps(r.out).find((s) => s.title.includes(needle))!.n;
    // gym gate before any prod change; the one-time setup is checked before anything is signed or deployed
    expect(idx("One-time setup still in place")).toBeLessThan(idx("CA lease"));
    expect(idx("One-time setup still in place")).toBeLessThan(idx("Pending D1 migrations"));
    expect(idx("Gym gate")).toBeLessThan(idx("Pending D1 migrations"));
    expect(idx("Pending D1 migrations")).toBeLessThan(idx("Deploy .com"));
    expect(idx("Endorse")).toBeLessThan(idx("Start the VM appliance builds"));
    expect(idx("Bump the product version")).toBeLessThan(idx("Endorse"));
    expect(idx("Endorse")).toBeLessThan(idx("Build, sign and publish the box artifacts"));
    expect(idx("Build, sign and publish the box artifacts")).toBeLessThan(idx("Sign and publish the release catalog"));
    expect(idx("Deploy the DNS broker")).toBeLessThan(idx("Deploy .com"));
    expect(idx("Gym gate")).toBeLessThan(idx("Deploy the DNS broker"));
    expect(idx("Deploy .com")).toBeLessThan(idx("Reap orphaned"));
    // older apps are told to update only after the store builds exist (journal F9)
    expect(idx("Tell older apps to update")).toBeGreaterThan(idx("iOS: Release-clean"));
    expect(idx("Tell older apps to update")).toBeGreaterThan(idx("Android: release-clean"));
    expect(idx("Store art")).toBeLessThan(idx("iOS: Release-clean"));
    expect(idx("DEPLOYED-FINAL")).toBe(21);
    // the canary opens phase B: after the release is published, before the reap and the stores
    expect(idx("Canary cohorts")).toBe(22);
    // the relay: the mesh is checked (read-only) and the Rust relay deployed only after .com
    expect(idx("Deploy .com")).toBeLessThan(idx("Relay mesh: check"));
    expect(idx("Relay mesh: check")).toBeLessThan(idx("deploy the Rust relay as iad1"));
    expect(idx("deploy the Rust relay as iad1")).toBeLessThan(idx("Publish the VM appliances"));
    // G2: the signed runtime manifest is committed with the other signatures, before the gym and the .com deploy that serves it
    expect(idx("Sign and commit the runtime manifest")).toBeGreaterThan(idx("Sign and publish the release catalog"));
    expect(idx("Sign and commit the runtime manifest")).toBeLessThan(idx("Gym gate"));
    expect(idx("Sign and commit the runtime manifest")).toBeLessThan(idx("Deploy .com"));
    expect(idx("Bump the product version")).toBeLessThan(idx("Sign and commit the runtime manifest"));
    expect(idx("Canary cohorts")).toBeGreaterThan(idx("Sign and publish the release catalog"));
    expect(idx("Canary cohorts")).toBeGreaterThan(idx("Deploy .com"));
    // 0.4: the webapp shell is signed after the version bump and before the .com deploy that publishes it
    expect(idx("Sign the webapp shell")).toBeGreaterThan(idx("Bump the product version"));
    expect(idx("Sign the webapp shell")).toBeLessThan(idx("Deploy .com"));
  });

  it("signs the webapp shell only on --sign; the relay step deploys only the Rust mesh relay, the TS hub is a rollback (0.4)", () => {
    const body = SOURCE.slice(SOURCE.indexOf("run_shellsig() {"), SOURCE.indexOf("canary_percent() {"));
    expect(body.indexOf("webapp-shell.ts sign\n")).toBeLessThan(body.indexOf('confirm "Sign webapp shell'));
    expect(body).toContain('with_maintainers XA "$WT" npx tsx scripts/webapp-shell.ts sign --sign');
    expect(body).toContain("land_commits");
    const check = SOURCE.slice(SOURCE.indexOf("run_meshcheck() {"), SOURCE.indexOf("run_meshrelay() {"));
    expect(check).toContain("directory_lists");
    expect(check).not.toMatch(/flyctl (deploy|secrets (set|import)|certs add)|wrangler secret put|set_toml_var/);
    const relay = SOURCE.slice(SOURCE.indexOf("run_meshrelay() {"), SOURCE.indexOf("mesh_watch() {"));
    expect(relay).toContain("require_done meshcheck");
    expect(relay).toContain("fly.relay.mesh.toml");
    expect(relay).not.toMatch(/WX flyctl deploy -a \$RELAY_APP --remote-only/);
    for (const n of ["VOUCHER_SIGNING_KEYS", "OHTTP_GATEWAY_KEYS", "CLOUDFLARE_DIRECT_DNS_API_TOKEN", "WEBPUSH_VAPID_PRIVATE_KEY_PEM"])
      expect(SOURCE).toMatch(new RegExp(`KNOWN_SECRETS=\\([^)]*\\b${n}\\b`));
  });

  it("signs the runtime manifest only on --sign, never in a dry run, and the .com step refuses a null one without a typed reason (G2)", () => {
    const env = sandbox();
    const plan = run(env, ["--list"]).out;
    const step = plan.slice(plan.indexOf("Sign and commit the runtime manifest"), plan.indexOf("Start the VM appliance builds"));
    expect(step).toContain("runtime-manifest.ts release                    (preview: no signature, no write)");
    expect(step).toContain("runtime-manifest.ts release --sign");
    expect(step).toContain("runtime-manifest.ts verify --manifest release/runtime-manifest.json");
    expect(step).toContain("git add -- release/runtime-manifest.json");
    expect(step).toContain("runbook: 3d. Sign and commit the runtime manifest");
    expect(step).toContain("required");
    // the real run previews first, asks, then signs through the maintainers clone (the YubiKey tools) and lands the commit
    const body = SOURCE.slice(SOURCE.indexOf("run_runtime() {"), SOURCE.indexOf("canary_percent() {"));
    expect(body.indexOf("runtime-manifest.ts release\n")).toBeLessThan(body.indexOf("confirm \"Sign the runtime manifest"));
    expect(body.indexOf("confirm \"Sign the runtime manifest")).toBeLessThan(body.indexOf("release --sign"));
    expect(body).toContain("with_maintainers XA \"$WT\" npx tsx tools/box-artifact/runtime-manifest.ts release --sign");
    expect(body).toContain("commit_paths \"Runtime manifest: node $ver, sequence $seq\" release/runtime-manifest.json");
    expect(body).toContain("land_commits");
    const com = SOURCE.slice(SOURCE.indexOf("run_com() {"), SOURCE.indexOf("serving_relay_key() {"));
    expect(com).toContain("no-runtime-manifest");
    expect(com).toContain('probe_code "runtime manifest served" "$COM_URL/api/runtime/manifest" 200');
    const dry = run(env, ["--dry-run", "--only", "9"]);
    expect(planSteps(dry.out)).toEqual([{ n: 9, title: expect.stringContaining("Sign and commit the runtime manifest") }]);
    expect(calls(env)).toBe("");
  });

  it("--list --phase B lists only phase B", () => {
    const r = run(sandbox(), ["--list", "--short", "--phase", "B"]);
    const steps = planSteps(r.out);
    expect(steps[0]!.n).toBe(22);
    expect(steps).toHaveLength(11);
  });

  it("--dry-run --from 1 prints every command of phase A and runs no tool", () => {
    const env = sandbox();
    const r = run(env, ["--dry-run", "--from", "1"]);
    expect(r.code, r.err).toBe(0);
    expect(r.out).toContain("[dry-run]");
    const steps = planSteps(r.out);
    expect(steps.map((s) => s.n)).toEqual(Array.from({ length: 21 }, (_, i) => i + 1));
    expect(r.out).toContain("npm run deploy");
    expect(r.out).toContain("bash scripts/gym-release-run.sh");
    expect(r.out).toContain("node scripts/check-versions.mjs --write");
    expect(r.out).toContain("--signer-cmd");
    expect(r.out).toContain("endorse-release.mjs --to <PIN> --from <endorsed> --sign");
    expect(r.out).toContain("wrangler tail flagship-com --format json");
    // the two-Worker deploy: terminal-attached, domain prompt, webapp/remote post-checks
    expect(r.out).toContain("answer YES to the custom-domain prompt");
    expect(r.out).toContain("curl -sI https://webapp.flagshipserver.com/ ; curl -sI https://remote.flagshipserver.com/");
    expect(r.out).toContain("put the two custom_domain lines for webapp. and remote. back");
    // the one-time setup is checked read-only before anything is signed: the backup, the buckets, the wildcard
    expect(r.out).toContain("gh secret list");
    expect(r.out.indexOf("dig +short A anything-at-all")).toBeLessThan(r.out.indexOf("(cd apps/com && npm run deploy)"));
    expect(r.out.indexOf("wrangler r2 bucket create <name>")).toBeLessThan(r.out.indexOf("(cd apps/com && npm run deploy)"));
    // the relay: the mesh check, then the Rust relay as iad1 on one machine, the TS hubs only as rollback text
    for (const c of [
      "flyctl scale count 1 -a flagship-services --yes",
      "flyctl deploy -c fly.relay.mesh.toml -a flagship-services --remote-only --strategy=rolling --yes",
      "live-check.ts --relay iad1.tunnel.flagship.services --expect rust",
      "npm run ops -- mesh",
    ]) expect(r.out, c).toContain(c);
    const at = (c: string) => r.out.indexOf(c);
    expect(at("(cd apps/com && npm run deploy)")).toBeLessThan(at("directory.json"));
    expect(at("directory.json")).toBeLessThan(at("flyctl deploy -c fly.relay.mesh.toml"));
    // the one-time 0.3 mesh setup is gone from the plan
    for (const gone of ["relay-key.mjs new", "npm run relays -- add iad1", "flyctl certs add", "prod-mesh-dns.ts --apply", "wrangler secret put RELAY_MESH_KEY_SEED"])
      expect(r.out, gone).not.toContain(gone);
    expect(r.out).not.toMatch(/--strategy=immediate/);
    expect(calls(env)).toBe(""); // no gh, wrangler, flyctl, curl, npm, npx, dig, openssl, and no git fetch/push
    expect(existsSync(join(env.home, ".flagship-release"))).toBe(false); // nothing written, no worktree
  });

  it("--dry-run --only N shows one step", () => {
    const r = run(sandbox(), ["--dry-run", "--only", "10"]);
    expect(planSteps(r.out).map((s) => s.n)).toEqual([10]);
  });

  it("resumes at the first unfinished step from the state file and never rewrites it in a dry run", () => {
    const env = sandbox();
    const stateDir = join(env.home, ".flagship-release");
    mkdirSync(stateDir, { recursive: true });
    const sha = "0123456789abcdef0123456789abcdef01234567";
    const state = JSON.stringify({ pinned: sha, done: ["1", "2", "3"] }, null, 2) + "\n";
    writeFileSync(join(stateDir, "state.json"), state);

    const status = run(env, ["--status"]);
    expect(status.out).toContain(`pinned:      ${sha}`);
    // a state file of the 48-step plan recorded numbers: they read as the ids of that plan
    expect(status.out).toContain("done steps:  preflight version plan");
    expect(status.out).toContain("next step:   4");

    const dry = run(env, ["--dry-run", "--phase", "A"]);
    expect(dry.out).toContain("would start at step 4");
    expect(dry.out).toContain(sha);
    expect(planSteps(dry.out)[0]!.n).toBe(4);
    expect(readFileSync(join(stateDir, "state.json"), "utf8")).toBe(state);
    expect(calls(env)).toBe("");
  });

  it("maps an old 48-step state file onto the fitted plan: the folded one-time steps count as the setup check", () => {
    const env = sandbox();
    const stateDir = join(env.home, ".flagship-release");
    mkdirSync(stateDir, { recursive: true });
    const done = Array.from({ length: 19 }, (_, i) => String(i + 1)).concat(["21", "22", "23"]);
    writeFileSync(join(stateDir, "state.json"), JSON.stringify({ pinned: "a".repeat(40), done }) + "\n");
    const status = run(env, ["--status"]);
    expect(status.out).toContain("done steps:  preflight version plan lease catalogkeys pqkeys endorse artifacts catalog runtime shellsig kickoff secrets gym backup r2buckets feeddomain meshseed migrations dnsbroker dns com setup");
    // step 17 (the relay mesh check) is the first step of the fitted plan the old run never did
    expect(status.out).toContain("next step:   17");
    expect(calls(env)).toBe("");
  });

  it("keeps state in a helper that adds, queries and deletes list entries", () => {
    const env = sandbox();
    const home = join(env.home, ".flagship-release");
    const script = `RELEASE_SOURCE_ONLY=1 source ${SCRIPT}
st set pinned abc; st add done 1; st add done 2; st add done 2; st del done 1
echo "done=$(st_get done) pinned=$(st_get pinned)"; st_has done 2 && echo has2; st_has done 1 || echo no1
echo "open=$(phase_open A | wc -w | tr -d ' ')"`;
    const r = spawnSync("bash", ["-c", script], {
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: env.home, FLAGSHIP_RELEASE_HOME: home },
    });
    expect(r.stdout.trim().split("\n")).toEqual(["done=2 pinned=abc", "has2", "no1", "open=21"]);
    expect(JSON.parse(readFileSync(join(home, "state.json"), "utf8")).done).toEqual(["2"]);
  });

  it("refuses to run phase B before phase A is finished, with or without a terminal", () => {
    const env = sandbox();
    const r = run(env, ["--phase", "B"]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("refusing to run phase B before phase A");
    expect(calls(env)).toBe("");
  });

  it("refuses to run unattended: a real run needs a terminal and a phase", () => {
    const r = run(sandbox(), ["--phase", "A"]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("interactive");
  });

  it("rejects unknown flags and has no auto-yes flag", () => {
    expect(run(sandbox(), ["--yes-to-safe"]).code).toBe(2);
    expect(run(sandbox(), ["--yes"]).code).toBe(2);
    expect(SOURCE).not.toMatch(/yes-to-safe|--assume-yes|--auto-yes/);
  });

  it("never force-pushes, never uploads the Worker outside npm run deploy, never stages everything", () => {
    const env = sandbox();
    const plan = run(env, ["--list"]).out;
    for (const text of [SOURCE.replace(/^ *#.*$/gm, ""), plan]) {
      expect(text).not.toMatch(/push\s+(-f\b|--force)/);
      expect(text).not.toMatch(/force-with-lease/);
      expect(text).not.toMatch(/wrangler deploy(\s|$|")/);
      expect(text).not.toMatch(/git add (-A|--all|\.)(\s|$)/);
    }
    expect(SOURCE).toContain("npm run deploy");
    // the only pushes target main (fast-forward) or the device-results branch
    const pushes = [...SOURCE.matchAll(/push origin (\S+)/g)].map((m) => m[1]!.replace(/["')?]+$/, "").replace(/^"/, ""));
    expect(pushes.length).toBeGreaterThan(3);
    for (const p of pushes) expect(p).toMatch(/^HEAD:(main|refs\/heads\/(\$results|device-results\/<machine>-<date>))$/);
  });

  it("runs npm run deploy attached to the terminal and refuses .com without the backup", () => {
    expect(SOURCE).toMatch(/XA "\$WT\/apps\/com" npm run deploy\n/); // foreground: not piped, not redirected, not tee'd
    expect(SOURCE).not.toMatch(/npm run deploy\s*(\||>|2>)/);
    expect(SOURCE).toContain("no-backup-accepted");
    expect(SOURCE).toContain("answer YES");
  });

  it("never prints or stores the admin secret", () => {
    expect(SOURCE).toContain("read -rs ADMIN_SECRET");
    const leaks = SOURCE.split("\n").filter((l) => /(echo|printf|say)[^\n]*\$\{?ADMIN_SECRET/.test(l));
    expect(leaks).toHaveLength(1); // the curl config line, which goes to curl's stdin
    expect(leaks[0]).toContain("| curl -s -m 30 -K -");
    expect(SOURCE).not.toMatch(/export FLAGSHIP_ADMIN_SECRET=/); // only inside the with_secret subshell
    expect(SOURCE).toContain("unset FLAGSHIP_ADMIN_SECRET ADMIN_SECRET");
    expect(SOURCE).toContain('-K -'); // the curl header travels on stdin, not argv
  });

  it("also runs under the system bash 3.2 of macOS", () => {
    const sysbash = "/bin/bash";
    if (!existsSync(sysbash)) return;
    const env = sandbox();
    for (const args of [["--list", "--short"], ["--dry-run", "--from", "1"], ["--status"]]) {
      const r = spawnSync(sysbash, [SCRIPT, ...args], {
        cwd: ROOT,
        encoding: "utf8",
        env: { PATH: `${join(env.dir, "bin")}:/usr/bin:/bin:${process.execPath.replace(/\/node$/, "")}`, HOME: env.home, FLAGSHIP_RELEASE_HOME: join(env.home, ".flagship-release"), NO_COLOR: "1" },
      });
      expect(r.status, `${args.join(" ")}: ${r.stderr}`).toBe(0);
      expect(r.stderr).not.toMatch(/unbound variable|bad substitution|syntax error/);
    }
    expect(calls(env)).toBe("");
  });
});

// Step 27 (the reap): the gym sweep gate, the left-on-purpose review with its typed
// acknowledgement, and the owner checklist. The functions run for real in a sourced
// shell; every tool that would touch Cloudflare, UpCloud or the gym is a logging stub.
describe("release.sh step 19 (reap): cleanup review", () => {
  const goodPlan = {
    version: 1,
    generatedAt: "2026-10-18T12:00:00Z",
    apex: "flagship.services",
    zoneRecords: 2,
    knownAccounts: 1,
    protectedAccounts: ["playstore-test-0725"],
    serversChecked: true,
    summary: { dnsTotal: 2, dnsKeep: 2, dnsOrphan: 0, serversTotal: 1, serversKeep: 1, serversOrphan: 0, zoneRecordsAfter: 2 },
    accounts: [],
    dns: [
      { id: "a".repeat(32), name: "flagship.services", type: "CAA", owner: null, action: "keep", reason: "the zone apex" },
      { id: "b".repeat(32), name: "*.flagship.services", type: "A", owner: null, action: "keep", reason: "the zone's root wildcard", content: "149.248.216.86" },
    ],
    servers: [{ serverId: "00000000-0000-4000-8000-0000000000a1", title: "home", state: "started", labels: {}, action: "keep", owner: "playstore-test-0725", reason: "protected account" }],
  };
  function reapRun(env: Env, answers: string[], plan: unknown, extra: Record<string, string> = {}) {
    if (plan) writeFileSync(join(env.home, "pre-ga-reap-plan-after.json"), JSON.stringify(plan));
    const log = join(env.dir, "stubs.log");
    writeFileSync(log, "");
    const script = `RELEASE_SOURCE_ONLY=1 source ${SCRIPT}
WT=${ROOT}; DRY=0; PROBE_FAILS=0
require_done() { :; }; ensure_wt() { :; }; need_admin_secret() { ADMIN_SECRET=x; }
confirm() { echo "confirm: $1" >> ${log}; case "$1" in *"Treat the step"*) return 1 ;; esac; return 0; }
XA() { shift; echo "XA $*" >> ${log}; }
with_secret() { echo "with_secret $*" >> ${log}; }
mirror_dns_check() { echo "mirror-dns" >> ${log}; }
eval "\${XA_OVERRIDE:-:}"
run_reap`;
    const secrets = join(env.dir, "gym-secrets.env");
    writeFileSync(secrets, "GYM_DEMO_IRK_KEK=k\nGYM_ADMIN_SECRET=gym-s3cret\n");
    const r = spawnSync("bash", ["-c", script], {
      encoding: "utf8",
      input: answers.join("\n") + "\n",
      env: { PATH: `${join(env.dir, "bin")}:/usr/bin:/bin:${process.execPath.replace(/\/node$/, "")}`, HOME: env.home, FLAGSHIP_RELEASE_HOME: join(env.home, ".flagship-release"), NO_COLOR: "1", FLAGSHIP_GYM_LOCK: join(env.dir, "no-gym.lock"), FLAGSHIP_GYM_SECRETS_FILE: secrets, ...extra },
    });
    return { code: r.status, out: r.stdout, err: r.stderr, log: readFileSync(log, "utf8"), state: () => JSON.parse(readFileSync(join(env.home, ".flagship-release", "state.json"), "utf8")) };
  }
  const CHECKS = ["checked", "skipped", "checked", "checked", "skipped"];

  it("is a plan step with the sweep, the review and the checklist in its commands", () => {
    const out = run(sandbox(), ["--list"]).out;
    const reap = out.slice(out.indexOf("Reap orphaned"));
    expect(reap).toContain("sweep-cli.ts --destroy");
    expect(reap).not.toContain("(optional)");
    expect(reap).toContain("flagship-locks/gym.lock");
    expect(reap).toContain("reap-orphans.mjs --review --plan ~/pre-ga-reap-plan-after.json");
    expect(reap).toContain("UpCloud console, Hetzner, flagshipserver.com Cloudflare zone, R2 buckets, Fly");
  });

  it("sweeps by default, reviews what is left, and finishes only after reviewed and the five checklist answers", () => {
    const env = sandbox();
    const r = reapRun(env, ["sweep", "reviewed", ...CHECKS], goodPlan);
    expect(r.code, r.err).toBe(0);
    const order = ["sweep-cli.ts", "sweep-cli.ts --destroy", "--show --out", "--apply --plan", "zone-health"].map((n) => r.log.indexOf(n));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(r.out).toContain("Left on purpose in flagship.services");
    expect(r.out).toContain("DNS records kept: 2 of 2");
    expect(r.out).toContain("Servers kept (UpCloud servers labelled flagship-demo): 1 of 1");
    for (const t of ["UpCloud console", "Hetzner", "153213447", "flagshipserver.com", "R2 buckets", "Fly:"]) expect(r.out).toContain(t);
    const st = r.state();
    expect(st.reapGymSweep).toBe("swept");
    expect(st.reapOwnerChecklist).toBe("upcloud=checked hetzner=skipped cfcom=checked r2=checked fly=skipped");
    expect(st.reapReviewed).toMatch(/^2\d{3}-/);
  });

  it("refuses the sweep while the gym lock exists, and runs nothing", () => {
    const env = sandbox();
    const lock = join(env.dir, "gym.lock");
    mkdirSync(lock);
    const r = reapRun(env, ["sweep"], goodPlan, { FLAGSHIP_GYM_LOCK: lock });
    expect(r.code).not.toBe(0);
    expect(r.err).toContain("holds " + lock);
    expect(r.log).not.toContain("sweep-cli");
    expect(r.log).not.toContain("--apply");
  });

  it("sweeps with the gym secret from .gym-secrets.env, never prod's, and never in the log", () => {
    const env = sandbox();
    const xa = `XA() { shift; echo "XA $* gym=\${GYM_ADMIN_SECRET:-none} prod=\${FLAGSHIP_ADMIN_SECRET:-none}" >> ${join(env.dir, "stubs.log")}; }`;
    const r = reapRun(env, ["sweep", "reviewed", ...CHECKS], goodPlan, { FLAGSHIP_ADMIN_SECRET: "prod-s3cret", XA_OVERRIDE: xa });
    expect(r.code, r.err).toBe(0);
    expect(r.log).toMatch(/sweep-cli\.ts gym=gym-s3cret prod=none/);
    expect(r.out + r.err).not.toContain("gym-s3cret");
  });

  it("stops before the destroy prompt when the gym secret is missing or the dry run is refused", () => {
    const env = sandbox();
    const none = reapRun(env, ["sweep", ""], goodPlan, { FLAGSHIP_GYM_SECRETS_FILE: join(env.dir, "absent.env") });
    expect(none.code).not.toBe(0);
    expect(none.err).toContain("needs GYM_ADMIN_SECRET");
    expect(none.log).not.toContain("sweep-cli");
    const refusing = `XA() { shift; echo "XA $*" >> ${join(env.dir, "stubs.log")}; case "$*" in *sweep-cli*) fail "command failed (1)" ;; esac; }`;
    const refused = reapRun(sandbox(), ["sweep", "y"], goodPlan, { XA_OVERRIDE: refusing });
    expect(refused.code).not.toBe(0);
    expect(refused.log).not.toContain("confirm: Destroy");
    expect(refused.log).not.toContain("--destroy");
  });

  it("lets the owner skip the gym sweep only by typing skip-gym, and records it", () => {
    const skipped = reapRun(sandbox(), ["skip-gym", "reviewed", ...CHECKS], goodPlan);
    expect(skipped.code, skipped.err).toBe(0);
    expect(skipped.log).not.toContain("sweep-cli");
    expect(skipped.state().reapGymSweep).toBe("skipped");
    const vague = reapRun(sandbox(), ["y"], goodPlan);
    expect(vague.code).not.toBe(0);
    expect(vague.log).not.toContain("sweep-cli");
  });

  it("does not finish without the typed reviewed, or with a vague checklist answer", () => {
    const noAck = reapRun(sandbox(), ["skip-gym", "ok"], goodPlan);
    expect(noAck.code).not.toBe(0);
    expect(noAck.err).toContain("not acknowledged");
    const vague = reapRun(sandbox(), ["skip-gym", "reviewed", "checked", "yes"], goodPlan);
    expect(vague.code).not.toBe(0);
    expect(vague.err).toContain("answer checked or skipped for hetzner");
  });

  it("stops at the review while the second dry run still lists deletions", () => {
    const left = { ...goodPlan, dns: [...goodPlan.dns, { id: "c".repeat(32), name: "bob.flagship.services", type: "CAA", owner: "bob", action: "orphan", reason: "no account of this name in D1" }] };
    const r = reapRun(sandbox(), ["skip-gym", "reviewed", ...CHECKS], left);
    expect(r.out).toContain("STILL LISTED FOR DELETION");
    expect(r.err).toContain("still lists records or servers to delete");
    expect(r.code).toBe(11);
    expect(r.state().reapReviewed).toBeUndefined();
  });

  it("runbooks describe the same default sweep, review and checklist", () => {
    const scrub = readFileSync(join(ROOT, "docs/runbooks/pre-ga-scrub.md"), "utf8");
    for (const doc of [RUNBOOK, scrub]) {
      expect(doc).toContain("--review --plan");
      expect(doc).toContain("reviewed");
      expect(doc).toContain("skip-gym");
      expect(doc).toContain("gym.lock");
      for (const t of ["Hetzner", "153213447", "R2", "Fly", "UpCloud console", "flagshipserver.com"]) expect(doc, t).toContain(t);
    }
  });
});

// The parsers the steps depend on, fed with REAL captured outputs of the tools
// (scripts/release-fixtures/, captured 2026-10-18 from read-only commands; the D1
// ledger one is synthetic in wrangler's documented --json shape because the live
// read was not run from the automation). Same functions the script calls.
describe("release.sh parsers against captured tool output", () => {
  const FX = join(ROOT, "scripts/release-fixtures");
  const fx = (n: string) => readFileSync(join(FX, n), "utf8");
  const sh = (fn: string, input: string, extra = "") => {
    const r = spawnSync("bash", ["-c", `RELEASE_SOURCE_ONLY=1 source ${SCRIPT}\n${extra}\n${fn}`], {
      encoding: "utf8",
      input,
      env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), FLAGSHIP_RELEASE_HOME: join(tmpdir(), "release-parsers") },
    });
    return { code: r.status, out: r.stdout.trim(), err: r.stderr };
  };

  it("canary: the release's percent from the list, the verdict from npm run canary --json", () => {
    const dir = mkdtempSync(join(tmpdir(), "canary-list-"));
    const c = "0123456789abcdef0123456789abcdef01234567";
    writeFileSync(join(dir, "list.json"), JSON.stringify({ version: 2, floor: 0, releases: [{ commit: c, rolloutPercent: 5 }] }));
    expect(sh(`canary_percent ${join(dir, "list.json")} ${c}`, "").out).toBe("5");
    expect(sh(`canary_percent ${join(dir, "list.json")} ${"f".repeat(40)}`, "").out).toBe("");
    const rows = (verdict: unknown) => JSON.stringify({ rows: [{ release: c, verdict }] });
    expect(sh("canary_verdict", rows({ action: "widen", next: 20, reason: "x" })).out).toBe("widen 20");
    expect(sh("canary_verdict", rows({ action: "stop", reason: "x" })).out).toBe("stop");
    expect(sh("canary_verdict", JSON.stringify({ rows: [] })).out).toBe("wait");
  });

  it("wrangler secret list -> names", () => {
    const r = sh("json_names", fx("wrangler-secret-list.json"));
    const names = r.out.split("\n");
    expect(names).toContain("ACCOUNT_READ_TOKEN_SECRET");
    expect(names.length).toBe(JSON.parse(fx("wrangler-secret-list.json")).length);
    expect(names.every((n) => /^[A-Z0-9_]+$/.test(n))).toBe(true);
    expect(fx("wrangler-secret-list.json")).not.toMatch(/"value"/);
  });

  it("DNS_BROKER_URL from apps/com/wrangler.toml: commented out or absent means none (step 20 skips)", () => {
    const dir = mkdtempSync(join(tmpdir(), "broker-url-"));
    const f = join(dir, "wrangler.toml");
    writeFileSync(f, 'A = "1"\n# DNS_BROKER_URL = "https://commented.example"\n');
    expect(sh(`dns_broker_url ${f}`, "").out).toBe("");
    writeFileSync(f, 'A = "1"\n# DNS_BROKER_URL = "https://commented.example"\nDNS_BROKER_URL = "https://flagship-dns-broker.example.workers.dev"\n');
    expect(sh(`dns_broker_url ${f}`, "").out).toBe("https://flagship-dns-broker.example.workers.dev");
    expect(sh(`dns_broker_url ${join(ROOT, "apps/com/wrangler.toml")}`, "").out).toBe("");
  });

  it("gh secret list -> names", () => {
    expect(sh("gh_secret_names", fx("gh-secret-list.txt")).out).toBe("BILLING_MIRROR_DEPLOY_KEY");
    expect(sh("gh_secret_names", "").out).toBe("");
  });

  it("schema_version ledger -> pending migration files", () => {
    const dir = join(ROOT, "packages/storage/migrations");
    const r = sh(`pending_migrations ${dir}`, fx("wrangler-d1-ledger.synthetic.json"));
    // The fixture ledger ends at 0104, so everything after it is pending.
    expect(r.out).toMatch(/^0105_re_pair_proof\.sql$/m);
    expect(r.out).toMatch(/^0106_outbound_hosts\.sql$/m);
    expect(r.out).toMatch(/^0107_boot_suspensions\.sql$/m);
    expect(r.out).toMatch(/^0108_re_pair_veto\.sql$/m);
    expect(r.out).toMatch(/^0109_recovery_record_v2\.sql$/m);
    expect(r.out).toMatch(/^0110_watch_boot_keys\.sql$/m);
    expect(r.out).toMatch(/^0111_voici_names\.sql$/m);
    expect(r.out).toMatch(/^0112_recovery_passkey_key\.sql$/m);
    expect(r.out).toMatch(/^0113_adapter_attestations\.sql$/m);
    expect(r.out).toMatch(/^0114_server_boot_keys\.sql$/m);
    expect(r.out).toMatch(/^0115_pq_key_bindings\.sql$/m);
    expect(r.out).toMatch(/^0116_assurance_policy_changes\.sql$/m);
    expect(r.out).toMatch(/^0117_server_order_pq_signature\.sql$/m);
    expect(r.out).toMatch(/^0118_boot_unlock_v2\.sql$/m);
    expect(r.out).toMatch(/^0119_update_receipts\.sql$/m);
    // Feature branches park their own migrations below the ledger's end (0090-0094, 0099): only the ones after it count here.
    expect(r.out.split("\n").filter((f) => f >= "0105")).toEqual(readdirSync(dir).filter((f) => /^\d{4}_.*\.sql$/.test(f) && f >= "0105").sort());
    // a ledger that has everything -> nothing pending
    const all = JSON.stringify([{ results: readdirSync(dir).filter((f) => /^\d{4}_.*\.sql$/.test(f)).map((f) => ({ version: f.slice(0, 4) })) }]);
    expect(sh(`pending_migrations ${dir}`, all).out).toBe("");
  });

  it("this release's migrations: every file after the previous release's last, as ranges", () => {
    const dir = mkdtempSync(join(tmpdir(), "release-migrations-"));
    for (const f of ["0162_a.sql", "0163_b.sql", "0165_c.sql", "0166_d.sql", "0168_e.sql", "README.md"]) writeFileSync(join(dir, f), "");
    expect(sh(`release_migrations ${dir}`, "").out).toBe("0163, 0165-0166, 0168");
    expect(sh(`release_migrations ${mkdtempSync(join(tmpdir(), "release-migrations-none-"))}`, "").out).toBe("none");
    const real = readdirSync(join(ROOT, "packages/storage/migrations")).filter((f) => /^\d{4}_.*\.sql$/.test(f) && f > "0163").map((f) => f.slice(0, 4)).sort();
    const ranges: string[] = [];
    for (const n of real) {
      const last = ranges[ranges.length - 1];
      const end = last?.split("-").pop();
      if (end && Number(n) === Number(end) + 1) ranges[ranges.length - 1] = `${last!.split("-")[0]}-${n}`;
      else ranges.push(n);
    }
    expect(sh(`release_migrations ${join(ROOT, "packages/storage/migrations")}`, "").out).toBe(ranges.join(", "));
  });

  it("the migrations step names this release's migrations, not an older release's", () => {
    const r = run(sandbox(), ["--list"]);
    expect(r.out).toMatch(/New since the last release \(0162\): 0163-\d{4}/);
    expect(r.out).not.toContain("For 0.4 that is");
  });

  it("gh run list -> green runs after the endorsement, newest first", () => {
    expect(sh("runs_after", fx("gh-run-list.json")).out.split("\n")).toEqual(["39160505562", "39158345483", "39153553427", "39142014433"]);
    expect(sh("runs_after 2026-10-18T19:00:00Z", fx("gh-run-list.json")).out.split("\n")).toEqual(["39160505562", "39158345483"]);
    expect(sh("runs_after 2027-01-01T00:00:00Z", fx("gh-run-list.json")).out).toBe("");
  });

  it("gh api artifacts -> which arch a run built", () => {
    expect(sh("artifacts_have amd64", fx("gh-run-artifacts.json")).code).toBe(0);
    expect(sh("artifacts_have arm64", fx("gh-run-artifacts.json")).code).toBe(1);
    expect(sh("artifacts_have arm64", fx("gh-run-artifacts-arm64.json")).code).toBe(0);
    expect(sh("artifacts_have amd64", fx("gh-run-artifacts-arm64.json")).code).toBe(1);
    const expired = JSON.stringify({ artifacts: [{ name: "vm-appliance-amd64", expired: true }] });
    expect(sh("artifacts_have amd64", expired).code).toBe(1);
  });

  it("gh run view --json jobs -> the boot smoke step state", () => {
    expect(sh("smoke_state", fx("gh-run-view-jobs.json")).out).toBe("success");
    expect(sh("smoke_state", fx("gh-run-view-jobs-arm64.json")).out).toBe("success");
    const failed = JSON.parse(fx("gh-run-view-jobs.json"));
    for (const s of failed.jobs[0].steps) if (/boot smoke/i.test(s.name)) s.conclusion = "failure";
    expect(sh("smoke_state", JSON.stringify(failed)).out).toBe("failure");
    expect(sh("smoke_state", JSON.stringify({ jobs: [{ steps: [{ name: "Set up job", conclusion: "success" }] }] })).out).toBe("");
  });

  it("flyctl ips list agrees with the relay addresses in apps/com/wrangler.toml", () => {
    const ips = fx("flyctl-ips.txt");
    const [v4, v6] = sh("relay_ips", "", `WT=${ROOT}`).out.split(" ");
    expect(v4).toBe("149.248.216.86");
    expect(sh(`ips_agree ${v4} ${v6}`, ips).code).toBe(0);
    expect(sh(`ips_agree 1.2.3.4 ${v6}`, ips).code).toBe(1);
    expect(sh(`ips_agree ${v4} 2001:db8::1`, ips).code).toBe(1);
  });

  it("relay mesh: the buckets wrangler.toml binds, the ones R2 lacks", () => {
    const want = sh("wrangler_buckets", readFileSync(join(ROOT, "apps/com/wrangler.toml"), "utf8")).out.split("\n");
    expect(want).toEqual(expect.arrayContaining(["flagship-relay-feed", "flagship-voici", "flagship-iso", "flagship-adapters"]));
    const have = sh("r2_bucket_names", fx("wrangler-r2-bucket-list.synthetic.txt")).out;
    expect(have.split("\n")).toEqual(["flagship-adapters", "flagship-d1-backups", "flagship-iso", "flagship-iso-temp"]);
    expect(sh("r2_bucket_names", JSON.stringify([{ name: "flagship-iso" }, { name: "flagship-voici" }])).out).toBe("flagship-iso\nflagship-voici");
    const missing = sh(`names_missing "$(printf '%s\n' ${have.split("\n").join(" ")})"`, want.join("\n") + "\n").out.split("\n");
    expect([...missing].sort()).toEqual(["flagship-marketplace", "flagship-relay-feed", "flagship-voici"]);
  });

  it("relay mesh: admission state, the directory, a relay's health, the tunnel-count rule", () => {
    const k = "a".repeat(64);
    const list = JSON.stringify({ relays: [{ relayId: "iad1", relayKey: k, retiredAt: null }, { relayId: "old1", relayKey: "b".repeat(64), retiredAt: 5 }] });
    expect(sh("relay_admitted iad1", list).out).toBe(`active ${k}`);
    expect(sh("relay_admitted old1", list).out).toBe(`retired ${"b".repeat(64)}`);
    expect(sh("relay_admitted ams1", list).out).toBe("");
    expect(sh("relay_admitted iad1", "Refused").out).toBe("");
    const dir = JSON.stringify({ directory: { directoryVersion: 2, relays: [{ relayId: "iad1", relayKey: k }] }, signature: "x" });
    expect(sh(`directory_lists iad1 ${k}`, dir).code).toBe(0);
    expect(sh("directory_lists iad1", dir).code).toBe(0);
    expect(sh(`directory_lists iad1 ${"c".repeat(64)}`, dir).code).toBe(1);
    expect(sh("directory_lists ams1", dir).code).toBe(1);
    expect(sh("directory_lists iad1", "<html>").code).toBe(1);
    // the Rust relay's body (http.rs health) and the TS hub's (server.ts), mesh on and off
    const rust = { ok: true, runtime: "rust", tunnelsOnline: 41, mesh: { relayId: "iad1", ready: true, readiness: [] } };
    expect(sh("health_line", JSON.stringify(rust)).out).toBe("rust ready 41");
    expect(sh("health_line", JSON.stringify({ ...rust, mesh: { relayId: "iad1", ready: false, readiness: ["stale head"] } })).out).toBe("rust not-ready 41 stale_head");
    expect(sh("health_line", JSON.stringify({ ok: true, nodeVersion: "v24.1.0", mesh: { ready: true, reasons: [] } })).out).toBe("ts ready -");
    expect(sh("health_line", JSON.stringify({ ok: true, nodeVersion: "v24.1.0" })).out).toBe("ts no-mesh -");
    expect(sh("health_line", "").out).toBe("unknown no-mesh -");
    expect(sh("tunnels_ok 80 100 90", "").code).toBe(0);
    expect(sh("tunnels_ok 79 100 90", "").code).toBe(1);
    expect(sh("tunnels_ok 40 '' 50", "").code).toBe(0);
    expect(sh("tunnels_ok 39 '' 50", "").code).toBe(1);
  });

  it("relay mesh: the mesh check reads RELAY_MESH and TUNNEL_HUB_URL from wrangler.toml, which keeps the mesh on", () => {
    const dir = mkdtempSync(join(tmpdir(), "toml-"));
    const f = join(dir, "wrangler.toml");
    writeFileSync(f, 'A = "1"\nRELAY_MESH = "on"\nTUNNEL_HUB_URL = "wss://tunnel.flagship.services:8443/tunnel"\n# RELAY_MESH = "x"\n');
    expect(sh(`toml_var ${f} RELAY_MESH`, "").out).toBe("on");
    expect(sh(`toml_var ${f} TUNNEL_HUB_URL`, "").out).toBe("wss://tunnel.flagship.services:8443/tunnel");
    // production turned the mesh on in 0.3 (2026-11-05); the check fails a tree that lost it
    const prod = join(ROOT, "apps/com/wrangler.toml");
    expect(sh(`toml_var ${prod} RELAY_MESH`, "").out).toBe("on");
    expect(sh(`toml_var ${prod} TUNNEL_HUB_URL`, "").out).toBe("wss://tunnel.flagship.services:8443/tunnel");
  });


  it("backup-recipient.pub: the placeholder is refused, a real age key is accepted", () => {
    expect(readFileSync(join(ROOT, ".maintainers/backup-recipient.pub"), "utf8").length).toBeGreaterThan(0);
    expect(sh("age_recipient_ok", fx("backup-recipient.placeholder.pub")).code).toBe(1);
    expect(sh("age_recipient_ok", fx("backup-recipient.valid.synthetic.pub")).code).toBe(0);
    expect(sh("age_recipient_ok", "age1short\n").code).toBe(1);
    expect(sh("age_recipient_ok", "").code).toBe(1);
  });

  it("the run a workflow dispatch started -> its id", () => {
    expect(sh("newest_run_since 2026-10-18T19:00:00Z", fx("gh-run-list.json")).out).toBe("39160505562");
    expect(sh("newest_run_since 2026-10-18T18:00:00Z", fx("gh-run-list.json")).out).toBe("39160505562");
    expect(sh("newest_run_since 2027-01-01T00:00:00Z", fx("gh-run-list.json")).out).toBe("");
  });

  it("latest.json of the backup: fresh and keyed, else refused (synthetic shape from the runbook)", () => {
    const at = (min: number) => new Date(Date.now() - min * 60000).toISOString();
    const good = JSON.stringify({ takenAt: at(2), tables: 89, key: "d1/daily/2026-10-18.sql.gz.age" });
    expect(sh("latest_json_ok 15", good).code).toBe(0);
    expect(sh("latest_json_ok 15", good).out).toContain("tables 89");
    expect(sh("latest_json_ok 15", JSON.stringify({ takenAt: at(300), tables: 89, key: "d1/daily/x" })).code).toBe(1);
    expect(sh("latest_json_ok 15", JSON.stringify({ takenAt: at(2), tables: 0, key: "d1/daily/x" })).code).toBe(1);
    expect(sh("latest_json_ok 15", JSON.stringify({ takenAt: at(2), tables: 89, key: "other/x" })).code).toBe(1);
    expect(sh("latest_json_ok 15", "not json").code).toBe(1);
  });

  it("git diff names -> box files and test filters", () => {
    const names = fx("git-diff-names.txt");
    const box = sh("box_files_in", names).out.split("\n");
    expect(box).toContain("packages/server-daemon/src/doorbell.ts");
    expect(box.every((f) => /^(packages\/(server-daemon|boot-core|protocol|tunnel-protocol|llm-providers)|installer|package(-lock)?\.json)/.test(f))).toBe(true);
    expect(sh("box_files_in", "apps/web/public/index.html\ndocs/x.md\n").out).toBe("");
    const filters = sh("test_filters_from_names", names).out.split(/\s+/);
    expect(filters).toEqual(expect.arrayContaining(["scripts", "apps/com", "packages/server-daemon"]));
  });
});

describe("the app browser ships on only if the release gym proves it (owner decision 2026-10-24)", () => {
  const GYM_RUN = join(ROOT, "scripts/gym-release-run.sh");

  // Runs gym-release-run.sh with a stub runner that writes each pass's summary.json, as shared-run does.
  function gymRun(arch: Record<string, { pass: number; fail: number; skip: number }>, archCode: number) {
    const dir = mkdtempSync(join(tmpdir(), "gym-release-"));
    const bin = join(dir, "bin");
    mkdirSync(bin);
    const fixtures = join(dir, "fx");
    mkdirSync(fixtures);
    writeFileSync(join(fixtures, "arch-v2.json"), JSON.stringify({ summary: arch }));
    writeFileSync(join(fixtures, "classic.json"), JSON.stringify({ summary: { core: { pass: 3, fail: 0, skip: 0 } } }));
    writeFileSync(join(fixtures, "arch-v2.code"), String(archCode));
    writeFileSync(join(fixtures, "classic.code"), "0");
    writeFileSync(
      join(bin, "npx"),
      `#!/bin/sh\nmkdir -p "$GYM_RUN_DIR"\ncp "${fixtures}/$GYM_BOX_STACK.json" "$GYM_RUN_DIR/summary.json"\nexit $(cat "${fixtures}/$GYM_BOX_STACK.code")\n`,
    );
    chmodSync(join(bin, "npx"), 0o755);
    const secrets = join(dir, "gym.env");
    writeFileSync(secrets, "GYM_ADMIN_SECRET=x\nGYM_DEMO_IRK_KEK=y\n");
    const r = spawnSync("bash", [GYM_RUN, "--skip-refresh"], {
      cwd: ROOT,
      encoding: "utf8",
      env: { PATH: `${bin}:/usr/bin:/bin:${process.execPath.replace(/\/node$/, "")}`, HOME: dir, GYM_SECRETS_FILE: secrets, FLAGSHIP_GYM_LOCK: join(dir, "gym.lock"), GYM_INSTALLER_GIT_REF: "a".repeat(40), GYM_RELAYS_DRY_RUN: "1" },
      timeout: 60_000,
    });
    const out = `${r.stdout}${r.stderr}`;
    const runDir = /\(written to (gym-results\/release-\S+-arch-v2)\/browser-verdict\)/.exec(out)?.[1];
    const verdict = runDir ? readFileSync(join(ROOT, runDir, "browser-verdict"), "utf8").trim() : null;
    for (const d of readdirSync(join(ROOT, "gym-results")).filter((n) => runDir && (n === runDir.split("/")[1] || n === runDir.split("/")[1]!.replace(/-arch-v2$/, "-classic")))) {
      spawnSync("rm", ["-rf", join(ROOT, "gym-results", d)]);
    }
    spawnSync("rm", ["-rf", dir]);
    return { code: r.status, out, verdict };
  }

  const appBrowser = JSON.parse(readFileSync(join(ROOT, "release/box-release.json"), "utf8")).appBrowser === true;

  it("only the browser group failing exits 6 and writes its verdict on its own", () => {
    const r = gymRun({ core: { pass: 5, fail: 0, skip: 0 }, "browser-grants": { pass: 0, fail: 1, skip: 0 } }, 1);
    expect(r.code, r.out).toBe(6);
    expect(r.verdict).toBe("fail");
    expect(r.out).toMatch(/policed app browser \(appBrowser (true|false)\): fail/);
    expect(r.out).toContain("the app browser must ship off");
    // The relays come up for the run (no refresh: gym-relays.sh on) and stop when it ends.
    expect(r.out).toContain("bash scripts/gym-relays.sh on");
    expect(r.out).toMatch(/DRY-RUN would list machines, turn autostart off and stop each machine/);
  });

  it("another group failing too is arch-v2 not ready (5), not a browser-only verdict", () => {
    const r = gymRun({ core: { pass: 4, fail: 1, skip: 0 }, "browser-grants": { pass: 0, fail: 1, skip: 0 } }, 1);
    expect(r.code, r.out).toBe(5);
    expect(r.verdict).toBe("fail");
  });

  it("a green browser group is pass when the release turns it on, off when it ships off", () => {
    const r = gymRun({ core: { pass: 5, fail: 0, skip: 0 }, "browser-grants": { pass: appBrowser ? 6 : 1, fail: 0, skip: 0 } }, 0);
    expect(r.code, r.out).toBe(0);
    expect(r.verdict).toBe(appBrowser ? "pass" : "off");
  });

  it("release.sh offers to ship the browser off on exit 6, through set-app-browser.mjs, and lands it", () => {
    const step = SOURCE.slice(SOURCE.indexOf("run_gym() {"), SOURCE.indexOf("run_gym() {") + 6000);
    expect(step).toMatch(/\n\s+6\) warn "every group is green except the policed app browser/);
    expect(step).toContain("WX node scripts/set-app-browser.mjs off");
    expect(step).toContain('commit_paths "Ship the app browser off (the release gym did not prove it)"');
    expect(step).toContain("the app browser ships OFF in this release");
    expect(SOURCE).toMatch(/6 = only the policed browser failed: ship it off/);
    expect(RUNBOOK).toContain("node scripts/set-app-browser.mjs off");
    expect(RUNBOOK).toContain("browser-verdict");
  });

  it("the browser-grants group fails, never skips, when the release turns the browser on", () => {
    const src = readFileSync(join(ROOT, "tools/live-e2e/groups/release03/browserGrants.ts"), "utf8");
    expect(src).toContain("BOX_RELEASE.appBrowser");
    expect(src).not.toMatch(/rec\.skip\(/);
  });
});
