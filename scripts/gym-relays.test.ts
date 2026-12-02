import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

// scripts/gym-relays.sh against a stub flyctl: `machines list --json` answers from a fixture per app, `ips list`,
// `ips allocate-v4` and `ips release` keep the IPv4 app's addresses in a file, every other call is logged. curl,
// openssl, dig, wrangler and the DNS tool are stubs too: the gym Worker's secret lives in a file the endpoints
// "fetch" reads back. HOME points at the temp dir so the real ~/.fly/bin/flyctl is never on PATH.

const SCRIPT = join(__dirname, "gym-relays.sh");
let dir = "";
let log = "";

function machine(id: string, state: string, autostart: boolean) {
  return { id, state, config: { services: [{ internal_port: 8443, autostart }, { internal_port: 3000, autostart }] } };
}

function fixture(app: string, ms: unknown[]) {
  writeFileSync(join(dir, "fx", `${app}.json`), JSON.stringify(ms));
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "gym-relays-"));
  log = join(dir, "calls.log");
  mkdirSync(join(dir, "bin"));
  mkdirSync(join(dir, "fx"));
  const stub = (name: string, body: string) => {
    writeFileSync(join(dir, "bin", name), `#!/usr/bin/env bash\n${body}\n`);
    chmodSync(join(dir, "bin", name), 0o755);
  };
  stub(
    "flyctl",
    `if [ "$1 $2" = "machines list" ]; then cat "${dir}/fx/$4.json"; exit 0; fi
echo "$*" >> "${log}"
v4="${dir}/v4.txt"
if [ "$1 $2" = "ips list" ]; then
  [ -f "${dir}/ips-list-fails" ] && exit 1
  node -e 'const a=require("fs").existsSync(process.argv[1])?require("fs").readFileSync(process.argv[1],"utf8").split("\\n").filter(Boolean):[]; console.log(JSON.stringify([...a.map(x=>({Address:x,Type:"v4"})),{Address:"2a09:8280:1::99:0",Type:"v6"}]))' "$v4"
fi
if [ "$1 $2" = "ips allocate-v4" ]; then echo 203.0.113.$((RANDOM % 200 + 20)) >> "$v4"; fi
if [ "$1 $2" = "ips release" ]; then grep -vxF "$3" "$v4" > "$v4.n" || true; mv "$v4.n" "$v4"; fi
exit 0`,
  );
  // The gym Worker: endpoints names the secret's value; health answers.
  stub(
    "curl",
    `for a in "$@"; do case "$a" in *api/services/endpoints*) printf '{"passthroughIPv4":"%s"}' "$(cat "${dir}/secret" 2>/dev/null)"; exit 0;; *api/health*) [ -f "${dir}/no-health" ] && exit 22; exit 0;; esac; done; exit 22`,
  );
  // The relay echo names the address it was reached on, unless the profile has none.
  stub("openssl", `[ -f "${dir}/no-echo" ] && exit 1; for a in "$@"; do case "$a" in *:8444) echo "\${a%:8444}";; esac; done`);
  stub("dig", `head -1 "${dir}/v4.txt" 2>/dev/null`);
  stub("wrangler", `echo "wrangler $*" >> "${log}"; [ -f "${dir}/wrangler-fails" ] && exit 1; cat > "${dir}/secret"`);
  stub("dns", `echo "dns $*" >> "${log}"; [ -f "${dir}/dns-fails" ] && { echo boom >&2; exit 1; }; exit 0`);
  fixture("flagship-services-gym", [machine("aaa", "started", true)]);
  fixture("flagship-services-gym-b", [machine("bbb", "stopped", false)]);
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function run(args: string[], env: Record<string, string> = {}) {
  rmSync(log, { force: true });
  const r = spawnSync("bash", [SCRIPT, ...args], {
    encoding: "utf8",
    env: {
      PATH: `${join(dir, "bin")}:/usr/bin:/bin:${dirname(process.execPath)}`,
      HOME: dir,
      FLAGSHIP_GYM_LOCK: join(dir, "gym.lock"),
      GYM_RELAYS_SETTLE_SEC: "0",
      GYM_RELAYS_VERIFY_TRIES: "2",
      GYM_WRANGLER: join(dir, "bin", "wrangler"),
      GYM_WRANGLER_DIR: dir,
      GYM_RELAY_DNS: join(dir, "bin", "dns"),
      ...env,
    },
    timeout: 30_000,
  });
  let calls = "";
  try {
    calls = readFileSync(log, "utf8");
  } catch {
    /* no calls */
  }
  return { code: r.status, out: `${r.stdout}${r.stderr}`, calls };
}

describe("gym-relays.sh", () => {
  it("never accepts an app outside the gym (production is flagship-services)", () => {
    const r = run(["off"], { GYM_RELAY_APPS: "flagship-services-gym flagship-services" });
    expect(r.code).toBe(2);
    expect(r.out).toContain("not a gym relay app");
    expect(r.calls).toBe("");
  });

  it("off turns autostart off before stopping, and looks again once the proxy caught up", () => {
    const r = run(["off"]);
    expect(r.code, r.out).toBe(0);
    expect(r.calls).toContain("machine update aaa -a flagship-services-gym --autostart=false --skip-start --yes");
    expect(r.calls).toContain("machine wait aaa -a flagship-services-gym --state stopped");
    expect(r.calls).toContain("machine wait bbb -a flagship-services-gym-b --state stopped");
    expect(r.calls).not.toContain("machine update bbb");
    expect(r.calls).not.toContain("machine start");
    expect(r.out).toContain("checking again");
  });

  it("off is refused while the gym lock is held, unless the run holding it asks", () => {
    writeFileSync(join(dir, "gym.lock"), "someone else's run");
    const r = run(["off"]);
    expect(r.code).toBe(4);
    expect(r.calls).toBe("");
    expect(run(["off"], { GYM_LOCK_HELD: "1" }).code).toBe(0);
  });

  it("on starts stopped machines and waits for them; a running one is only waited on", () => {
    fixture("flagship-services-gym", [machine("aaa", "started", false)]);
    const r = run(["on"]);
    expect(r.code, r.out).toBe(0);
    expect(r.calls).toContain("machine start bbb -a flagship-services-gym-b");
    expect(r.calls).not.toContain("machine start aaa");
    expect(r.calls).toContain("machine wait aaa -a flagship-services-gym --state started");
    expect(r.calls).not.toContain("machine update");
  });

  it("on fails when an app has no machine to start", () => {
    fixture("flagship-services-gym-b", []);
    const r = run(["on"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("no machine to start");
  });

  it("starts and stops the standing community relay when it is deployed, and skips it quietly when not", () => {
    const absent = run(["on"]);
    expect(absent.code, absent.out).toBe(0);
    expect(absent.calls).not.toContain("flagship-services-gym-ohttp-community");
    fixture("flagship-services-gym-ohttp-community", [machine("ccc", "stopped", false)]);
    const on = run(["on"]);
    expect(on.code, on.out).toBe(0);
    expect(on.calls).toContain("machine start ccc -a flagship-services-gym-ohttp-community");
    fixture("flagship-services-gym-ohttp-community", [machine("ccc", "started", false)]);
    expect(run(["off"]).calls).toContain("machine wait ccc -a flagship-services-gym-ohttp-community --state stopped");
    // An optional app outside the gym is refused like any other.
    expect(run(["off"], { GYM_RELAY_OPTIONAL_APPS: "flagship-services" }).code).toBe(2);
  });

  it("dry-run calls nothing", () => {
    for (const cmd of ["on", "off"]) {
      const r = run([cmd, "--dry-run"]);
      expect(r.code, r.out).toBe(0);
      expect(r.out).toContain("DRY-RUN");
    }
    expect(readFileSyncSafe(log)).toBe("");
  });
});

describe("gym-relays.sh: the gym's dedicated IPv4", () => {
  const v4 = () => readFileSyncSafe(join(dir, "v4.txt")).split("\n").filter(Boolean);

  it("on allocates one IPv4 and publishes it: DNS, the Worker's secret, then the echo", () => {
    const r = run(["on"]);
    expect(r.code, r.out).toBe(0);
    expect(v4()).toHaveLength(1);
    const addr = v4()[0]!;
    expect(r.calls).toContain("ips allocate-v4 -a flagship-services-gym --yes");
    expect(r.calls).not.toContain("ips allocate-v4 -a flagship-services-gym-b");
    expect(r.calls).toContain(`dns publish ${addr}`);
    expect(r.calls).toContain("wrangler secret put SERVICES_PASSTHROUGH_IPV4 --config wrangler.gym.toml");
    expect(readFileSyncSafe(join(dir, "secret"))).toBe(addr);
    expect(r.out).toContain(`relay echo on ${addr}:8444 names ${addr}`);
    const order = ["ips allocate-v4", "dns publish", "wrangler secret put"].map((c) => r.calls.indexOf(c));
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it("on twice keeps one address and puts the secret once", () => {
    expect(run(["on"]).code).toBe(0);
    const addr = v4()[0];
    const r = run(["on"]);
    expect(r.code, r.out).toBe(0);
    expect(v4()).toEqual([addr]);
    expect(r.calls).not.toContain("ips allocate-v4");
    expect(r.calls).not.toContain("wrangler secret put");
    expect(r.calls).toContain(`dns publish ${addr}`);
  });

  it("on keeps the first of several addresses and releases the rest after publishing it", () => {
    writeFileSync(join(dir, "v4.txt"), "203.0.113.5\n203.0.113.6\n");
    const r = run(["on"]);
    expect(r.code, r.out).toBe(0);
    expect(v4()).toEqual(["203.0.113.5"]);
    expect(r.calls.indexOf("dns publish 203.0.113.5")).toBeLessThan(r.calls.indexOf("ips release 203.0.113.6"));
  });

  it("on fails loudly when publishing fails, and never reports the relay ready", () => {
    writeFileSync(join(dir, "dns-fails"), "");
    let r = run(["on"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("could not publish");
    expect(r.calls).not.toContain("wrangler");
    rmSync(join(dir, "dns-fails"));
    writeFileSync(join(dir, "wrangler-fails"), "");
    r = run(["on"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("could not set SERVICES_PASSTHROUGH_IPV4");
  });

  it("on fails when the Worker keeps naming the old address", () => {
    writeFileSync(join(dir, "v4.txt"), "203.0.113.5\n");
    // A wrangler that 'succeeds' without changing anything.
    writeFileSync(join(dir, "bin", "wrangler"), `#!/usr/bin/env bash\ncat >/dev/null\n`);
    writeFileSync(join(dir, "secret"), "198.51.100.1");
    const r = run(["on"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("still does not name 203.0.113.5");
  });

  it("on accepts a relay profile without the :8444 echo when its :8443 health answers on the address, and fails when neither", () => {
    writeFileSync(join(dir, "no-echo"), "");
    expect(run(["on"]).out).toContain("no :8444 echo in this relay profile");
    writeFileSync(join(dir, "no-health"), "");
    const r = run(["on"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("does not answer on");
  });

  it("off removes the A records, then releases the address; off twice is a no-op", () => {
    writeFileSync(join(dir, "v4.txt"), "203.0.113.5\n");
    let r = run(["off"]);
    expect(r.code, r.out).toBe(0);
    expect(v4()).toEqual([]);
    expect(r.calls.indexOf("dns unpublish")).toBeGreaterThan(-1);
    expect(r.calls.indexOf("dns unpublish")).toBeLessThan(r.calls.indexOf("ips release 203.0.113.5 -a flagship-services-gym"));
    r = run(["off"]);
    expect(r.code, r.out).toBe(0);
    expect(r.calls).not.toContain("ips release");
    expect(r.out).toContain("no IPv4 held");
  });

  it("off keeps the address when the A records could not be removed", () => {
    writeFileSync(join(dir, "v4.txt"), "203.0.113.5\n");
    writeFileSync(join(dir, "dns-fails"), "");
    const r = run(["off"]);
    expect(r.code).toBe(1);
    expect(v4()).toEqual(["203.0.113.5"]);
    expect(r.calls).not.toContain("ips release");
  });

  it("leaves the IPv4 alone when the IPv4 app is not among the apps", () => {
    writeFileSync(join(dir, "v4.txt"), "203.0.113.5\n");
    const r = run(["off"], { GYM_RELAY_APPS: "flagship-services-gym-b" });
    expect(r.code, r.out).toBe(0);
    expect(r.calls).not.toContain("ips");
    expect(r.calls).not.toContain("dns");
  });
});

function readFileSyncSafe(p: string): string {
  try {
    return readFileSync(p, "utf8");
  } catch {
    return "";
  }
}
