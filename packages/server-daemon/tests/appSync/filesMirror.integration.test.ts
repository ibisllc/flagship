/** The files mirror on real volumes (FLAGSHIP_PG_REPLICATION_IT=1, FLAGSHIP_DOCKER as for the Postgres tests). */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { afterRound, archiveArgs, manifestArgs, parseManifest, pathsBody, planRound, removeArgs, unpackArgs, type FilesManifest } from "../../src/appSync/filesMirror.js";
import { FILES_HELPER_IMAGE } from "../../src/volumeDump.js";

const RUN = process.env["FLAGSHIP_PG_REPLICATION_IT"] === "1";
const DOCKER = (process.env["FLAGSHIP_DOCKER"] ?? "docker").split(" ");
function docker(args: string[], input?: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const c = spawn(DOCKER[0]!, [...DOCKER.slice(1), ...args]);
    const out: Buffer[] = [];
    let err = "";
    c.stdout.on("data", (b: Buffer) => out.push(b));
    c.stderr.on("data", (b) => (err += b));
    c.on("close", (code) => (code === 0 ? resolve(Buffer.concat(out)) : reject(new Error(err))));
    c.stdin.end(input ?? Buffer.alloc(0));
  });
}
const id = randomBytes(3).toString("hex");
const P = `flagship-files-fsit${id}--primary`;
const S = `flagship-files-fsit${id}--standby`;
const sh = (vol: string, script: string) => docker(["run", "--rm", "--mount", `type=volume,src=${vol},dst=/data`, "--entrypoint", "sh", FILES_HELPER_IMAGE, "-c", script]);
let applied: FilesManifest = {};

async function round(): Promise<{ fetched: number; removed: number; more: boolean }> {
  const primary = parseManifest((await docker(manifestArgs(P))).toString());
  const plan = planRound(applied, primary);
  if (plan.fetch.length) await docker(unpackArgs(S), await docker(archiveArgs(P), pathsBody(plan.fetch)));
  if (plan.remove.length) await docker(removeArgs(S), pathsBody(plan.remove));
  applied = afterRound(applied, primary, plan.fetch, plan.remove);
  return { fetched: plan.fetch.length, removed: plan.remove.length, more: plan.more };
}
const sums = async (vol: string) => (await sh(vol, "cd /data && find . -type f -print0 | sort -z | xargs -0 -r sha256sum")).toString();

describe.skipIf(!RUN)("app sync: files mirror on real volumes", () => {
  beforeAll(async () => {
    await docker(["volume", "create", P]);
    await docker(["volume", "create", S]);
    await sh(P, "mkdir -p /data/uploads/2026 && echo one > /data/a.txt && head -c 3000000 /dev/urandom > /data/uploads/2026/big.bin && printf 'tab\\tname' > '/data/odd name\twith tab' && ln -s a.txt /data/link");
  }, 120_000);
  afterAll(async () => {
    await docker(["volume", "rm", P, S]).catch(() => {});
  });

  it("copies everything on the first round, nothing on an idle one", async () => {
    expect((await round()).fetched).toBe(4);
    expect(await sums(S)).toBe(await sums(P));
    expect(await round()).toEqual({ fetched: 0, removed: 0, more: false });
  }, 120_000);

  it("follows changes, new nested files and deletions", async () => {
    await sh(P, "sleep 1; echo two >> /data/a.txt && mkdir -p /data/new/deep && echo x > /data/new/deep/f && rm '/data/odd name\twith tab'");
    const r = await round();
    expect(r).toMatchObject({ fetched: 2, removed: 1 });
    expect(await sums(S)).toBe(await sums(P));
    expect((await sh(S, "readlink /data/link")).toString().trim()).toBe("a.txt");
  }, 120_000);
});
