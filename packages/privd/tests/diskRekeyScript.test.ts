/**
 * The disk keyslot change's root script (policy.ts DISK_REKEY_SCRIPT), run for real under sh against
 * stub `findmnt` and `cryptsetup` that keep the volume's keyslots in a temp folder. Only the key folder
 * is moved into the test's temp folder; every other byte is what the broker runs.
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DISK_REKEY_DIR, DISK_REKEY_SCRIPT } from "../src/policy.js";

const FINDMNT = `#!/bin/sh
[ -e "$STUB/not-luks" ] && { echo /dev/sda1; exit 0; }
echo /dev/mapper/flagship_root
`;

// Keyslots are files $STUB/slot.N holding the key's bytes.
const CRYPTSETUP = `#!/bin/bash
cmd="$1"; shift
keyfile=""; slot=""; pos=()
while [ $# -gt 0 ]; do
  case "$1" in
    --key-file) keyfile="$2"; shift 2 ;;
    --key-slot) slot="$2"; shift 2 ;;
    --batch-mode|--test-passphrase) shift ;;
    *) pos+=("$1"); shift ;;
  esac
done
matches() { cmp -s "$1" "$STUB/slot.$2"; }
any_slot() { for f in "$STUB"/slot.*; do [ -e "$f" ] || continue; n="\${f##*.}"; [ -n "$2" ] && [ "$n" = "$2" ] && continue; matches "$1" "$n" && return 0; done; return 1; }
case "$cmd" in
  status) echo "  type:    LUKS2"; echo "  device:  /dev/vda3" ;;
  luksDump)
    echo "LUKS header information"; echo "Version:       	2"; echo; echo "Keyslots:"
    for f in $(ls "$STUB" | grep '^slot\\.' | sort); do printf '  %s: luks2\\n\\tKey:        512 bits\\n' "\${f#slot.}"; done
    echo "Tokens:"; echo "Digests:"; echo "  0: pbkdf2" ;;
  open)
    if [ -n "$slot" ]; then [ -e "$STUB/slot.$slot" ] && matches "$keyfile" "$slot"; else any_slot "$keyfile" ""; fi ;;
  luksAddKey)
    [ -e "$STUB/fail-add" ] && exit 1
    any_slot "$keyfile" "" || exit 2
    i=0; while [ -e "$STUB/slot.$i" ]; do i=$((i+1)); done
    cp "\${pos[1]}" "$STUB/slot.$i" ;;
  luksKillSlot)
    [ -e "$STUB/fail-kill" ] && exit 1
    s="\${pos[1]}"
    any_slot "$keyfile" "$s" || exit 2
    rm -f "$STUB/slot.$s" ;;
  *) exit 3 ;;
esac
`;

let dir: string;
let stub: string;
let keys: string;
const OLD = "old-passphrase-0123456789abcdef";
const NEW = "new-passphrase-fedcba9876543210";

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "disk-rekey-"));
  stub = join(dir, "state");
  keys = join(dir, "keys");
  mkdirSync(stub);
  mkdirSync(keys);
  mkdirSync(join(dir, "bin"));
  writeFileSync(join(dir, "bin", "findmnt"), FINDMNT);
  writeFileSync(join(dir, "bin", "cryptsetup"), CRYPTSETUP);
  chmodSync(join(dir, "bin", "findmnt"), 0o755);
  chmodSync(join(dir, "bin", "cryptsetup"), 0o755);
  writeFileSync(join(stub, "slot.0"), OLD);
  writeFileSync(join(keys, "old.key"), OLD);
  writeFileSync(join(keys, "new.key"), NEW);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function run(step: string): { code: number; out: string; err: string } {
  expect(DISK_REKEY_SCRIPT).toContain(`d=${DISK_REKEY_DIR}\n`);
  const script = DISK_REKEY_SCRIPT.replace(`d=${DISK_REKEY_DIR}\n`, `d=${keys}\n`);
  const r = spawnSync(existsSync("/bin/dash") ? "/bin/dash" : "sh", ["-c", script, "_", step], { env: { ...process.env, STUB: stub, PATH: `${join(dir, "bin")}:${process.env.PATH}` }, encoding: "utf8" });
  return { code: r.status ?? -1, out: r.stdout.trim(), err: r.stderr.trim() };
}
const slots = () => readdirSync(stub).filter((f) => f.startsWith("slot.")).sort().map((f) => readFileSync(join(stub, f), "utf8"));

describe("disk keyslot change script", () => {
  it("adds the new key, then leaves exactly one keyslot: the new one", () => {
    expect(run("add")).toMatchObject({ code: 0, out: "old=0 new=1" });
    expect(slots()).toEqual([OLD, NEW]);
    expect(run("kill")).toMatchObject({ code: 0, out: "slots=1 new=1" });
    expect(slots()).toEqual([NEW]);
  });

  it("is safe to run again at every step (a crash in between)", () => {
    run("add");
    expect(run("add")).toMatchObject({ code: 0, out: "new=1" });
    expect(slots()).toEqual([OLD, NEW]);
    run("kill");
    expect(run("kill")).toMatchObject({ code: 0, out: "slots=1 new=1" });
    expect(slots()).toEqual([NEW]);
  });

  it("kills every other keyslot, not only the old key's", () => {
    writeFileSync(join(stub, "slot.1"), "a-leftover-recovery-key");
    expect(run("add")).toMatchObject({ code: 0, out: "old=0 new=2" });
    expect(run("kill").code).toBe(0);
    expect(slots()).toEqual([NEW]);
  });

  it("removes nothing when the new key does not open the volume", () => {
    expect(run("kill")).toMatchObject({ code: 14 });
    expect(slots()).toEqual([OLD]);
  });

  it("refuses a current key that opens no keyslot", () => {
    writeFileSync(join(keys, "old.key"), "not-the-disk-key");
    expect(run("add")).toMatchObject({ code: 12 });
    expect(slots()).toEqual([OLD]);
  });

  it("reports a failed add and a failed kill without losing the volume", () => {
    writeFileSync(join(stub, "fail-add"), "");
    expect(run("add").code).toBe(13);
    expect(slots()).toEqual([OLD]);
    rmSync(join(stub, "fail-add"));
    run("add");
    writeFileSync(join(stub, "fail-kill"), "");
    expect(run("kill").code).toBe(16);
    expect(slots()).toEqual([OLD, NEW]);
  });

  it("rolls the new keyslot back with the old key", () => {
    run("add");
    expect(run("drop-new")).toMatchObject({ code: 0, out: "old=0" });
    expect(slots()).toEqual([OLD]);
    expect(run("drop-new")).toMatchObject({ code: 0, out: "old=0" });
  });

  it("does nothing on a root that is not encrypted, or without the key files", () => {
    writeFileSync(join(stub, "not-luks"), "");
    expect(run("add").code).toBe(10);
    rmSync(join(stub, "not-luks"));
    rmSync(join(keys, "new.key"));
    expect(run("add").code).toBe(11);
    expect(run("kill").code).toBe(14);
    expect(existsSync(join(stub, "slot.0"))).toBe(true);
    expect(run("bogus").code).toBe(2);
  });
});
