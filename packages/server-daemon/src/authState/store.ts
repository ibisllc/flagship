/**
 * The box's persisted authorization state (pq-suites.md §28.5): `<dataDir>/auth-state.json` holds the accepted head
 * (its hop, every record it names, and the hashes of recently accepted versions for fork detection) and
 * `<dataDir>/auth-state.floor` repeats `(version, stateHash, acceptedAt)`. Both are written through `durableFile`;
 * the head first, then the floor, so a crash between the two leaves the head ahead of the floor (the head wins).
 *
 * Load rule: the higher of the two wins. A head file below the floor, or the two disagreeing at the same version,
 * loads closed (no head; every command `auth-state-unknown`) until a chain from genesis is replayed to at least the
 * floor. An unreadable file is set aside (Activity `server.state.corrupt`); both unreadable loads closed.
 */
import { join } from "node:path";
import { recordHash, stateHash, type AuthHeadRef, type AuthHop, type AuthState, type CredentialRecord } from "@flagship/protocol";
import { keepCorruptAside, readStateFile, withFileLock, writeFileDurable } from "../durableFile.js";

export const AUTH_STATE_FILE = "auth-state.json";
export const AUTH_FLOOR_FILE = "auth-state.floor";
/** How many accepted (version, hash) pairs are kept to tell a fork from a rollback (§28.5). */
export const KNOWN_HASHES_KEPT = 256;

export interface FloorFile {
  v: 1;
  version: number;
  stateHash: string;
  acceptedAt: number;
}

export interface HeadFile {
  v: 1;
  accountId: string;
  genesisHash: string;
  version: number;
  stateHash: string;
  acceptedAt: number;
  /** The head's hop as accepted (body, signatures, the records it introduced). */
  hop: AuthHop;
  /** Every record the head's credentials name. */
  records: CredentialRecord[];
  /** Accepted `[version, stateHash]` pairs, newest last, at most KNOWN_HASHES_KEPT. */
  known: [number, string][];
}

export type LoadedAuthState =
  /** Nothing was ever accepted on this box. */
  | { kind: "none" }
  /** A head to use. */
  | { kind: "head"; file: HeadFile; state: AuthState }
  /** Fail closed until a chain from genesis reaches `floor` (null: no floor survived). */
  | { kind: "closed"; floor: AuthHeadRef | null; reason: string };

const HEX32 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{32}$/;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const isVer = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

export function parseFloorFile(text: string): FloorFile | null {
  let o: unknown;
  try {
    o = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObj(o) || o.v !== 1 || !isVer(o.version) || typeof o.stateHash !== "string" || !HEX32.test(o.stateHash) || !isTime(o.acceptedAt)) return null;
  return { v: 1, version: o.version, stateHash: o.stateHash, acceptedAt: o.acceptedAt };
}

/**
 * Parses the head file and rebuilds the state from it. The body's hash and every record's hash are recomputed, so a
 * file edited by hand (or damaged into valid JSON) does not load. Signatures were checked when the head was accepted.
 */
export function parseHeadFile(text: string): { file: HeadFile; state: AuthState } | null {
  let o: unknown;
  try {
    o = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObj(o) || o.v !== 1) return null;
  if (typeof o.accountId !== "string" || !HEX16.test(o.accountId) || typeof o.genesisHash !== "string" || !HEX32.test(o.genesisHash)) return null;
  if (!isVer(o.version) || typeof o.stateHash !== "string" || !HEX32.test(o.stateHash) || !isTime(o.acceptedAt)) return null;
  if (!isObj(o.hop) || !isObj(o.hop.body) || !Array.isArray(o.records) || !Array.isArray(o.known)) return null;
  const hop = o.hop as unknown as AuthHop;
  const body = hop.body;
  let hash: string;
  try {
    hash = stateHash(body);
  } catch {
    return null;
  }
  if (hash !== o.stateHash || body.version !== o.version || body.accountId !== o.accountId) return null;
  const records = new Map<string, CredentialRecord>();
  for (const r of o.records as CredentialRecord[]) {
    let h: string;
    try {
      h = recordHash(r);
    } catch {
      return null;
    }
    records.set(h, r);
  }
  for (const c of body.credentials ?? []) if (!records.has(c.recordHash)) return null;
  const known: [number, string][] = [];
  for (const k of o.known as unknown[]) {
    if (!Array.isArray(k) || k.length !== 2 || !isVer(k[0]) || typeof k[1] !== "string" || !HEX32.test(k[1])) return null;
    known.push([k[0], k[1]]);
  }
  const file: HeadFile = {
    v: 1,
    accountId: o.accountId,
    genesisHash: o.genesisHash,
    version: o.version,
    stateHash: o.stateHash,
    acceptedAt: o.acceptedAt,
    hop,
    records: [...records.values()],
    known,
  };
  return { file, state: { body, stateHash: hash, records } };
}

type Read<T> = { kind: "missing" } | { kind: "ok"; value: T } | { kind: "bad"; error: unknown };

/**
 * The §28.5 load decision over the two reads, as a pure function. `asideHead`/`asideFloor` say which file must be
 * moved aside (unreadable or not a valid file), and `rewriteFloor` that the floor must be written again from the head.
 */
export function chooseLoad(
  head: Read<{ file: HeadFile; state: AuthState }>,
  floor: Read<FloorFile>,
): { result: LoadedAuthState; asideHead: boolean; asideFloor: boolean; rewriteFloor: boolean } {
  const asideHead = head.kind === "bad";
  const asideFloor = floor.kind === "bad";
  const f = floor.kind === "ok" ? floor.value : null;
  if (head.kind === "ok") {
    const h = head.value;
    if (!f) return { result: { kind: "head", ...h }, asideHead, asideFloor, rewriteFloor: true };
    if (h.file.version > f.version) return { result: { kind: "head", ...h }, asideHead, asideFloor, rewriteFloor: true };
    if (h.file.version === f.version) {
      if (h.file.stateHash === f.stateHash) return { result: { kind: "head", ...h }, asideHead, asideFloor, rewriteFloor: false };
      return {
        result: { kind: "closed", floor: { version: f.version, stateHash: f.stateHash }, reason: "the authorization state and its floor disagree" },
        asideHead,
        asideFloor,
        rewriteFloor: false,
      };
    }
    return {
      result: { kind: "closed", floor: { version: f.version, stateHash: f.stateHash }, reason: "the authorization state is older than its floor" },
      asideHead,
      asideFloor,
      rewriteFloor: false,
    };
  }
  if (head.kind === "missing" && floor.kind === "missing") return { result: { kind: "none" }, asideHead, asideFloor, rewriteFloor: false };
  return {
    result: {
      kind: "closed",
      floor: f ? { version: f.version, stateHash: f.stateHash } : null,
      reason: head.kind === "bad" ? "the authorization state is unreadable" : "the authorization state is missing",
    },
    asideHead,
    asideFloor,
    rewriteFloor: false,
  };
}

export class AuthStateStore {
  readonly headPath: string;
  readonly floorPath: string;

  constructor(dataDir: string) {
    this.headPath = join(dataDir, AUTH_STATE_FILE);
    this.floorPath = join(dataDir, AUTH_FLOOR_FILE);
  }

  async load(): Promise<LoadedAuthState> {
    const [h, f] = await Promise.all([readStateFile(this.headPath), readStateFile(this.floorPath)]);
    const head: Read<{ file: HeadFile; state: AuthState }> =
      h.kind === "missing" ? h : h.kind === "unreadable" ? { kind: "bad", error: h.error } : wrap(parseHeadFile(h.text), "not an authorization state file");
    const floor: Read<FloorFile> =
      f.kind === "missing" ? f : f.kind === "unreadable" ? { kind: "bad", error: f.error } : wrap(parseFloorFile(f.text), "not an authorization floor file");
    const d = chooseLoad(head, floor);
    const closedEffect = "The server refuses every owner order until it has fetched the authorization chain again.";
    if (d.asideHead) await keepCorruptAside(this.headPath, (head as { error: unknown }).error, closedEffect);
    if (d.asideFloor) {
      await keepCorruptAside(
        this.floorPath,
        (floor as { error: unknown }).error,
        d.result.kind === "head" ? "The floor was written again from the authorization state." : closedEffect,
      );
    }
    if (d.rewriteFloor && d.result.kind === "head") await this.writeFloor(d.result.file);
    return d.result;
  }

  /** Writes the head, then the floor (§28.5). */
  async save(file: HeadFile): Promise<void> {
    await withFileLock(this.headPath, async (write) => write(JSON.stringify(file)));
    await this.writeFloor(file);
  }

  private async writeFloor(file: Pick<HeadFile, "version" | "stateHash" | "acceptedAt">): Promise<void> {
    const floor: FloorFile = { v: 1, version: file.version, stateHash: file.stateHash, acceptedAt: file.acceptedAt };
    await writeFileDurable(this.floorPath, JSON.stringify(floor));
  }
}

function wrap<T>(value: T | null, why: string): Read<T> {
  return value ? { kind: "ok", value } : { kind: "bad", error: new Error(why) };
}
