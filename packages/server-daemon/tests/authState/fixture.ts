/**
 * Test chains for the box's auth-state holder: real hybrid signatures from the protocol's own signers (P01/P02),
 * random keys per fixture. `change()` builds the next hop signed by the admin phone; the recovery helpers build a
 * `recovery-replace` signed by the recovery authority and the UMK proof key.
 */
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  credentialId,
  hybridSealKeygen,
  hybridSigKeygen,
  mldsa65PublicKey,
  pqKeyId,
  recordHash,
  signAuthStateBody,
  signCheckpoint,
  sortHopSigs,
  stateHash,
  ZERO_HASH,
  type AuthCheckpoint,
  type AuthCredentialEntry,
  type AuthHop,
  type AuthStateBody,
  type CredentialRecord,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export interface Signer {
  id: string;
  edPub: string;
  mldsaPub: string;
  secret: Uint8Array;
}

export function newSigner(): Signer {
  const ed = randomBytes(32);
  const xi = randomBytes(32);
  const edPub = hex(ed25519.getPublicKey(ed));
  const mldsaPub = hex(mldsa65PublicKey(xi));
  return { id: credentialId(edPub, mldsaPub), edPub, mldsaPub, secret: new Uint8Array([...ed, ...xi]) };
}

export interface Cred extends Signer {
  record: CredentialRecord;
  recordHash: string;
  /** The no-prompt checkpoint key (§27.1, O-13), for phones and key surfaces. */
  ckpt: Signer | null;
}

export function newCred(
  kind: CredentialRecord["kind"],
  custody: CredentialRecord["custody"],
  now: number,
  uv: CredentialRecord["uv"] = custody === "software" ? "none" : "per-use",
): Cred {
  const s = newSigner();
  const ckpt = kind === "phone" || kind === "key-surface" ? newSigner() : null;
  const record: CredentialRecord = {
    v: 1,
    kind,
    edPub: s.edPub,
    mldsaPub: s.mldsaPub,
    kemUnlockPub: hex(hybridSealKeygen(randomBytes(32)).publicKey),
    ...(kind === "watch" ? {} : { kemBackupPub: hex(hybridSealKeygen(randomBytes(32)).publicKey) }),
    custody,
    uv,
    ...(ckpt ? { checkpointKey: { edPub: ckpt.edPub, mldsaPub: ckpt.mldsaPub } } : {}),
    createdAt: now - 86_400_000,
  };
  return { ...s, record, recordHash: recordHash(record), ckpt };
}

export interface FixtureServer {
  stkSecret: Uint8Array;
  stkPub: Uint8Array;
  entry: AuthStateBody["servers"][number];
}

export function newServer(name: string, stkSeeds?: { ed: Uint8Array; mldsa: Uint8Array }): FixtureServer {
  const stk = hybridSigKeygen(stkSeeds?.ed ?? randomBytes(32), stkSeeds?.mldsa ?? randomBytes(32));
  const boot = hybridSigKeygen(randomBytes(32), randomBytes(32));
  return {
    stkSecret: stk.secretKey,
    stkPub: stk.publicKey,
    entry: {
      serverId: hex(pqKeyId(0x0002, stk.publicKey)),
      domain: `${name}.alice.flagship.services`,
      stkEd: hex(stk.publicKey.subarray(0, 32)),
      stkMldsa: hex(stk.publicKey.subarray(32)),
      bootKeyId: hex(pqKeyId(0x0002, boot.publicKey)),
      boxKemId: hex(pqKeyId(0x0001, hybridSealKeygen(randomBytes(32)).publicKey)),
      custody: "software",
      unlockMode: "approve",
    },
  };
}

const sortById = <T extends { id: string }>(xs: T[]): T[] => [...xs].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

/** One account: an admin phone, a member phone, a recovery authority, the UMK proof key, one server. */
export class Chain {
  readonly accountId = hex(randomBytes(16));
  readonly admin: Cred;
  readonly member: Cred;
  /** A second admin on a software key (uv none): an admin that cannot cancel a recovery (O-12). */
  readonly softAdmin: Cred;
  readonly ra: Signer;
  readonly ra2: Signer;
  readonly proof: Signer;
  readonly server: FixtureServer;
  readonly hops: AuthHop[] = [];
  private known = new Set<string>();

  constructor(
    readonly t0: number,
    server?: FixtureServer,
  ) {
    this.admin = newCred("phone", "hardware", t0);
    this.member = newCred("phone", "hardware-wrapped", t0);
    this.softAdmin = newCred("phone", "software", t0);
    this.ra = newSigner();
    this.ra2 = newSigner();
    this.proof = newSigner();
    this.server = server ?? newServer("home");
    const body: AuthStateBody = {
      v: 1,
      accountId: this.accountId,
      version: 1,
      prevHash: ZERO_HASH,
      transition: "genesis",
      issuedAt: t0,
      umkEpoch: 1,
      umkProofKey: { id: this.proof.id, edPub: this.proof.edPub, mldsaPub: this.proof.mldsaPub },
      accountBackupRecipient: (() => {
        const p = hybridSealKeygen(randomBytes(32)).publicKey;
        return { keyId: hex(pqKeyId(0x0001, p)), xwingPub: hex(p) };
      })(),
      recoveryAuthority: { id: this.ra.id, edPub: this.ra.edPub, mldsaPub: this.ra.mldsaPub },
      recoveryDelaySec: 259200,
      servers: [this.server.entry],
      credentials: sortById([this.entry(this.admin, ["admin", "checkpoint", "unlock:*"])]),
    };
    this.push(body, [signAuthStateBody(body, "credential", this.admin.secret, { cred: this.admin.id }), signAuthStateBody(body, "recovery-authority", this.ra.secret)]);
  }

  get genesisHash(): string {
    return stateHash(this.hops[0]!.body);
  }

  get head(): AuthHop {
    return this.hops[this.hops.length - 1]!;
  }

  entry(c: Cred, permissions: string[], extra: Partial<AuthCredentialEntry> = {}): AuthCredentialEntry {
    return { id: c.id, kind: c.record.kind, recordHash: c.recordHash, custody: c.record.custody, permissions: [...permissions].sort(), ...extra };
  }

  private recordsFor(body: AuthStateBody): CredentialRecord[] {
    const all = [this.admin, this.member, this.softAdmin];
    return body.credentials
      .filter((c) => !this.known.has(c.recordHash))
      .map((c) => all.find((x) => x.id === c.id)!.record)
      .sort((a, b) => (credentialId(a.edPub, a.mldsaPub) < credentialId(b.edPub, b.mldsaPub) ? -1 : 1));
  }

  private push(body: AuthStateBody, sigs: AuthHop["sigs"]): AuthHop {
    const hop: AuthHop = { body, sigs: sortHopSigs(sigs), records: this.recordsFor(body) };
    this.hops.push(hop);
    this.known = new Set(body.credentials.map((c) => c.recordHash));
    return hop;
  }

  /** The next body after the head, with `over` applied. */
  nextBody(over: Partial<AuthStateBody>, issuedAt?: number): AuthStateBody {
    const prev = this.head.body;
    return { ...prev, version: prev.version + 1, prevHash: stateHash(prev), transition: "change", issuedAt: issuedAt ?? prev.issuedAt + 60_000, ...over };
  }

  /** A `change` hop signed by the admin phone; `credentials` defaults to the head's plus the member (unlock only). */
  change(over: Partial<AuthStateBody> = {}, issuedAt?: number, by: Cred = this.admin): AuthHop {
    const credentials = over.credentials ?? sortById([...this.head.body.credentials.filter((c) => c.id !== this.member.id), this.entry(this.member, ["unlock:*"])]);
    const body = this.nextBody({ ...over, credentials }, issuedAt);
    return this.push(body, [signAuthStateBody(body, "credential", by.secret, { cred: by.id })]);
  }

  /** A `change` hop that is built and signed but NOT appended (to offer while a recovery is pending). */
  pendingChange(over: Partial<AuthStateBody>, by: Cred, issuedAt?: number): AuthHop {
    const body = this.nextBody(over, issuedAt);
    return { body, sigs: sortHopSigs([signAuthStateBody(body, "credential", by.secret, { cred: by.id })]), records: this.recordsFor(body) };
  }

  /** A `change` hop that is NOT appended (a competing hop at the head's next version, for fork tests). */
  sibling(over: Partial<AuthStateBody> = {}, issuedAt?: number): AuthHop {
    const body = this.nextBody({ credentials: sortById([this.entry(this.admin, ["admin", "checkpoint", "unlock:*"])]), ...over }, issuedAt);
    return { body, sigs: sortHopSigs([signAuthStateBody(body, "credential", this.admin.secret, { cred: this.admin.id })]), records: [] };
  }

  /** A `recovery-replace` proposal on the head (not appended): the member replaces every credential. */
  recoveryProposal(issuedAt?: number): AuthHop {
    const body = this.nextBody(
      { transition: "recovery-replace", credentials: sortById([this.entry(this.member, ["admin", "checkpoint", "unlock:*"])]), recoveryAuthority: { id: this.ra2.id, edPub: this.ra2.edPub, mldsaPub: this.ra2.mldsaPub } },
      issuedAt,
    );
    const records = body.credentials.filter((c) => !this.known.has(c.recordHash)).map(() => this.member.record);
    return {
      body,
      sigs: sortHopSigs([signAuthStateBody(body, "recovery-authority", this.ra.secret), signAuthStateBody(body, "umk-proof", this.proof.secret)]),
      records,
    };
  }

  /** A checkpoint naming the head, signed by the admin phone. */
  checkpoint(issuedAt: number, hop: AuthHop = this.head, by: Cred = this.admin): AuthCheckpoint {
    return signCheckpoint({ accountId: this.accountId, version: hop.body.version, stateHash: stateHash(hop.body), issuedAt }, by.id, by.ckpt!.secret);
  }
}

/** An in-memory `.com`: serves whatever hops and checkpoints the test puts in it. */
export class FakeSource {
  hopsServed: AuthHop[] = [];
  checkpointsServed: AuthCheckpoint[] = [];
  headOverride: { version: number; stateHash: string } | null = null;
  calls = { head: 0, hops: 0, checkpoints: 0 };

  async head(): Promise<{ version: number; stateHash: string } | null> {
    this.calls.head++;
    if (this.headOverride) return this.headOverride;
    const h = this.hopsServed[this.hopsServed.length - 1];
    return h ? { version: h.body.version, stateHash: stateHash(h.body) } : null;
  }

  async hops(_a: string, from: number): Promise<unknown[]> {
    this.calls.hops++;
    return this.hopsServed.filter((h) => h.body.version >= from);
  }

  async checkpoints(): Promise<unknown[]> {
    this.calls.checkpoints++;
    return [...this.checkpointsServed].sort((a, b) => b.issuedAt - a.issuedAt);
  }
}
