/**
 * Test chains for the box's auth-state holder: real hybrid signatures from the protocol's own signers (P01/P02),
 * random keys per fixture. `change()` builds the next hop signed by the admin phone; the recovery helpers build a
 * `recovery-replace` delta for the owner (person A) signed by A's recovery authority and the UMK proof key (R2).
 */
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  applyRecoveryDelta,
  decisionFields,
  effectiveHead,
  receiptKeyCertStatement,
  receiptKeyFromSecret,
  receiptKeysFrom,
  signHeadReceipt,
  signReceiptKeyCert,
  signRecoveryDecision,
  credentialId,
  hybridSealKeygen,
  hybridSigKeygen,
  mldsa65PublicKey,
  pqKeyId,
  recordHash,
  proposalHash,
  signAuthStateBody,
  signRecoveryCancel,
  sortHopSigs,
  stateHash,
  ZERO_HASH,
  type AuthCredentialEntry,
  type AuthHop,
  type AuthRecoverySet,
  type AuthState,
  type HeadReceiptFields,
  type ReceiptKey,
  type VerifiedRecoveryDecision,
  type AuthStateBody,
  type CredentialRecord,
  type RecoveryProposalHop,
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
  /** The unlock KEM seed (opens this credential's unlock wraps, §30.2). */
  kemUnlockSeed: Uint8Array;
}

export function newCred(
  kind: CredentialRecord["kind"],
  custody: CredentialRecord["custody"],
  now: number,
): Cred {
  const s = newSigner();
  const kemUnlockSeed = randomBytes(32);
  const record: CredentialRecord = {
    v: 1,
    kind,
    edPub: s.edPub,
    mldsaPub: s.mldsaPub,
    kemUnlockPub: hex(hybridSealKeygen(kemUnlockSeed).publicKey),
    ...(kind === "watch" ? {} : { kemBackupPub: hex(hybridSealKeygen(randomBytes(32)).publicKey) }),
    custody,
    createdAt: now - 86_400_000,
  };
  return { ...s, record, recordHash: recordHash(record), kemUnlockSeed: new Uint8Array(kemUnlockSeed) };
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

export function recoverySet(s: Signer): AuthRecoverySet {
  const kem = hybridSealKeygen(randomBytes(32)).publicKey;
  return { id: s.id, edPub: s.edPub, mldsaPub: s.mldsaPub, escrowKemPub: hex(kem), escrowKemKeyId: hex(pqKeyId(0x0001, kem)), escrowDigest: hex(randomBytes(32)) };
}

/**
 * One account (R2 people): the owner A (admin person with recovery factors `ra`) holds the admin phone; B is a
 * second admin person (`softAdmin`, factors `ra2` once `setFactorsB()` ran); M is a member person (`member`).
 * `recovered` is the new phone a recovery of A enrols.
 */
export class Chain {
  readonly accountId = hex(randomBytes(16));
  readonly personA = hex(randomBytes(16));
  readonly personB = hex(randomBytes(16));
  readonly personM = hex(randomBytes(16));
  readonly admin: Cred;
  readonly member: Cred;
  /** B's admin phone (a second admin person). */
  readonly softAdmin: Cred;
  readonly recovered: Cred;
  readonly ra: Signer;
  readonly ra2: Signer;
  readonly raSet: AuthRecoverySet;
  readonly ra2Set: AuthRecoverySet;
  readonly proof: Signer;
  readonly server: FixtureServer;
  /** One hop per version (an effect's S' as a synthetic hop: body only), for building later hops. */
  readonly hops: AuthHop[] = [];
  /** The chain as `.com` serves it: hops and effect entries. */
  readonly entries: unknown[] = [];
  /** `.com`'s receipt key for this account's tests (certified for 80 days around t0). */
  readonly authority: ReceiptAuthority;
  private known = new Set<string>();

  constructor(
    readonly t0: number,
    server?: FixtureServer,
    /** More servers of the account, in the genesis (a `change` cannot add one, §28.13). */
    extraServers: FixtureServer[] = [],
  ) {
    this.admin = newCred("phone", "hardware", t0);
    this.member = newCred("phone", "hardware-wrapped", t0);
    this.softAdmin = newCred("phone", "software", t0);
    this.recovered = newCred("phone", "hardware-wrapped", t0);
    this.ra = newSigner();
    this.ra2 = newSigner();
    this.raSet = recoverySet(this.ra);
    this.ra2Set = recoverySet(this.ra2);
    this.proof = newSigner();
    this.authority = new ReceiptAuthority(t0 - 86_400_000, t0 + 80 * 86_400_000);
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
      people: sortById([
        { id: this.personA, level: "admin" as const, recovery: this.raSet },
        { id: this.personB, level: "admin" as const },
        { id: this.personM, level: "member" as const },
      ]),
      recoveryDelaySec: 259200,
      servers: [this.server.entry, ...extraServers.map((x) => x.entry)].sort((a, b) => (a.serverId < b.serverId ? -1 : 1)),
      credentials: sortById([this.entry(this.admin, ["admin", "unlock:*"])]),
    };
    this.push(body, [signAuthStateBody(body, "credential", this.admin.secret, { cred: this.admin.id }), signAuthStateBody(body, "recovery-authority", this.ra.secret, { person: this.personA })]);
  }

  get genesisHash(): string {
    return stateHash(this.hops[0]!.body);
  }

  get head(): AuthHop {
    return this.hops[this.hops.length - 1]!;
  }

  personOf(c: Cred): string {
    return c === this.member ? this.personM : c === this.softAdmin ? this.personB : this.personA;
  }

  entry(c: Cred, permissions: string[], extra: Partial<AuthCredentialEntry> = {}): AuthCredentialEntry {
    return { id: c.id, kind: c.record.kind, recordHash: c.recordHash, custody: c.record.custody, permissions: [...permissions].sort(), person: this.personOf(c), ...extra };
  }

  private recordsFor(body: { credentials: AuthCredentialEntry[] }): CredentialRecord[] {
    const all = [this.admin, this.member, this.softAdmin, this.recovered];
    return body.credentials
      .filter((c) => !this.known.has(c.recordHash))
      .map((c) => all.find((x) => x.id === c.id)!.record)
      .sort((a, b) => (credentialId(a.edPub, a.mldsaPub) < credentialId(b.edPub, b.mldsaPub) ? -1 : 1));
  }

  private push(body: AuthStateBody, sigs: AuthHop["sigs"]): AuthHop {
    const hop: AuthHop = { body, sigs: sortHopSigs(sigs), records: this.recordsFor(body) };
    this.hops.push(hop);
    this.entries.push(hop);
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
    const body = this.nextBody({ credentials: sortById([this.entry(this.admin, ["admin", "unlock:*"])]), ...over }, issuedAt);
    return { body, sigs: sortHopSigs([signAuthStateBody(body, "credential", this.admin.secret, { cred: this.admin.id })]), records: [] };
  }

  /** B's admin phone sets B's own recovery factors (`ra2`) at once: a `change` with `recovery-authority-new` (§32.1). */
  setFactorsB(): AuthHop {
    if (!this.head.body.credentials.some((c) => c.id === this.softAdmin.id)) {
      this.change({ credentials: sortById([...this.head.body.credentials, this.entry(this.softAdmin, ["admin", "unlock:*"])]) });
    }
    const body = this.nextBody({ people: this.head.body.people.map((p) => (p.id === this.personB ? { ...p, recovery: this.ra2Set } : p)) });
    return this.push(body, [
      signAuthStateBody(body, "credential", this.softAdmin.secret, { cred: this.softAdmin.id }),
      signAuthStateBody(body, "recovery-authority-new", this.ra2.secret, { person: this.personB }),
    ]);
  }

  /** A `recovery-replace` delta on the head for the owner A (not appended): enrols `recovered`, removes the admin phone. */
  recoveryProposal(issuedAt?: number): RecoveryProposalHop {
    const head = this.head.body;
    const body = {
      v: 1 as const,
      accountId: this.accountId,
      transition: "recovery-replace" as const,
      issuedAt: issuedAt ?? head.issuedAt + 60_000,
      baseVersion: head.version,
      baseHash: stateHash(head),
      person: this.personA,
      add: [this.entry(this.recovered, ["admin", "unlock:*"])],
      remove: [this.admin.id],
    };
    return {
      body,
      sigs: sortHopSigs([signAuthStateBody(body, "recovery-authority", this.ra.secret, { person: this.personA }), signAuthStateBody(body, "umk-proof", this.proof.secret)]),
      records: [this.recovered.record],
    };
  }

  /** A cancel of `proposal` by person B's factors (`ra2`), with the retire hop of A on the head (§32.6). */
  cancelByB(proposal: RecoveryProposalHop, issuedAt: number): { cancel: unknown; retire: AuthHop } {
    const c = { v: 1 as const, accountId: this.accountId, proposalHash: proposalHash(proposal), canceller: this.personB, baseHash: proposal.body.baseHash, issuedAt };
    const body = this.nextBody({ transition: "recovery-retire", people: this.head.body.people.map((p) => (p.id === this.personA ? { id: p.id, level: p.level } : p)) });
    const retire: AuthHop = {
      body,
      sigs: sortHopSigs([signAuthStateBody(body, "recovery-authority", this.ra2.secret, { person: this.personB }), signAuthStateBody(body, "umk-proof", this.proof.secret)]),
      records: [],
    };
    const sigs = sortHopSigs([signRecoveryCancel(c, "recovery-authority", this.ra2.secret), signRecoveryCancel(c, "umk-proof", this.proof.secret)]);
    return { cancel: { ...c, sigs, retireHop: retire }, retire };
  }

  /** A signed head receipt naming `hop`. */
  receipt(issuedAt: number, hop: AuthHop = this.head, pending = "none"): unknown {
    return this.authority.receipt(this.receiptFields(issuedAt, hop, pending));
  }

  /** The fields of a head receipt naming `hop`. */
  receiptFields(issuedAt: number, hop: AuthHop = this.head, pending = "none"): HeadReceiptFields {
    return { accountId: this.accountId, version: hop.body.version, stateHash: stateHash(hop.body), pending, issuedAt };
  }

  /** The states of the served chain (effects by their decision's fields, no waits). */
  states(): AuthState[] {
    const out: AuthState[] = [];
    const r = effectiveHead(this.entries, { now: Number.MAX_SAFE_INTEGER / 2, holder: "com", verifyDecision: decisionFields, onState: (s) => out.push(s) });
    if (!r.ok) throw new Error(`fixture chain does not verify: ${r.code} at ${r.at}`);
    return out;
  }

  /** `.com`'s `effective` decision for `proposal` (unsigned fields). */
  effectiveDecision(proposal: RecoveryProposalHop, decidedAt: number): VerifiedRecoveryDecision {
    const base = this.states()[proposal.body.baseVersion - 1]!;
    return {
      accountId: this.accountId,
      proposalHash: proposalHash(proposal),
      outcome: "effective",
      baseVersion: proposal.body.baseVersion,
      baseHash: proposal.body.baseHash,
      cancelBy: proposal.body.issuedAt + base.body.recoveryDelaySec * 1000,
      decidedAt,
      cancelDigest: "none",
    };
  }

  /** Appends the effect entry `{ effect, delta, decision }` of `proposal` (§28.3 R2) with a signed decision. */
  effect(proposal: RecoveryProposalHop, decision: unknown): AuthState {
    const states = this.states();
    const r = applyRecoveryDelta(states[states.length - 1]!, states[proposal.body.baseVersion - 1]!, proposal);
    if (!r.ok) throw new Error(`fixture effect refused: ${r.code}`);
    this.entries.push({ effect: r.state.stateHash, delta: proposal, decision });
    this.hops.push({ body: r.state.body, sigs: [], records: [] } as unknown as AuthHop);
    this.known = new Set(r.state.body.credentials.map((c) => c.recordHash));
    return r.state;
  }
}

/**
 * A receipt-key authority for tests (§26.7.1): a CA (pinned by the holder's key list) certifies one receipt key that
 * signs head receipts and recovery decisions, as `.com`'s `HEAD_RECEIPT_KEY` does.
 */
export class ReceiptAuthority {
  private readonly caEd = randomBytes(32);
  private readonly caMl = randomBytes(32);
  readonly secret = new Uint8Array(randomBytes(64));
  readonly cert: unknown;
  readonly caPin: { keyIds: string[] };

  constructor(notBefore: number, notAfter: number) {
    const k = receiptKeyFromSecret(this.secret);
    const cert = signReceiptKeyCert(receiptKeyCertStatement(k.publicKey, notBefore, notAfter), this.caEd, this.caMl);
    this.cert = cert;
    const caPub = hybridSigKeygen(this.caEd, this.caMl).publicKey;
    this.caPin = { keyIds: [hex(pqKeyId(0x0002, caPub))] };
  }

  keys(now: number): ReceiptKey[] {
    return receiptKeysFrom([this.cert], this.caPin, now);
  }

  receipt(fields: HeadReceiptFields): unknown {
    return signHeadReceipt(fields, this.secret);
  }

  decision(fields: VerifiedRecoveryDecision): unknown {
    return signRecoveryDecision(fields, this.secret);
  }
}

/**
 * An in-memory `.com`: serves whatever entries the test puts in it, with a receipt naming its head (signed by
 * `authority` at `receiptAt()`), like `GET …/auth-state` does.
 */
export class FakeSource {
  hopsServed: unknown[] = [];
  recovery: unknown | undefined = undefined;
  headOverride: { version: number; stateHash: string } | null = null;
  /** Off: answers carry no receipt (a `.com` without a receipt key). */
  withReceipt = true;
  posted: unknown[] = [];
  calls = { head: 0, chain: 0 };

  readonly authority: ReceiptAuthority | null;
  readonly accountId: string | null;

  /** With a chain: answers carry receipts signed by the chain's receipt authority at `receiptAt()`. */
  constructor(
    chain: Chain | null = null,
    readonly receiptAt: () => number = () => Date.now(),
  ) {
    this.authority = chain?.authority ?? null;
    this.accountId = chain?.accountId ?? null;
  }

  private headRef(): { version: number; stateHash: string } | null {
    if (this.headOverride) return this.headOverride;
    if (this.hopsServed.length === 0) return null;
    const states: AuthState[] = [];
    const r = effectiveHead(this.hopsServed, { now: Number.MAX_SAFE_INTEGER / 2, holder: "com", verifyDecision: decisionFields, onState: (s) => states.push(s) });
    const last = r.ok ? states[states.length - 1] : undefined;
    return last ? { version: last.body.version, stateHash: last.stateHash } : null;
  }

  private receipt(): unknown | undefined {
    const h = this.headRef();
    if (!this.withReceipt || !this.authority || !h || !this.accountId) return undefined;
    const pending = (this.recovery as { state?: string; proposalHash?: string; cancelBy?: number } | undefined);
    const p = pending?.state === "pending" && pending.proposalHash && pending.cancelBy !== undefined ? `${pending.proposalHash}:${pending.cancelBy}` : "none";
    return this.authority.receipt({ accountId: this.accountId, version: h.version, stateHash: h.stateHash, pending: p, issuedAt: this.receiptAt() });
  }

  async head(): Promise<{ version: number; stateHash: string; receipt?: unknown } | null> {
    this.calls.head++;
    const h = this.headRef();
    if (!h) return null;
    const receipt = this.receipt();
    return { ...h, ...(receipt !== undefined ? { receipt } : {}) };
  }

  async chain(_a: string, from: number): Promise<{ head: { version: number; stateHash: string } | null; entries: unknown[]; recovery?: unknown; receipt?: unknown }> {
    this.calls.chain++;
    const receipt = this.receipt();
    return {
      head: this.headRef(),
      entries: this.hopsServed.slice(from - 1),
      ...(this.recovery !== undefined ? { recovery: this.recovery } : {}),
      ...(receipt !== undefined ? { receipt } : {}),
    };
  }

  async postEquivocation(proof: unknown): Promise<void> {
    this.posted.push(proof);
  }
}
