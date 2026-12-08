import {DurableObject} from "cloudflare:workers";
import {SqliteOrgAdmissionLedger, type IssuerSqlite, type IssuerRecoveryRecord} from "../../../packages/control-plane/src/orgAdmissionSqlite.js";
import type {OrgAdmissionLedgerRow} from "../../../packages/control-plane/src/orgAdmissionLedger.js";
import type {IssuerRecoveryHead} from "../../../packages/control-plane/src/issuerRecoveryJournal.js";
import {entitlementKeyId, hybridSigKeygen, signIssuerJournalAppend, type IssuerJournalAppendProof} from "@flagship/protocol";

interface Env {
  LOCAL: DurableObjectNamespace<IssuerFixture>;
  JOURNAL: {append(record: IssuerRecoveryRecord, proof: IssuerJournalAppendProof): Promise<boolean>; currentHead(nonce: string): Promise<IssuerRecoveryHead | null>};
  DEPLOYMENT_SECRET: string;
  EPOCH: string;
}
type FixtureCommand = {op: "initialize" | "replace"; row: OrgAdmissionLedgerRow} |
  {op: "ack"; orgId: string; revision: number} | {op: "head"} |
  {op: "stale-restore"; target: {sequence: number; digest: string}; records: IssuerRecoveryRecord[]};

/** Synthetic test actor only; not exported or deployed by the recovery Worker. */
export class IssuerFixture extends DurableObject<Env> {
  readonly #store: SqliteOrgAdmissionLedger;
  #ready = true;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const secret = Uint8Array.from(env.DEPLOYMENT_SECRET.match(/../g)!.map(v => parseInt(v, 16)));
    const key = hybridSigKeygen(secret.slice(0, 32), secret.slice(32));
    key.secretKey.fill(0);
    this.#store = new SqliteOrgAdmissionLedger({
      sql: {exec<T extends Record<string, unknown>>(query: string, ...values: (string | number | null)[]) {
        const cursor = ctx.storage.sql.exec(query, ...values); return {toArray: () => cursor.toArray() as T[]};
      }} satisfies IssuerSqlite,
      transactionSync: fn => ctx.storage.transactionSync(fn), now: Date.now, recoveryReady: () => this.#ready,
      appendRecovery: record => env.JOURNAL.append(record, signIssuerJournalAppend(record, Number(env.EPOCH), secret)),
      output: {deployment: {epoch: Number(env.EPOCH), keyId: entitlementKeyId(Array.from(key.publicKey, v => v.toString(16).padStart(2, "0")).join(""))},
        nonce: () => Array.from(crypto.getRandomValues(new Uint8Array(32)), v => v.toString(16).padStart(2, "0")).join(""), currentHead: nonce => env.JOURNAL.currentHead(nonce)},
    });
  }
  async run(input: FixtureCommand): Promise<unknown> {
    if (input.op === "initialize") return this.#store.initialize(input.row);
    if (input.op === "replace") return this.#store.replace(input.row.orgId, input.row.revision - 1, input.row);
    if (input.op === "ack") return this.#store.acknowledgeRecovery(input.orgId, input.revision);
    if (input.op === "head") return this.#store.acknowledgedHead();
    if (input.op === "stale-restore") {
      this.#ready = false;
      if (!await this.#store.beginRestore(input.target)) return false;
      for (const record of input.records) if (!await this.#store.replayAcknowledged(record)) return false;
      // Deliberately model an unsafe local fence release: the independent output check must still hold it.
      this.#ready = true;
      return this.#store.restoredTarget();
    }
    return null;
  }
}
export default {async fetch(request: Request, env: Env) {
  const input = await request.json() as FixtureCommand;
  return Response.json(await env.LOCAL.getByName(new URL(request.url).searchParams.get("instance") ?? "current").run(input));
}} satisfies ExportedHandler<Env>;
