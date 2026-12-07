import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { FencedIssuerRecoveryJournal, type IssuerSqlite, type IssuerRecoveryRecord } from "@flagship/control-plane";
import type { EntitlementTrust, IssuerDeployment, IssuerJournalAppendProof } from "@flagship/protocol";

interface Env {
  JOURNAL: DurableObjectNamespace<RecoveryJournal>;
  ENTITLEMENT_ROOT_PUBLIC_KEYS?: string;
  MINIMUM_DEPLOYMENT_EPOCH?: string;
}

export class RecoveryJournal extends DurableObject<Env> {
  readonly #journal: FencedIssuerRecoveryJournal;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sql: IssuerSqlite = {
      exec<T extends Record<string, unknown>>(query: string, ...values: (string | number | null)[]) {
        const cursor = ctx.storage.sql.exec(query, ...values);
        return { toArray: () => cursor.toArray() as T[] };
      },
    };
    this.#journal = new FencedIssuerRecoveryJournal({
      sql,
      transactionSync: action => ctx.storage.transactionSync(action),
      trust: (): EntitlementTrust => {
        let roots: unknown;
        try { roots = JSON.parse(env.ENTITLEMENT_ROOT_PUBLIC_KEYS ?? "[]"); } catch { roots = []; }
        return { rootPublicKeys: Array.isArray(roots) ? roots.filter((r): r is string => typeof r === "string") : [], minimumEpoch: Number(env.MINIMUM_DEPLOYMENT_EPOCH ?? "0"), now: Date.now() };
      },
    });
  }
  async inspectHead(): Promise<{ sequence: number; digest: string }> {
    return this.#journal.inspectHead();
  }
  async readPage(target: { sequence: number; digest: string }, after: number, limit = 16) {
    return this.#journal.readPage(target, after, limit);
  }
  async currentHead(nonce: string) {
    return this.#journal.currentHead(nonce);
  }
  async activate(deployment: IssuerDeployment): Promise<boolean> {
    return this.#journal.activate(deployment);
  }
  async append(record: IssuerRecoveryRecord, proof: IssuerJournalAppendProof): Promise<boolean> {
    return this.#journal.append(record, proof);
  }
}

/** Bind only the protected issuer to this entrypoint. Public fetch never dispatches journal operations. */
export class AppendOnlyJournal extends WorkerEntrypoint<Env> {
  async currentHead(nonce: string) {
    return this.env.JOURNAL.getByName("issuer-global-v1").currentHead(nonce);
  }
  async append(record: IssuerRecoveryRecord, proof: IssuerJournalAppendProof): Promise<boolean> {
    return this.env.JOURNAL.getByName("issuer-global-v1").append(record, proof);
  }
}

/** Give this binding only to the deployment/recovery coordinator. Every activation still needs an offline-root signature. */
export class JournalDeployment extends WorkerEntrypoint<Env> {
  async readPage(target: { sequence: number; digest: string }, after: number, limit = 16) {
    return this.env.JOURNAL.getByName("issuer-global-v1").readPage(target, after, limit);
  }
  async inspectHead() {
    return this.env.JOURNAL.getByName("issuer-global-v1").inspectHead();
  }
  async activate(deployment: IssuerDeployment): Promise<boolean> {
    return this.env.JOURNAL.getByName("issuer-global-v1").activate(deployment);
  }
}

export default {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 404 });
  },
} satisfies ExportedHandler<Env>;
