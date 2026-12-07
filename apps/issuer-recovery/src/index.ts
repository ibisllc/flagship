import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { SqliteIssuerRecoveryJournal, type IssuerSqlite, type IssuerRecoveryRecord } from "@flagship/control-plane";

interface Env {
  JOURNAL: DurableObjectNamespace<RecoveryJournal>;
}

export class RecoveryJournal extends DurableObject<Env> {
  readonly #journal: SqliteIssuerRecoveryJournal;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sql: IssuerSqlite = {
      exec<T extends Record<string, unknown>>(query: string, ...values: (string | number | null)[]) {
        const cursor = ctx.storage.sql.exec(query, ...values);
        return { toArray: () => cursor.toArray() as T[] };
      },
    };
    this.#journal = new SqliteIssuerRecoveryJournal({
      sql,
      transactionSync: action => ctx.storage.transactionSync(action),
    });
  }
  async append(record: IssuerRecoveryRecord): Promise<boolean> {
    return this.#journal.append(record);
  }
}

/** Bind only the protected issuer to this entrypoint. Public fetch never dispatches journal operations. */
export class AppendOnlyJournal extends WorkerEntrypoint<Env> {
  async append(record: IssuerRecoveryRecord): Promise<boolean> {
    return this.env.JOURNAL.getByName("issuer-global-v1").append(record);
  }
}

export default {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 404 });
  },
} satisfies ExportedHandler<Env>;
