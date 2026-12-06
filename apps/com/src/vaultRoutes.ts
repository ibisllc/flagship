// Flagship Vault's routes (docs/plans-and-backup-offer.md §10.4), on while `VAULT = "on"` and the bucket settings are
// all set; otherwise every vault route answers 404 `vault-off` and the apps hide the vault.
//
//   POST /api/vault/open                      the owner key opens the vault (first key wins)
//   POST /api/vault/writers                   the owner lets a box's writer key write one slot
//   POST /api/vault/request                   every other call, signed (vault.ts handleVaultRequest)
//   POST /api/accounts/<u>/vault-included     this month's included-space tokens (read token, a key holder)
//
// None of them keeps anything about the caller; the bytes go straight to the bucket by presigned URLs.
import {
  handleVaultIncludedIssue,
  handleVaultOpen,
  handleVaultRequest,
  handleVaultWriter,
  s3ConfigFromEnv,
  s3ObjectStore,
  vaultSweep,
  voucherSigningKeysFromEnv,
  type HandlerResponseWithHeaders,
  type VaultDeps,
  type VaultRedeemDeps,
  type VoucherSigningKey,
} from "@flagship/control-plane";
import { D1BlindVoucherStorage, D1MeterStorage, D1RightsPolicyStorage, D1Storage, D1VoucherSupplyStorage } from "@flagship/storage";
import type { PaymentsConfig } from "@flagship/protocol";

type Db = ConstructorParameters<typeof D1Storage>[0];

export interface VaultEnv {
  /** "on" turns the vault on (with every VAULT_S3_* set); anything else keeps it off. */
  VAULT?: string;
  VAULT_S3_ENDPOINT?: string;
  VAULT_S3_BUCKET?: string;
  VAULT_S3_REGION?: string;
  VAULT_S3_STYLE?: string;
  /** Secrets: the bucket's access key. */
  VAULT_S3_ACCESS_KEY_ID?: string;
  VAULT_S3_SECRET_ACCESS_KEY?: string;
  /** Secret: the included-space token keys, the VOUCHER_SIGNING_KEYS format, never a voucher key. */
  VAULT_INCLUDED_KEYS?: string;
  /** "1" refuses a legacy Ed25519 vault owner or writer key (Q01 P39 B-18). Turn on once the phones sign hybrid. */
  VAULT_REQUIRE_HYBRID?: string;
}

export const VAULT_PATHS = {
  open: /^\/api\/vault\/open$/,
  writers: /^\/api\/vault\/writers$/,
  request: /^\/api\/vault\/request$/,
  included: /^\/api\/accounts\/([^/]+)\/vault-included$/,
} as const;

export function isVaultPath(path: string): boolean {
  return Object.values(VAULT_PATHS).some((re) => re.test(path));
}

export function vaultOn(env: VaultEnv): boolean {
  return env.VAULT === "on" && s3ConfigFromEnv(env) !== null;
}

function deps(env: VaultEnv, db: Db | undefined, config: PaymentsConfig): VaultDeps | null {
  const s3 = s3ConfigFromEnv(env);
  if (env.VAULT !== "on" || !db || !s3) return null;
  const storage = new D1Storage(db);
  return { vaults: storage.vault, store: s3ObjectStore(s3), config, meter: new D1MeterStorage(db), tiers: storage.tiers, requireHybridKeys: env.VAULT_REQUIRE_HYBRID === "1" };
}

export function vaultIncludedKeys(env: VaultEnv): VoucherSigningKey[] {
  return voucherSigningKeysFromEnv(env.VAULT_INCLUDED_KEYS);
}

/** What `POST /api/vouchers/redeem` needs for a spend that names a vault; null while the vault is off. */
export function vaultRedeemDeps(env: VaultEnv, db: Db | undefined, config: PaymentsConfig, voucherKeys: VoucherSigningKey[]): VaultRedeemDeps | null {
  if (!vaultOn(env) || !db) return null;
  return { vaults: new D1Storage(db).vault, config, voucherKeys, includedKeys: vaultIncludedKeys(env), store: new D1BlindVoucherStorage(db) };
}

const OFF: HandlerResponseWithHeaders = { status: 404, body: { error: "vault-off", code: "vault-off" }, headers: { "cache-control": "no-store" } };

export async function handleVaultRoute(
  env: VaultEnv,
  db: Db | undefined,
  config: PaymentsConfig,
  method: string,
  path: string,
  request: Request,
  readTokens: Parameters<typeof handleVaultIncludedIssue>[0]["readTokens"],
): Promise<HandlerResponseWithHeaders | null> {
  if (!isVaultPath(path)) return null;
  const d = deps(env, db, config);
  if (!d) return OFF;
  if (method !== "POST") return { status: 405, body: { error: "method not allowed" }, headers: {} };
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return { status: 400, body: { error: "malformed", code: "malformed" }, headers: {} };
  }
  if (VAULT_PATHS.open.test(path)) return handleVaultOpen(d, body);
  if (VAULT_PATHS.writers.test(path)) return handleVaultWriter(d, body);
  if (VAULT_PATHS.request.test(path)) return handleVaultRequest(d, body);
  const m = VAULT_PATHS.included.exec(path)!;
  return handleVaultIncludedIssue(
    { vaults: d.vaults, tiers: d.tiers, config, includedKeys: vaultIncludedKeys(env), readTokens, supply: new D1VoucherSupplyStorage(db!), rights: new D1RightsPolicyStorage(db!) },
    decodeURIComponent(m[1]!),
    request.headers.get("authorization"),
    body,
  );
}

/** The daily sweep (scheduled.ts "vault-sweep"): lapses, deletions 60 days on, abandoned uploads. */
export async function runVaultSweepCron(env: VaultEnv, db: Db | undefined, config: PaymentsConfig, now: Date): Promise<unknown> {
  const d = deps(env, db, config);
  return d ? vaultSweep({ ...d, now: () => now.getTime() }) : null;
}
