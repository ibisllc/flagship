import { credentialId, recordHash, type CredentialRecord } from "../../src/credential.js";
import { stateHash, type AuthState, type AuthStateBody } from "../../src/authState.js";
import { hybridSealKeygen, hybridSigKeygen } from "../../src/pqHybrid.js";
import type { RecipeAuthPinBody } from "../../src/recipeAuthPin.js";
import { deriveJoinKey } from "../../src/serverJoin.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);

/** An account head with one admin phone (fixed seeds), and the pin body for one order under it. */
export function recipeAuthPinFixture(accountId = "a".repeat(32)) {
  const secrets = { edSeed: seed(1), mldsaSeed: seed(2) };
  const pk = hybridSigKeygen(secrets.edSeed, secrets.mldsaSeed).publicKey;
  const edPub = pk.slice(0, 32);
  const mldsaPub = pk.slice(32);
  const record: CredentialRecord = {
    v: 1, kind: "phone", edPub: hex(edPub), mldsaPub: hex(mldsaPub),
    kemUnlockPub: hex(hybridSealKeygen(seed(3)).publicKey), kemBackupPub: hex(hybridSealKeygen(seed(4)).publicKey),
    custody: "software", createdAt: 1_790_000_000_000,
  };
  const id = credentialId(edPub, mldsaPub);
  const body = {
    accountId, version: 3,
    credentials: [{ id, kind: "phone", recordHash: recordHash(record), custody: "software", permissions: ["admin"], person: "b".repeat(32) }],
  } as unknown as AuthStateBody;
  const state: AuthState = { body, stateHash: stateHash(body), records: new Map([[recordHash(record), record]]) };
  const enrolmentSecret = seed(9);
  const joinKey = deriveJoinKey(enrolmentSecret).pub;
  const pinBody: RecipeAuthPinBody = {
    v: 1, accountId, genesisHash: "c".repeat(64), headVersion: 3, headHash: state.stateHash,
    serverDomain: "home.harry.flagship.services", serial: "fs-0000-1111", joinKeyId: joinKey.id, issuedAt: 1_790_000_100_000,
  };
  return { secrets, state, body: pinBody, enrolmentSecret, joinKey };
}
