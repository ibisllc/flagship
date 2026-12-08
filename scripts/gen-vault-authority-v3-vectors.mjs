#!/usr/bin/env node
import {readFileSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import * as P from "../packages/protocol/dist/index.js";
const out = fileURLToPath(new URL("../packages/protocol/test-vectors/vault-authority-v3/vectors.json", import.meta.url));
const seed = Uint8Array.from({length: 32}, (_, i) => i), hex = b => Buffer.from(b).toString("hex");
const owner = P.deriveVaultOwnerHybridKeyV3({seed}, "a1".repeat(16), 0);
const recovery = P.hybridSigKeygen(new Uint8Array(32).fill(0xd1), new Uint8Array(32).fill(0xd2));
const writer = P.hybridSigKeygen(new Uint8Array(32).fill(0xe1), new Uint8Array(32).fill(0xe2));
const g = {vaultId: "a1".repeat(16), ownerPub: hex(owner.publicKey), ownerGeneration: 0, policyDigest: "b1".repeat(32), recoveryPub: hex(recovery.publicKey)};
const genesis = [g, {...g, recoveryPub: ""}].map(record => ({record, canonical: new TextDecoder().decode(P.canonicalVaultGenesisV3(record)), digest: P.vaultGenesisDigestV3(record),
  signature: hex(P.hybridSign(owner.secretKey, P.TAG_VAULT_GENESIS_V3, P.canonicalVaultGenesisV3(record), {deterministic: true}))}));
const enrollment = {vaultId: g.vaultId, genesisDigest: genesis[0].digest, stateDigest: genesis[0].digest, grantId: "b2".repeat(16), writerPub: hex(writer.publicKey), permissionsDigest: "b3".repeat(32), pairingSession: "c1".repeat(32), challenge: "c2".repeat(32)};
const text = JSON.stringify({version: 3, ownerSecretKeyHex: hex(owner.secretKey), genesis, enrollment: {record: enrollment, canonical: new TextDecoder().decode(P.canonicalVaultWriterEnrollmentV3(enrollment)),
  signature: hex(P.hybridSign(writer.secretKey, P.TAG_VAULT_WRITER_ENROLLMENT_V3, P.canonicalVaultWriterEnrollmentV3(enrollment), {deterministic: true}))}}, null, 2) + "\n";
owner.secretKey.fill(0); recovery.secretKey.fill(0); writer.secretKey.fill(0);
if (process.argv.includes("--check")) {if (readFileSync(out, "utf8") !== text) {process.stderr.write("Vault authority v3 vectors differ\n"); process.exitCode = 1;}} else writeFileSync(out, text);
