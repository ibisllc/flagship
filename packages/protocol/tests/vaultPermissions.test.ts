import { describe, expect, it } from "vitest";
import {
  canonicalVaultWriterPermissionsV3, vaultWriterPermissionsDigestV3, vaultWriterPermissionAllowsV3,
  type VaultWriterPermissionsV3, type VaultWriteV3,
} from "../src/index.js";

const permissions: VaultWriterPermissionsV3 = {version: 3, slot: "11".repeat(16), operations: ["upload-start", "delete"]};
const request = {permissionsDigest: vaultWriterPermissionsDigestV3(permissions), op: "delete", target: permissions.slot + "/" + "22".repeat(16)} as VaultWriteV3;

describe("Vault v3 owner-committed permissions", () => {
  it("canonicalizes operation ordering and commits both slot and exact operation set", () => {
    expect(new TextDecoder().decode(canonicalVaultWriterPermissionsV3(permissions))).toBe("flagship/vault-writer-permissions/v3|" + permissions.slot + "|delete,upload-start");
    expect(vaultWriterPermissionsDigestV3({...permissions, operations: ["delete", "upload-start"]})).toBe(request.permissionsDigest);
    expect(vaultWriterPermissionsDigestV3({...permissions, slot: "33".repeat(16)})).not.toBe(request.permissionsDigest);
    expect(vaultWriterPermissionsDigestV3({...permissions, operations: ["delete"]})).not.toBe(request.permissionsDigest);
  });
  it("rejects ambiguous documents and extensions rather than silently granting them", () => {
    for (const malformed of [null, {...permissions, version: 4}, {...permissions, slot: "../other"}, {...permissions, slot: "AA".repeat(16)},
      {...permissions, operations: []}, {...permissions, operations: ["delete", "delete"]}, {...permissions, operations: ["read"]},
      {...permissions, allSlots: true}, {...permissions, operations: "delete"}, {...permissions, operations: new Array(1)}]) {
      expect(() => canonicalVaultWriterPermissionsV3(malformed as VaultWriterPermissionsV3)).toThrow();
    }
  });
  it("refuses slot, operation, document and path substitutions", () => {
    expect(vaultWriterPermissionAllowsV3(permissions, request)).toBe(true);
    for (const changed of [{...request, op: "upload-complete" as const}, {...request, permissionsDigest: "00".repeat(32)},
      ...["33".repeat(16) + "/" + "22".repeat(16), request.target + "/child", permissions.slot + "/../object", "/" + request.target,
        permissions.slot + "/" + "AB".repeat(16)].map(target => ({...request, target}))]) {
      expect(vaultWriterPermissionAllowsV3(permissions, changed)).toBe(false);
    }
  });
});
