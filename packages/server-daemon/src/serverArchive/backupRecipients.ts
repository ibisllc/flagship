/**
 * Who a backup's content key is wrapped for (pq-suites.md §31.3, Q01 P24): the account backup recipient, and every
 * credential of the box's verified head that has not expired and holds `backup-open:<this server>` (or `:*`) and a
 * `kemBackupPub`. Taken from the head the box holds, so a revoked or expired holder gets no wrap on a later backup.
 */
import { parsePermission, type AuthState } from "@flagship/protocol";
import type { WrapRecipient } from "./archiveKeys.js";

export const MAX_CREDENTIAL_WRAPS = 64;

export interface BackupRecipients {
  accountId: string;
  serverId: string;
  recipients: WrapRecipient[];
}

export function backupRecipientsFromHead(head: AuthState, serverId: string, nowMs: number): BackupRecipients {
  const recipients: WrapRecipient[] = [{ role: "account", recipientId: head.body.accountBackupRecipient.keyId, pub: head.body.accountBackupRecipient.xwingPub }];
  for (const c of head.body.credentials) {
    if (c.expiresAt !== undefined && nowMs >= c.expiresAt) continue;
    const holds = c.permissions.some((p) => {
      const q = parsePermission(p);
      return q?.name === "backup-open" && (q.server === serverId || q.server === "*");
    });
    if (!holds) continue;
    const pub = head.records.get(c.recordHash)?.kemBackupPub;
    if (!pub) continue;
    if (recipients.length > MAX_CREDENTIAL_WRAPS) break;
    recipients.push({ role: "credential", recipientId: c.id, pub });
  }
  return { accountId: head.body.accountId, serverId, recipients };
}
