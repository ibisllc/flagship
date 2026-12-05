// A server's backup policy (docs/server-backup-and-clone.md, "Backup policy"):
// Phone-side, Peer-distributed or No backups, picked at create time (signed and
// carried beside the pairing order) and changed from the server page. Each
// policy sets a size limit on the server's app data that the box enforces.
//
//   flagship/backup-policy/v1|<serverDomain>|<phone|peer|none>|<phoneReserveBytes>|<issuedAt>
//   flagship/backup-policy/v2|<serverDomain>|<phone|peer|cluster|none>|<phoneReserveBytes>|<vault 0|1>|<issuedAt>
//
// v2 (docs/plans-and-backup-offer.md §10.2) adds Cluster backup and the Flagship Vault flag; v1 is signed whenever it
// can say the choice, so older servers keep taking it. Must pass packages/protocol/test-vectors/backup-policy/vectors.json.
import { tr, trn, dateLocale } from "./i18n.js";
import { commandServer } from "./boxCommand.js";

export const TAG_BACKUP_POLICY = "flagship/backup-policy/v1";
export const TAG_BACKUP_POLICY_V2 = "flagship/backup-policy/v2";
export const BACKUP_POLICY_PATH = "/api/screens/backup-policy";
export const POLICIES = ["phone", "peer", "cluster", "none"];
const POLICIES_V1 = ["phone", "peer", "none"];
/**
 * Backups on other servers stay off until the cross-account proof has run
 * (docs/preview-criteria.md): the box refuses a new Peer policy too, so this only
 * keeps the choice from being offered. A server already on Peer still shows it.
 */
export const PEER_BACKUP_OFFERED = false;
export const policiesOffered = (current) => POLICIES.filter((p) => p !== "peer" || PEER_BACKUP_OFFERED || current === "peer");
const GB = 1024 ** 3;
/** The webapp can't see the phone's free space: a sensible default reserve. */
export const DEFAULT_WEB_RESERVE_GB = 16;

export const POLICY_LABEL = {
  phone: tr("On my devices"),
  peer: tr("Peer-distributed backups"),
  cluster: tr("My servers back each other up"),
  none: tr("No backups"),
  unset: tr("Not chosen yet"),
};

export const POLICY_TEXT = {
  phone:
    tr("Your server makes an encrypted backup every night, and the Flagship app on one of your devices keeps a copy over Wi-Fi while charging. Your server's apps can hold up to the space you keep for it there, so its data can't grow larger than that device's free space."),
  peer:
    tr("Encrypted pieces of your backup are kept on other Flagship servers, and yours keeps theirs. Your apps can use up to a third of this server's disk; the rest holds other servers' pieces."),
  cluster: tr("Your other servers each keep an encrypted copy of this server's newest backup, and this one keeps theirs. Your apps can use up to a third of this server's disk. Servers in one house can burn together: add Flagship Vault for a copy elsewhere. How many servers take part depends on your plan."),
  none: tr("Nothing is backed up. If this server's disk fails, its apps and data are gone. You can still use Back up now on the server page."),
};
export const VAULT_OPTION = tr("Also keep a copy in Flagship Vault");
export const VAULT_OPTION_TEXT = tr("An encrypted copy of the newest backup, kept off-site by Flagship. Only your account's keys open it. Space comes with Pro and Pro Max, or in 50 GB blocks.");
export const CLUSTER_NEEDS_PRO = tr("Your plan doesn't include cluster backup for this server yet. See Settings → Plan.");
export const WEB_RESERVE_NOTE = tr("Keep this much free on that device for the backup.");

/** The draft store's values ("phone-only" | "peer" | "none") → the wire's. */
export function policyFromDraft(v) {
  if (v === "none" || (v === "peer" && PEER_BACKUP_OFFERED)) return v;
  return "phone";
}

export function backupPolicyCanonicalBytes({ serverDomain, policy, phoneReserveBytes, issuedAt, v, vault }) {
  if (!serverDomain || /[|\r\n]/.test(serverDomain)) throw new Error("backup-policy: bad serverDomain");
  const v2 = v === 2;
  if (v2 && typeof vault !== "boolean") throw new Error("backup-policy: v2 names the vault flag");
  if (!v2 && vault) throw new Error("backup-policy: the vault flag needs v2");
  if (!(v2 ? POLICIES : POLICIES_V1).includes(policy)) throw new Error("backup-policy: bad policy");
  if (!Number.isSafeInteger(phoneReserveBytes) || phoneReserveBytes < 0) throw new Error("backup-policy: bad phoneReserveBytes");
  if (policy === "phone" ? phoneReserveBytes === 0 : phoneReserveBytes !== 0) {
    throw new Error("backup-policy: phoneReserveBytes is set exactly when the policy is phone");
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new Error("backup-policy: bad issuedAt");
  const fields = v2
    ? [TAG_BACKUP_POLICY_V2, serverDomain, policy, String(phoneReserveBytes), vault ? "1" : "0", String(issuedAt)]
    : [TAG_BACKUP_POLICY, serverDomain, policy, String(phoneReserveBytes), String(issuedAt)];
  return new TextEncoder().encode(fields.join("|"));
}

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** The order for `policy` (reserve in GB, used only for "phone"). */
export function policyOrder({ serverDomain, policy, reserveGb, vault = false, issuedAt = Date.now() }) {
  const phoneReserveBytes = policy === "phone" ? Math.max(1, Math.round(Number(reserveGb) || DEFAULT_WEB_RESERVE_GB)) * GB : 0;
  const base = { serverDomain: String(serverDomain).toLowerCase(), policy, phoneReserveBytes, issuedAt };
  return policy === "cluster" || vault ? { ...base, v: 2, vault: !!vault } : base;
}

/** Sign the order with the sensitive-order key: `sign(bytes) → Uint8Array`. */
export async function signPolicy(order, sign) {
  return { order, signatureHex: toHex(await sign(backupPolicyCanonicalBytes(order))) };
}

/** Put the signed policy beside the pairing order (the box takes it when the pairing order verifies). */
export async function attachBackupPolicy(pairingOrderJson, { serverDomain, policy, reserveGb, issuedAt, sign }) {
  const signed = await signPolicy(policyOrder({ serverDomain, policy, reserveGb, issuedAt }), sign);
  const o = JSON.parse(pairingOrderJson);
  o.backupPolicy = signed;
  return JSON.stringify(o);
}

export async function fetchPolicy({ client }) {
  return client.fetch(BACKUP_POLICY_PATH);
}

/** The server page's change: a `server.backup-policy` command, then the box's view of what it now holds. */
export async function setPolicy({ client, session, serverDomain, policy, reserveGb, vault = false, command = commandServer }) {
  const o = policyOrder({ serverDomain, policy, reserveGb, vault, issuedAt: 0 });
  await command(session, serverDomain, "server.backup-policy", { policy: o.policy, limitBytes: o.phoneReserveBytes, vault: !!vault });
  return fetchPolicy({ client });
}

export function formatGb(n) {
  if (!Number.isFinite(n)) return "";
  return `${(n / GB).toFixed(n < 10 * GB ? 1 : 0)} GB`;
}

/** "On my devices · up to 32 GB" */
export function policyLine(view) {
  const p = view?.policy?.policy ?? "unset";
  const limit = view?.cap?.limitBytes;
  const label = POLICY_LABEL[p] ?? POLICY_LABEL.unset;
  if (p === "phone" && limit) return tr("{0} · up to {1}", label, formatGb(limit));
  if ((p === "peer" || p === "cluster") && limit) return tr("{0} · up to {1}", label, formatGb(limit));
  return label;
}

/** "Apps use 3.2 GB of 32 GB" (peer: "… (a third of this server's disk)"; none: just the use). */
export function usageLine(view) {
  const cap = view?.cap ?? {};
  if (cap.usedBytes == null) return "";
  const used = formatGb(cap.usedBytes);
  if (cap.limitBytes == null) return tr("Apps use {0}", used);
  const of = tr("Apps use {0} of {1}", used, formatGb(cap.limitBytes));
  const third = view?.policy?.policy === "peer" || view?.policy?.policy === "cluster";
  return third ? tr("{0} (a third of this server's disk)", of) : of;
}

/** 0..1 for the usage bar, null when there is no limit. */
export function usageFraction(view) {
  const cap = view?.cap ?? {};
  if (cap.limitBytes == null || cap.usedBytes == null || cap.limitBytes <= 0) return null;
  return Math.min(1, cap.usedBytes / cap.limitBytes);
}

const PEER_STATE = {
  "waiting-for-peers": tr("Looking for servers to keep pieces"),
  filling: tr("Getting ready"),
  placing: tr("Sending pieces to other servers"),
  protected: tr("Protected"),
  "at-risk": tr("At risk"),
  leaving: tr("Leaving peer backups"),
  off: "Off",
};

/** The peer engine's status, as lines for the page. */
export function peerLines(peer, { formatTime = (t) => new Date(t).toLocaleString(dateLocale()) } = {}) {
  if (!peer || typeof peer !== "object") return [];
  const out = [];
  const state = PEER_STATE[peer.state] ?? String(peer.state ?? "");
  out.push(peer.reason ? `${state}: ${String(peer.reason).replace(/[.\s]+$/, "")}.` : state);
  if (Number.isFinite(peer.totalBricks) && peer.totalBricks > 0) {
    const safe = peer.healthyBricks ?? 0;
    out.push(Number.isFinite(peer.holders)
      ? trn(peer.holders, "{1} of {2} pieces safe on {0} server", "{1} of {2} pieces safe on {0} servers", safe, peer.totalBricks)
      : tr("{0} of {1} pieces safe", safe, peer.totalBricks));
  }
  if (Number.isFinite(peer.lastPlacedAt) && peer.lastPlacedAt > 0) out.push(tr("Last placed: {0}", formatTime(peer.lastPlacedAt)));
  if (Number.isFinite(peer.hostingBytes) && peer.hostingBytes > 0) out.push(tr("Holds {0} for other servers", formatGb(peer.hostingBytes)));
  return out;
}

const CLUSTER_STATE = {
  off: "",
  "needs-pro": CLUSTER_NEEDS_PRO,
  "outside-plan": tr("Pro covers 3 servers backing each other up; this one is past the third in your server order. Pro Max covers any number."),
  "needs-another-server": tr("Add another server: a server can't keep its own only copy."),
  "waiting-for-backup": tr("Waiting for this server's first saved backup."),
  sending: tr("Sending this server's backup to another of your servers"),
  ok: tr("Protected"),
  failing: tr("The last copy didn't get through"),
};

/** Cluster backup's status, as lines for the page. */
export function clusterLines(c, { formatTime = (t) => new Date(t).toLocaleString(dateLocale()) } = {}) {
  if (!c || typeof c !== "object") return [];
  const out = [];
  const state = CLUSTER_STATE[c.state] ?? "";
  if (state) out.push(c.state === "failing" && c.lastError ? tr("{0}: {1}.", state, String(c.lastError).replace(/[.\s]+$/, "")) : state);
  if (c.holder) out.push(tr("Copy kept on {0}", String(c.holder).split(".")[0]));
  if (Number.isFinite(c.lastOkAt) && c.lastOkAt > 0) out.push(tr("Last copy: {0}", formatTime(c.lastOkAt)));
  const held = Array.isArray(c.held) ? c.held : [];
  if (held.length > 0) {
    const bytes = held.reduce((a, h) => a + (Number(h.bytes) || 0), 0);
    out.push(trn(held.length, "Keeps a copy of {0} other server ({1})", "Keeps copies of {0} other servers ({1})", formatGb(bytes)));
  }
  return out;
}

const VAULT_STATE = {
  off: "",
  "not-set-up": tr("Setting up the vault for this server…"),
  "waiting-for-backup": tr("Waiting for this server's first saved backup."),
  uploading: tr("Sending a copy to the vault"),
  ok: tr("Copy in the vault"),
  full: tr("Your vault is full. Add space or remove old copies."),
  "read-only": tr("Your vault is not paid, so nothing new goes there."),
  failing: tr("The last copy to the vault didn't get through"),
  "vault-off": tr("Flagship Vault isn't open yet."),
};

/** The vault's status from the box, as lines for the page. */
export function vaultLines(v, { formatTime = (t) => new Date(t).toLocaleString(dateLocale()) } = {}) {
  if (!v || typeof v !== "object") return [];
  const out = [];
  const state = VAULT_STATE[v.state] ?? "";
  if (state) out.push(state);
  const r = v.remote;
  if (r && Number.isFinite(r.capacityBytes)) out.push(tr("Vault: {0} of {1} used", formatGb(r.usedBytes ?? 0), formatGb(r.capacityBytes)));
  if (r?.state === "read-only" && Number.isFinite(r.restoreUntil)) out.push(tr("You can restore from it until {0}.", formatTime(r.restoreUntil)));
  if (r?.state && r.state !== "active" && Number.isFinite(r.deleteAt)) out.push(tr("Its copies are deleted on {0} unless it is paid.", formatTime(r.deleteAt)));
  if (v.lastUpload?.at) out.push(tr("Last copy: {0}", formatTime(v.lastUpload.at)));
  return out;
}
