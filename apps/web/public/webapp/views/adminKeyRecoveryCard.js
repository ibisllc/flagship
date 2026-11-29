// The admin-key recovery cards on Trusted devices (docs/account-key-rotation.md "Lost the device that held the
// admin key"): the asker's wait and Finish, an admin's Reject, and the entry on a device that doesn't hold the admin
// key (with the plain answer when the cloud recovery holds no copy of it).

import { getSession } from "../lib/state.js";
import { getActiveProfile } from "../lib/profiles.js";
import { isAdminDevice } from "../lib/memberRoles.js";
import { adminGrantKey } from "../lib/adminByGrant.js";
import { isAdminRootKey } from "../lib/keyCustody.js";
import { escapeHtml } from "../lib/util.js";
import { formatWhen } from "../lib/dateFormat.js";
import { toast } from "../lib/toast.js";
import { controlApex } from "../lib/apex.js";
import {
  ADMIN_KEY_RECOVERY_COPY as COPY,
  cancelAdminKeyRecovery,
  fetchAdminKeyRecovery,
  finishAdminKeyRecovery,
  forgetLocal,
  loadLocal,
  vetoAdminKeyRecovery,
} from "../lib/adminKeyRecovery.js";
import { bytesToHex } from "../keystore.js";
import { ed25519 } from "../vendor/noble-post-quantum/pq-seal.js";
import { tr } from "../lib/i18n.js";

const LIVE = new Set(["waiting", "ready", "released"]);

/** What the card shows: `mine` (this browser asked), `review` (an admin may reject), `entry`, or nothing. */
export async function adminKeyRecoveryState(username, deps = {}) {
  const session = deps.session ?? getSession();
  if (!session?.umk) return { kind: "none" };
  const [rec, mine] = await Promise.all([(deps.fetchRecovery ?? fetchAdminKeyRecovery)(username), loadLocal(username, session.umk, deps)]);
  const minePub = mine ? bytesToHex(ed25519.getPublicKey(hexBytes(mine.requestSeedHex))) : null;
  if (mine && rec && rec.requestPubHex === minePub) {
    if (rec.state === "vetoed" || rec.state === "cancelled" || rec.state === "expired") return { kind: "mine-over", rec };
    return { kind: "mine", rec };
  }
  if (mine && !rec) forgetLocal(username, deps);
  if (rec && LIVE.has(rec.state) && rec.state !== "released" && (deps.isAdmin ?? isAdminDevice(session))) return { kind: "review", rec };
  if (!isAdminRootKey(session.adminRootSeed) && (deps.accountHasAdminRoot ?? true)) return { kind: "entry" };
  return { kind: "none" };
}

function hexBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function adminKeyRecoveryHtml(st, now = Date.now()) {
  if (st.kind === "mine") {
    const ready = st.rec.state !== "waiting";
    return `<div class="card" data-admin-key-recovery="mine">
      <div class="weight-600">${escapeHtml(COPY.waitingTitle)}</div>
      <p class="note small">${escapeHtml(ready ? COPY.readyLine : COPY.waitingLine(formatWhen(st.rec.completesAt, now)))}</p>
      <div class="row-2 mt-2">
        ${ready ? `<button id="admin-key-recovery-finish">${escapeHtml(COPY.finish)}</button>` : ""}
        <button class="secondary" id="admin-key-recovery-cancel">${escapeHtml(COPY.cancel)}</button>
      </div>
    </div>`;
  }
  if (st.kind === "mine-over") {
    return `<div class="card" data-admin-key-recovery="over"><p class="note small">${escapeHtml(COPY.vetoedLine)}</p></div>`;
  }
  if (st.kind === "review") {
    return `<div class="card" data-admin-key-recovery="review" role="alert">
      <div class="weight-600">${escapeHtml(COPY.reviewTitle)}</div>
      <p class="note small">${escapeHtml(COPY.reviewLine(formatWhen(st.rec.completesAt, now)))}</p>
      <button class="danger mt-2" id="admin-key-recovery-reject">${escapeHtml(COPY.reject)}</button>
    </div>`;
  }
  if (st.kind === "entry") {
    return `<div class="card" data-admin-key-recovery="entry">
      <div class="weight-600">${escapeHtml(COPY.entry)}</div>
      <p class="note small">${escapeHtml(COPY.entryLine)}</p>
      <button class="secondary mt-2" id="admin-key-recovery-start">${escapeHtml(COPY.start)}</button>
    </div>`;
  }
  return "";
}

/** Whether the account's cloud recovery holds a copy of the admin key (the record names its digest). */
async function hasAdminKeyEscrow(username, deps) {
  try {
    const r = await (deps.fetch ?? fetch)(`${controlApex()}/api/recovery/by-username/${encodeURIComponent(username)}`, { cache: "no-store" });
    if (!r.ok) return false;
    const b = await r.json();
    return typeof b?.adminRootDigestHex === "string";
  } catch {
    return false;
  }
}

/**
 * Wire the card. `devices` are the account's live devices (the lost one is chosen from them), `nameOf` names one,
 * `rerender` reloads the page.
 */
export function bindAdminKeyRecovery(st, { username, devices, nameOf, rerender }, deps = {}) {
  const modal = () => import("../lib/modal.js");
  const session = () => getSession();
  document.getElementById("admin-key-recovery-start")?.addEventListener("click", async () => {
    const m = await modal();
    if (!(await hasAdminKeyEscrow(username, deps))) {
      await m.inlineAlert({ title: COPY.noEscrowTitle, message: COPY.noEscrowLine });
      return;
    }
    try {
      const { recoverFromCloud, lastStartedAdminKeyRecovery } = await import("../lib/recovery.js");
      await recoverFromCloud(username);
      if (!lastStartedAdminKeyRecovery()) throw new Error(COPY.failed);
    } catch (e) {
      toast(e?.message ?? COPY.failed, "err");
    }
    await rerender();
  });
  document.getElementById("admin-key-recovery-cancel")?.addEventListener("click", async () => {
    await cancelAdminKeyRecovery({ username, umk: session().umk }).catch(() => {});
    await rerender();
  });
  document.getElementById("admin-key-recovery-reject")?.addEventListener("click", async () => {
    const m = await modal();
    const ok = await m.inlineConfirm({ title: COPY.reviewTitle, message: COPY.reviewLine(formatWhen(st.rec.completesAt)), okLabel: COPY.reject, danger: true });
    if (!ok) return;
    try {
      const s = session();
      await vetoAdminKeyRecovery({ username, recovery: st.rec, adminRootSeed: s.adminRootSeed, adminGrantKey: await adminGrantKey(s) });
      toast(COPY.rejected);
    } catch (e) {
      toast(e?.message ?? tr("Couldn't reject the recovery"), "err");
    }
    await rerender();
  });
  document.getElementById("admin-key-recovery-finish")?.addEventListener("click", async () => {
    const m = await modal();
    const self = getActiveProfile()?.deviceId;
    const others = devices.filter((d) => d.deviceId !== self);
    if (others.length === 0) return;
    const lostId = await m.inlineChoice({
      title: COPY.chooseLost,
      message: "",
      choices: others.map((d) => ({ id: d.deviceId, label: nameOf(d), secondary: true })),
    });
    const lost = others.find((d) => d.deviceId === lostId);
    if (!lost) return;
    try {
      await finishAdminKeyRecovery({ username, umk: session().umk, session: session() });
    } catch (e) {
      toast(e?.message ?? COPY.failed, "err");
      await rerender();
      return;
    }
    // At once: the lost device out, the account key and the admin key changed (the root rotates in the same request).
    const keyChange = await import("./rotateAccountKey.js");
    await keyChange.startAccountKeyChange(lost, { nameOf, modal: m, removedHoldsRoot: true });
    await rerender();
  });
}
