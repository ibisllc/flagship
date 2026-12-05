// Lock & power-off — webapp client.
//
// Power the box off or restart it (docs/lock-and-poweroff.md) with a `server.power` command v1 (pq-suites.md §29.5;
// Q01 P29) sent straight to the box (`POST /api/commands`). The box command gate verifies the signer, its
// `order:lifecycle` and a fresh head receipt before it locks and powers off. The old dead-man switch is gone: the
// owner's one time limit is the serving policy (lib/servingAuthority.js).

import { postCommandToBox, serverIdOf, signBoxCommand } from "./boxCommand.js";
import { getSession } from "./state.js";

/** Allowed power-off modes. */
export const POWER_OFF_MODES = ["off", "restart"];

function err(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

/**
 * Sign and send `server.power` to the box at `baseUrl`.
 *
 * @param {object} args
 * @param {string} args.baseUrl    the box base URL (https://<server>.<user>.flagship.services)
 * @param {"off"|"restart"} args.mode
 * @param {{ session?: object, sign?: Function, post?: Function }} [deps]
 */
export async function sendPowerOff(args, deps = {}) {
  const { baseUrl, mode } = args;
  if (mode !== "off" && mode !== "restart") throw err(`invalid power-off mode: ${String(mode)}`, "400");
  const host = new URL(String(baseUrl || "")).host;
  const session = deps.session ?? getSession();
  const serverId = serverIdOf(session, host);
  if (!serverId) throw err("this server isn't in the account yet", "400");
  const payload = { action: mode === "restart" ? "restart" : "power-off" };
  const command = await (deps.sign ?? ((p) => signBoxCommand(session, { op: "server.power", serverId, payload: p })))(payload);
  const body = await (deps.post ?? ((c) => postCommandToBox(session, host, c)))(command);
  return { ok: true, serverId: host, mode, body };
}
