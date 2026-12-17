// Debug: uninstall and reinstall the whoami app on a kept demo box, to see the daemon's own error.
//   GYM_DEMO_IRK_KEK=… GYM_ADMIN_SECRET=… npx tsx tools/live-e2e/reinstall-probe.ts <demo-user>
import { appRef, installApp, uninstallApp } from "./lib/appOrders.js";
import { Account, type Box } from "./lib/fleet.js";
import { short, SERVICES } from "./lib/harness.js";
import { whoamiManifest } from "./groups/core.js";

const user = process.argv[2]!;
const A = new Account(user);
const fqdn = `home.${user}.${SERVICES}`;
const slug = "corewho";
const box = { fqdn } as Box;
const d = await uninstallApp(A, box, appRef(A, slug));
console.log("uninstall", d.status, short(d.text));
const r = await installApp(A, box, slug, whoamiManifest(slug));
console.log("install", r.status, short(r.text, 300));
