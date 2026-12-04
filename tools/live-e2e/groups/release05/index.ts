// The live groups for what 0.5 adds. Registered in groups/index.ts as `...RELEASE_05_GROUPS`.
import type { Group } from "../types.js";
import { firstRun } from "./firstRun.js";
import { keyRotation } from "./keyRotation.js";
import { ohttpCommunity } from "./ohttpCommunity.js";
import { orgTrust } from "./orgTrust.js";
import { overlay } from "./overlay.js";
import { rightsPolicy } from "./rights.js";
import { strictPq } from "./strictPq.js";
import { syncFailover } from "./syncFailover.js";
import { vaultCluster } from "./vaultCluster.js";
import { voiciComments } from "./voiciComments.js";

export const RELEASE_05_GROUPS: Group[] = [voiciComments, orgTrust, ohttpCommunity, overlay, vaultCluster, strictPq, keyRotation, syncFailover, rightsPolicy, firstRun];
