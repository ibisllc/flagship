// One read of the recovery record's public metadata per session (lib/recovery.js `recoveryRecordState`).
// Its own module so lib/state.js can forget it when the session locks without importing lib/recovery.js.

/** username (lower case) -> Promise of the record's metadata, or null when there is none. */
export const recordStates = new Map();

/** Forget the read for `username`, or every read. */
export function forgetRecoveryRecordState(username) {
  if (username) recordStates.delete(String(username).toLowerCase());
  else recordStates.clear();
}
