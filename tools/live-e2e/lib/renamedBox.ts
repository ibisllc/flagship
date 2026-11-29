// A gym box seen under its account's new name after a rename (docs/naming-recovery-and-name-change.md §5): the same
// machine (server id, server name), its name `<server>.<new>.<apex>`, no session (a session is per name on the box).
import type { Box } from "./fleet.js";

/** `<server>.<old>.<apex>` → `<server>.<new>.<apex>`, or null when the box is not one of `old`'s. */
export function renamedFqdn(fqdn: string, oldName: string, newName: string, apex: string): string | null {
  const tail = `.${oldName.toLowerCase()}.${apex.toLowerCase().replace(/^\./, "")}`;
  const f = fqdn.toLowerCase();
  if (!f.endsWith(tail) || oldName.toLowerCase() === newName.toLowerCase()) return null;
  const server = f.slice(0, -tail.length);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(server)) return null;
  return `${server}.${newName.toLowerCase()}.${apex.toLowerCase().replace(/^\./, "")}`;
}

export function renamedBox(box: Box, oldName: string, newName: string, apex: string): Box {
  const fqdn = renamedFqdn(box.fqdn, oldName, newName, apex);
  if (!fqdn) throw new Error(`${box.fqdn} is not one of ${oldName}'s servers`);
  const { session: _session, ...rest } = box;
  return { ...rest, account: newName.toLowerCase(), fqdn, online: false };
}
