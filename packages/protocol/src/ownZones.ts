/** Zones that are Flagship's own: never a user's custom domain (`.com` refuses them at order time, dnsPlan too). */
export const OWN_ZONES: readonly string[] = ["flagship.services", "flagshipserver.com", "voi.ci", "fshp.app", "fshp.tech"];

export function isOwnZone(fqdn: string): boolean {
  const f = fqdn.trim().toLowerCase().replace(/\.$/, "");
  return OWN_ZONES.some((z) => f === z || f.endsWith("." + z));
}
