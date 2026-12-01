// overlay: the overlay's UDP path on two gym boxes (docs/overlay-network.md §9). The gym relays answer the STUN
// Binding echo on UDP 3478/3479 (fly.gym*.toml, as production) and `.com` names them in /api/services/endpoints
// `udpEcho`; the harness asks two of them from one socket and classifies its own NAT. Then, as an owner device on the
// paired-session channel, it offers a punch to each box: the box answers its candidates, its mapping and its outer
// QUIC key binding, which must verify under the STK `/pods` lists for it. A stranger (no session, a made-up session,
// a malformed offer) gets a refusal that carries no candidate. Last, an app copy home → home2 (the python app the
// runtimes group installed): the target punches the source through the copy's signed request and takes udp-direct
// when the punch works, else a TCP path or the relay; the copy is uninstalled after.
//
// The gym's NAT is whatever UpCloud gives (public addresses, no NAT in front of the boxes), so udp-direct can win only
// when both boxes run the overlay's quinn binary (the Rust path) and the echo answers; the group records which path
// the copy took and fails only on a refusal or a path outside the four. Pure parts tested offline (tests/overlay.test.ts).
import { bytesToHex } from "@noble/hashes/utils";
import { signAppCopyGrant, signUninstallService, type AppCopyGrant, type UninstallServiceRequest } from "@flagship/protocol";
import { pair, pods } from "../../lib/fleet.js";
import { CONTROL, SkipError, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { askStunEcho, checkPunchAnswer, harnessOffer, leaksCandidate, type EchoEndpoint } from "../../lib/overlayFlow.js";
import { PY_APP } from "../runtimes.js";
import type { Group } from "../types.js";

const PUNCH = "/api/screens/overlay/punch";
export const COPY_ROUTES = ["lan", "udp-direct", "direct", "relay"] as const;

export const overlay: Group = {
  name: "overlay",
  title: "overlay UDP: the relays' STUN echo, a punch offer over the paired channel answered with STK-signed QUIC keys, no candidate to a stranger, an app copy box to box (udp-direct when it punches, else the relay)",
  needs: ["A1", "A2"],
  phase: 3.5,
  parallel: false,
  async run({ A, rec, box, groupOk }) {
    const src = box("A1");
    const dst = box("A2");
    let echo: EchoEndpoint[] = [];
    let offer = harnessOffer([], "unknown");
    await rec.check(".com names the relays' UDP echo endpoints; two of them answer a Binding request from one socket", async () => {
      const r = await http(`https://${CONTROL}/api/services/endpoints`);
      echo = Array.isArray(r.json?.udpEcho) ? r.json.udpEcho : [];
      assert(echo.length >= 2, `udpEcho ${short(r.json?.udpEcho)} (RELAY_UDP_ECHO_PORTS on the gym Worker, and the relays' IPv4)`);
      const a = await askStunEcho(echo.slice(0, 4));
      assert(a.answers.length >= 1, `no echo answered from ${echo.map((e) => `${e.address}:${e.port}`).join(", ")} (the relays deployed from fly.gym*.toml with the UDP services?)`);
      offer = harnessOffer(a.answers, a.mapping);
      return `${a.answers.length}/${Math.min(echo.length, 4)} answered; this machine maps as ${a.mapping} (${a.answers[0]!.mapped.address}:${a.answers[0]!.mapped.port})`;
    });

    const boxAddrs = [src.ipv4, src.ipv6, dst.ipv4, dst.ipv6].filter((x): x is string => !!x);
    await rec.check("a stranger gets no candidate (no session, a made-up session); a malformed offer is refused without one", async () => {
      const notes: string[] = [];
      for (const [what, headers] of [["no session", {}], ["a made-up session", { "x-flagship-session": bytesToHex(crypto.getRandomValues(new Uint8Array(24))) }]] as const) {
        const r = await tryHttp(`https://${src.fqdn}${PUNCH}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ offer }) });
        assert(r.status !== 200, `${what}: 200 ${short(r.text)}`);
        assert(!leaksCandidate(r.text, boxAddrs), `${what}: the refusal carries an address: ${short(r.text)}`);
        notes.push(`${what} ${r.status}`);
      }
      const session = await pair(A, src);
      const bad = await tryHttp(`https://${src.fqdn}${PUNCH}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-flagship-session": session },
        body: JSON.stringify({ offer: { ...offer, candidates: [{ kind: "host", address: "127.0.0.1", port: 4433 }] } }),
      });
      assert(bad.status === 400 && !leaksCandidate(bad.text, boxAddrs), `a loopback candidate: ${bad.status} ${short(bad.text)}`);
      notes.push("a loopback candidate 400");
      return notes.join(", ");
    });

    const answered: string[] = [];
    for (const b of [src, dst]) {
      await rec.check(`${b.serverName}: the paired owner's punch offer is answered with candidates and an STK-signed QUIC key`, async () => {
        const stk = String((await pods(A.username)).find((p) => p.serverDomain === b.fqdn)?.identityPubKey ?? "");
        assert(/^[0-9a-f]{64}$/i.test(stk), "no identityPubKey on /pods");
        const fresh = { ...offer, nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) };
        const r = await postJson(`https://${b.fqdn}${PUNCH}`, { offer: fresh }, { "x-flagship-session": await pair(A, b) });
        assert(r.status === 200, `${r.status}: ${short(r.text)}`);
        try {
          const line = checkPunchAnswer(r.json, fresh, stk);
          answered.push(b.serverName);
          return line;
        } catch (e) {
          const refused = (e as { refused?: string }).refused;
          if (refused === "not-available") throw new SkipError(`the box has no overlay UDP provider (the quinn binary of the Rust path is not running there)`);
          throw e;
        }
      });
    }

    if (!groupOk("runtimes")) {
      await rec.check("app copy home → home2 over the overlay", async () => {
        throw new SkipError("the runtimes group did not pass, so home has no python app to copy");
      });
      return;
    }
    const s = { "x-flagship-session": await pair(A, dst) };
    const serviceId = `${A.username}--${PY_APP}`;
    let copyId = "";
    const started = await rec.check("the target accepts the admin-root-signed copy (the punch offer rides in its signed request)", async () => {
      const g: AppCopyGrant = { sourceServer: src.fqdn, targetServer: dst.fqdn, serviceId, issuedAt: Date.now() };
      const r = await postJson(`https://${dst.fqdn}/api/screens/services/copy`, { grant: g, signature: bytesToHex(signAppCopyGrant(g, A.keys.adminRoot)) }, s);
      assert(r.status === 202 && r.json?.copyId, `${r.status}: ${short(r.text)}`);
      copyId = r.json.copyId;
      return copyId;
    });
    if (!started) return;
    try {
      await rec.check("the copy finishes on udp-direct when both boxes punched, else on a TCP path or the relay", async () => {
        const deadline = Date.now() + 20 * 60_000;
        let last = "";
        while (Date.now() < deadline) {
          const r = await http(`https://${dst.fqdn}/api/screens/services/copies`, { headers: s });
          const c = (r.json?.copies ?? []).find((x: { copyId: string }) => x.copyId === copyId);
          last = short(c, 200);
          if (c?.state === "done") {
            assert((COPY_ROUTES as readonly string[]).includes(c.route), `route=${c.route}`);
            const both = answered.length === 2;
            return `done via ${c.route}${c.route === "udp-direct" ? "" : both ? " (both boxes answered a punch, yet the copy took another path: a TCP path ranks first when proven, docs §9.1)" : " (the overlay UDP provider did not answer on both boxes)"}`;
          }
          if (c?.state === "failed") throw new Error(`copy failed: ${c.reason}`);
          await sleep(15_000);
        }
        throw new Error(`not done in 20 min: ${last}`);
      });
    } finally {
      await rec.check("clean-up: uninstall the copy on home2", async () => {
        const req: UninstallServiceRequest = { serverId: dst.fqdn, creator: A.username, slug: PY_APP, issuedAt: Date.now() };
        const r = await http(`https://${dst.fqdn}/api/services/${encodeURIComponent(serviceId)}`, {
          method: "DELETE",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ request: req, signature: bytesToHex(signUninstallService(req, A.keys.adminRoot)) }),
        }, 120_000);
        assert(r.status === 200 || r.status === 404, `${r.status}: ${short(r.text)}`);
        return r.status === 404 ? "nothing to uninstall" : "uninstalled";
      });
    }
  },
};
