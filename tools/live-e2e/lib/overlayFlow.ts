// The overlay's UDP path (docs/overlay-network.md §9) as the gym checks it: the relays' STUN Binding echo answered from
// one socket (two endpoints, so the harness's own NAT mapping is classified as a node does it), a punch offer to a box
// over the paired-session channel (the box answers its candidates, its mapping and its outer QUIC key binding signed
// by its STK), and the refusals a stranger gets (no candidate in any of them). The pure parts are tested offline in
// tests/overlay.test.ts against the relay's own echo code; the box parts run only live (groups/release05/overlay.ts).
import { createSocket, type Socket } from "node:dgram";
import { randomBytes } from "node:crypto";
import {
  candidateProblem,
  checkOverlayQuicPeer,
  classifyNatMapping,
  overlayAddress,
  parseOverlayQuicKey,
  parseStunBindingResponse,
  stunBindingRequest,
  type EchoAnswer,
  type NatMapping,
  type OverlayCandidate,
  type PunchOffer,
} from "@flagship/protocol";

export interface EchoEndpoint {
  address: string;
  port: number;
}

/**
 * Asks every endpoint once (up to 3 tries each) from ONE socket, as a node does before it punches from that socket;
 * returns each answer and the mapping (`independent`: the same mapping toward two endpoints; `dependent`: a symmetric
 * NAT; `unknown`: fewer than two answers).
 */
export async function askStunEcho(endpoints: readonly EchoEndpoint[], o: { timeoutMs?: number; tries?: number; socket?: Socket } = {}): Promise<{ answers: EchoAnswer[]; mapping: NatMapping; localPort: number }> {
  const sock = o.socket ?? createSocket("udp4");
  const own = !o.socket;
  if (own) await new Promise<void>((r) => sock.bind(0, () => r()));
  const answers: EchoAnswer[] = [];
  try {
    for (const ep of endpoints) {
      const server = `${ep.address}:${ep.port}`;
      for (let i = 0; i < (o.tries ?? 3); i++) {
        const tid = new Uint8Array(randomBytes(12));
        const got = await new Promise<EchoAnswer | null>((resolve) => {
          const done = (v: EchoAnswer | null) => {
            clearTimeout(t);
            sock.removeListener("message", on);
            resolve(v);
          };
          const on = (msg: Buffer, rinfo: { address: string; port: number }) => {
            if (rinfo.address !== ep.address || rinfo.port !== ep.port) return;
            const mapped = parseStunBindingResponse(new Uint8Array(msg), tid);
            if (mapped) done({ server, mapped });
          };
          const t = setTimeout(() => done(null), o.timeoutMs ?? 2000);
          sock.on("message", on);
          sock.send(stunBindingRequest(tid), ep.port, ep.address);
        });
        if (got) {
          answers.push(got);
          break;
        }
      }
    }
    return { answers, mapping: classifyNatMapping(answers), localPort: sock.address().port };
  } finally {
    if (own) sock.close();
  }
}

/** The caller's offer: its reflexive candidate (when the echo answered) and a fresh nonce. */
export function harnessOffer(answers: readonly EchoAnswer[], mapping: NatMapping): PunchOffer {
  const seen = new Set<string>();
  const candidates: OverlayCandidate[] = [];
  for (const a of answers) {
    const c: OverlayCandidate = { kind: "srflx", address: a.mapped.address, port: a.mapped.port };
    const k = `${c.address}:${c.port}`;
    if (seen.has(k) || candidateProblem(c) !== null) continue;
    seen.add(k);
    candidates.push(c);
  }
  return { v: 1, nonce: randomBytes(16).toString("hex"), candidates, mapping };
}

/**
 * Checks a box's punch answer as a dialer would before it trusts any candidate: the same nonce, every candidate one a
 * node may offer, the box's outer QUIC key binding names the box's STK (from `/pods`), derives the box's overlay
 * address, is signed by that STK and is in its lifetime. The certificate check (its SPKI) needs a QUIC handshake, which
 * the harness does not make: the binding's own SPKI digest stands in for it. Returns a short line, or throws.
 */
export function checkPunchAnswer(answer: unknown, offer: PunchOffer, stkHex: string, now = Date.now()): string {
  const a = answer as Record<string, unknown> | null;
  if (!a || a.v !== 1 || a.nonce !== offer.nonce) throw new Error(`the answer names another attempt: ${JSON.stringify(a).slice(0, 160)}`);
  if (typeof a.refused === "string") throw Object.assign(new Error(`the box refused the punch: ${a.refused}`), { refused: a.refused });
  const cands = a.candidates as OverlayCandidate[] | undefined;
  if (!Array.isArray(cands) || cands.length === 0) throw new Error("the answer carries no candidate");
  const bad = cands.filter((c) => candidateProblem(c) !== null);
  if (bad.length) throw new Error(`the box offered candidates no node may offer: ${JSON.stringify(bad)}`);
  const q = a.quicKey as { binding?: unknown; signatureHex?: unknown } | undefined;
  const binding = parseOverlayQuicKey(q?.binding);
  if (!binding) throw new Error("the answer's QUIC key binding can't be read");
  const stk = stkHex.toLowerCase();
  const refusal = checkOverlayQuicPeer({
    binding: q!.binding,
    signatureHex: q!.signatureHex,
    dialedAddress: overlayAddress("box-stk", Uint8Array.from(Buffer.from(stk, "hex"))),
    role: "box-stk",
    trustedKeyHex: stk,
    presentedSpkiSha256: binding.spkiSha256,
    now,
  });
  if (refusal) throw new Error(`the QUIC key binding: ${refusal}`);
  return `${cands.length} candidate(s) (${cands.map((c) => c.kind).join(", ")}), mapping ${String(a.mapping)}, QUIC key signed by the STK for ${Math.round((binding.expiresAt - now) / 3_600_000)} h`;
}

/** A body that may come back to a stranger must not carry an address of the box. */
export function leaksCandidate(text: string, boxAddresses: readonly string[]): boolean {
  return /"candidates"\s*:\s*\[\s*\{/.test(text) || boxAddresses.some((x) => x && text.includes(x));
}
