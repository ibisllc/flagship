// A box's STK binding and X-Wing receive key as `.com` serves them (pq-suites.md §23), for webapp tests that seal
// to a box: `fetchFor` answers GET /pq-key-binding and /box-kem, anything else falls through to `rest`.
import { ed25519 } from "@noble/curves/ed25519.js";
import { hybridSealKeygen, hybridSign, hybridSigKeygen, signBoxKemBinding, signPqKeyBinding } from "@flagship/protocol";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function boxKemFixture(serverDomain: string, stkSeed: Uint8Array, kemSeed = stkSeed) {
  const mldsaSeed = new Uint8Array(32).fill(0x5d);
  const stkPubHex = hex(ed25519.getPublicKey(stkSeed));
  const hybridSk = new Uint8Array([...stkSeed, ...mldsaSeed]);
  const sign = (purpose: string) => (m: Uint8Array) => hybridSign(hybridSk, purpose, m, { deterministic: true });
  const binding = signPqKeyBinding(
    { role: "box-stk", subjectId: serverDomain, ed25519PubHex: stkPubHex, mldsaPubHex: hex(hybridSigKeygen(stkSeed, mldsaSeed).publicKey.subarray(32)), issuedAt: 1 },
    sign("flagship/pq-key-binding/v1"),
  );
  const kemPub = hybridSealKeygen(kemSeed).publicKey;
  const kem = signBoxKemBinding({ serverDomain, stkPubHex, kemPubHex: hex(kemPub), issuedAt: 1 }, sign("flagship/box-kem-binding/v1"));
  const json = (body: unknown) => ({ ok: true, status: 200, json: async () => body }) as unknown as Response;
  return {
    stkPubHex,
    kemSeed,
    kemPub,
    binding,
    kem,
    fetchFor(rest: (url: string, init?: RequestInit) => Promise<Response>) {
      return async (url: string, init?: RequestInit) => {
        if (url.endsWith(`/api/server/${serverDomain}/pq-key-binding`)) return json(binding);
        if (url.endsWith(`/api/server/${serverDomain}/box-kem`)) return json(kem);
        return rest(url, init);
      };
    },
  };
}
