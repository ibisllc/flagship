import { createSocket } from "node:dgram";
import { describe, expect, it } from "vitest";
import { parseStunBindingResponse, stunBindingRequest } from "@flagship/protocol";
import { EchoLimiter, parseUdpEchoPorts, startUdpEcho, udpEchoAnswer, UDP_ECHO_MAX_PER_WINDOW, UDP_ECHO_WINDOW_MS } from "../src/lib/udpEcho.js";

describe("the relay's UDP address echo (docs/overlay-network.md §9.2)", () => {
  it("answers only Binding requests, naming the source", () => {
    const tx = new Uint8Array(12).fill(3);
    const reply = udpEchoAnswer(stunBindingRequest(tx), "::ffff:93.184.216.34", 40000)!;
    expect(parseStunBindingResponse(reply, tx)).toEqual({ address: "93.184.216.34", port: 40000 });
    expect(udpEchoAnswer(reply, "93.184.216.34", 40000)).toBeNull();
    expect(udpEchoAnswer(new TextEncoder().encode("hello"), "93.184.216.34", 1)).toBeNull();
  });

  it("limits each source per window", () => {
    const l = new EchoLimiter();
    for (let i = 0; i < UDP_ECHO_MAX_PER_WINDOW; i++) expect(l.allow("a", 0)).toBe(true);
    expect(l.allow("a", 0)).toBe(false);
    expect(l.allow("b", 0)).toBe(true);
    expect(l.allow("a", UDP_ECHO_WINDOW_MS)).toBe(true);
  });

  it("takes at most two ports", () => {
    expect(parseUdpEchoPorts("3478, 3479")).toEqual([3478, 3479]);
    expect(parseUdpEchoPorts("3478,3478")).toEqual([3478]);
    expect(parseUdpEchoPorts("1,2,3")).toEqual([]);
    expect(parseUdpEchoPorts("0")).toEqual([]);
    expect(parseUdpEchoPorts(undefined)).toEqual([]);
  });

  it("answers on two ports with the source each saw", async () => {
    const echo = await startUdpEcho("127.0.0.1", [0, 0]);
    const client = createSocket("udp4");
    await new Promise<void>((r) => client.bind(0, "127.0.0.1", () => r()));
    const me = client.address().port;
    try {
      for (const [i, port] of echo.ports.entries()) {
        const tx = new Uint8Array(12).fill(i + 1);
        const got = new Promise<Buffer>((r) => client.once("message", (m) => r(m)));
        client.send(stunBindingRequest(tx), port, "127.0.0.1");
        expect(parseStunBindingResponse(await got, tx)).toEqual({ address: "127.0.0.1", port: me });
      }
    } finally {
      client.close();
      await echo.close();
    }
  });
});
