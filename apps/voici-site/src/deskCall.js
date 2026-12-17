// The caller's half of a helpdesk call (docs/voici-helpdesk.md §4): the same WebRTC and frame layer as a voi.ci call,
// set up through the helpdesk queue and answered by one rep's phone, whose answer is checked under its own key.
// Byte for byte the twin of packages/protocol/src/deskCall.ts (vectors packages/protocol/test-vectors/desk-call/).

// `lib` is flagship-web's callProtocol.js plus `ed25519VerifyHex` (passed in, as in deskApi.js).

const utf8 = (s) => new TextEncoder().encode(s);
// The SDP hash is SHA-256 hex of a string, so it serves for the other hashed fields too.
export const canonicalDeskCallOffer = (lib, o) => utf8(["flagship/desk-call-offer/v1", o.account, o.callId, o.callerXwingPub, lib.voiciCallSdpHash(o.offerSdp), o.issuedAt].join("|"));

export const canonicalDeskCallAnswer = (lib, a, offerBytes) => utf8([
  "flagship/desk-call-answer/v1", a.account, a.desk, a.callId, lib.voiciCallSdpHash(new TextDecoder().decode(offerBytes)), a.xwingCiphertext,
  lib.voiciCallSdpHash(a.answerSdp), a.turnUser, lib.voiciCallSdpHash(a.turnSecret), a.issuedAt,
].join("|"));

/** Only TURN over TLS on the answering phone's own name carries the media. */
export const deskIceServer = (desk, answer) => ({ urls: `turns:${desk.host}:443?transport=tcp`, username: answer.turnUser, credential: answer.turnSecret });

/** True when `answer` is this desk phone's signature over the offer this browser made. */
export function deskAnswerOk(lib, { answer, desk, account, offerBytes, callId }) {
  if (!answer || lib.checkVoiciCallSdp(answer.answerSdp)) return false;
  const id = desk.host.split(".")[0];
  return lib.ed25519VerifyHex(answer.signature, canonicalDeskCallAnswer(lib, { ...answer, account, desk: id, callId }, offerBytes), desk.deskPub);
}

/**
 * One audio call. `prepare` asks for the microphone and makes the offer; `accept` takes the phone's answer. `worker`
 * is flagship-web's callWorker.js. `onState` gets "connected" or "failed".
 */
export function createDeskCall({ lib, account, worker, onState = () => {}, deps = globalThis, now = Date.now }) {
  let pc = null;
  let stream = null;
  let key = null;
  let offer = null;
  let stopped = false;
  const remoteStream = deps.MediaStream ? new deps.MediaStream() : null;
  const transform = (target, side) => {
    if (deps.RTCRtpScriptTransform) {
      target.transform = new deps.RTCRtpScriptTransform(worker, { side, track: "audio" });
      return true;
    }
    if (typeof target.createEncodedStreams !== "function") return false;
    const { readable, writable } = target.createEncodedStreams();
    worker.postMessage({ kind: "streams", side, track: "audio", readable, writable }, [readable, writable]);
    return true;
  };
  return {
    remoteStream,
    async prepare() {
      stream = await deps.navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 }, video: false });
      if (stopped) return this.stop(), null;
      pc = new deps.RTCPeerConnection({ iceServers: [], iceTransportPolicy: "relay", bundlePolicy: "max-bundle", rtcpMuxPolicy: "require", ...(deps.RTCRtpScriptTransform ? {} : { encodedInsertableStreams: true }) });
      const sender = pc.addTrack(stream.getAudioTracks()[0], stream);
      // Without the second layer of sealing there is no call.
      if (!transform(sender, "send")) throw new Error("unsupported");
      const receiver = pc.getTransceivers().find((t) => t.sender === sender).receiver;
      transform(receiver, "receive");
      pc.ontrack = (e) => remoteStream?.addTrack(e.track);
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === "connected") onState("connected");
        if (pc.connectionState === "failed") onState("failed");
      };
      key = lib.voiciCallKeygen();
      const sdp = lib.mungeVoiciCallSdp((await pc.createOffer({ offerToReceiveAudio: true })).sdp);
      offer = { callerXwingPub: lib.hex(key.publicKey), offerSdp: sdp, issuedAt: now() };
      return offer;
    },
    async accept({ answer, desk, callId }) {
      if (!pc || !offer) return false;
      const offerBytes = canonicalDeskCallOffer(lib, { account, callId, ...offer });
      if (!deskAnswerOk(lib, { answer, desk, account, offerBytes, callId })) return false;
      const ss = lib.voiciCallDecapsulate(lib.hexToBytes(answer.xwingCiphertext), key.seed);
      const k = lib.deriveVoiciCallFrameKeys(ss, offerBytes, canonicalDeskCallAnswer(lib, { ...answer, account, desk: desk.host.split(".")[0], callId }, offerBytes));
      ss.fill(0);
      worker.postMessage({ kind: "keys", callId, c2p: lib.hex(k.c2p), p2c: lib.hex(k.p2c) });
      k.c2p.fill(0);
      k.p2c.fill(0);
      pc.setConfiguration({ iceServers: [deskIceServer(desk, answer)], iceTransportPolicy: "relay", bundlePolicy: "max-bundle", rtcpMuxPolicy: "require" });
      await pc.setLocalDescription({ type: "offer", sdp: offer.offerSdp });
      await pc.setRemoteDescription({ type: "answer", sdp: answer.answerSdp });
      return true;
    },
    setMuted(muted) {
      for (const t of stream?.getAudioTracks() ?? []) t.enabled = !muted;
    },
    stop() {
      stopped = true;
      pc?.close();
      pc = null;
      worker.postMessage({ kind: "stop" });
      for (const t of stream?.getTracks() ?? []) t.stop();
      key?.seed.fill(0);
    },
  };
}
