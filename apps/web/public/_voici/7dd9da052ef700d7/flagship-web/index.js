// flagship-web: the browser primitives a website uses to talk to Flagship APIs (docs/voici-and-messages.md §6-§8,
// O9). Plain ES modules, no bundler, no dependency outside this folder: a site serves `src/` as it is (voi.ci does,
// apps/voici-site/build.mjs) and imports this file.
//
//   signIn.js    Sign in with Flagship over /qr-pipe: a non-extractable P-256 browser key in IndexedDB, the
//                delegation from the visitor's app, sign out
//   envelope.js  the signed web envelope from the browser: B, messages, thread fetches, page reports
//   deliver.js   direct to the owner's phone when it is live, else the `.com` mailbox; acks; the thread fetch
//   verify.js    verify the admin-signed page index, its pieces and the thread's envelopes BEFORE parsing further
//   store.js     IndexedDB key-value store (memory fallback)
//   alerts.js    opt-in reply alerts: Web Push bound to one conversation by a B-signed order
//   comments.js  comments on a post (§15): B-signed comments, the owner-accepted stream checked here, reports, alerts
//   callModes.js anonymous calls (proof of work), the ring-back channel, the page owner's ring
//   handoff.js   a call the visitor's Flagship app hands to this browser (`#call=…` over /qr-pipe, one call)
//   call.js      a voi.ci call: the signed request, the room WebSocket, WebRTC to the owner's phone over TURN,
//                every frame sealed again in callWorker.js (callProtocol.js holds the bytes)
//   proto/       the protocol port (byte-identical copy of apps/web/public/webapp/lib/voici*.js and its vendored
//                noble bundle; scripts/sync-protocol.mjs keeps it in step, tests fail on drift)
//
// Tested in vitest with Node's WebCrypto against packages/protocol/test-vectors/{voici,messages}
// (packages/flagship-web/tests/).

export * from "./signIn.js";
export * from "./envelope.js";
export * from "./deliver.js";
export * from "./verify.js";
export * from "./store.js";
export * from "./alerts.js";
export * from "./comments.js";
export * from "./call.js";
export * from "./handoff.js";
export * from "./callModes.js";
export * as protocol from "./proto/lib/voiciProtocol.js";
