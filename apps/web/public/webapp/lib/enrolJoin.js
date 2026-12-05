// Join an account from this browser over QR pipe v3 and enrolment v3 (docs/architecture-v2/pq-suites.md §34; Q01 P14
// part 2). This browser is the scanner S: an admin device D (an admin phone, or this account's recovery surface in
// another browser through "Add a device") shows the QR; S opens its link, checks D's key against the QR's commitment,
// and both screens show the same 6-digit code. Only after the person confirms the code here does S send its request:
// a fresh browser credential's public record, the permissions it asks for and its label. D challenges, S proves
// possession, D's admin confirms and publishes a `change` adding the credential, and S receives the chain, a receipt
// and exactly the secrets §34.5 allows, sealed to its own key, with D's delivery signature over them.
//
// Nothing secret leaves this browser; what arrives is verified like any device (acceptEnrolResult) with the channel's
// transcript as the binding. The link is a pairing secret only for ten minutes and one attempt.

import { generateBrowserCredential, openBrowserCredential, wipeSecrets } from "./credential.js";
import { acceptEnrolResult, enrolProve, EnrolError } from "./enrolmentV3.js";
import { QrPipeError, QrScanner, QrSecureChannel, parseQrV3 } from "./qrPipeV3.js";
import { openQrRelayV3 } from "./qrRelayV3.js";
import { enrolReceiptVerifier, receiptKeys } from "./receiptStore.js";
import { BROWSER_REQUESTED } from "./recoverySurface.js";
import { hex } from "./voiciCore.js";

// QR_PATHS.enrol (§34.1): the landing path of the `enrol` channel.
const JOIN_PATH = /^\/join\/?$/;

/**
 * A v3 join link (`https://<apex>/join#v=3&c=enrol&s=…&k=…`, or its bare fragment) as `{ channel, sid, commit }`, or
 * null when the text is not one. A link with another path or channel is not a join link.
 */
export function parseJoinLink(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let u;
    try {
      u = new URL(text);
    } catch {
      return null;
    }
    if (!JOIN_PATH.test(u.pathname)) return null;
  } else if (!/^#?v=/.test(text)) return null;
  try {
    const qr = parseQrV3(text);
    return qr.channel === "enrol" ? qr : null;
  } catch {
    return null;
  }
}

/** The join link this page was opened at (`/join#v=3…`), or null. */
export function joinLinkFromLocation(loc = typeof window !== "undefined" ? window.location : null) {
  if (!loc || !JOIN_PATH.test(loc.pathname ?? "")) return null;
  const hash = (loc.hash ?? "").replace(/^#/, "");
  return hash && parseJoinLink(hash) ? hash : null;
}

/**
 * Runs S's side. `onSas(code)` shows the code and resolves true when the person confirmed it matches the other
 * screen (false ends the session for both). `onStep(name)` reports progress ("waiting", "code", "approval").
 * Resolves the enrolment in the shape lib/browserSession.js saveEnrolment keeps.
 */
export async function joinWithQr({ link, label, requested = BROWSER_REQUESTED, onSas, onStep = () => {}, now = Date.now, relay = openQrRelayV3, credential, keys }) {
  const qr = parseJoinLink(link);
  if (!qr) throw new QrPipeError("bad-encoding");
  const receiptKeyList = keys ?? (await receiptKeys());
  const scanner = new QrScanner(qr, { now: now() });
  const cred = credential ?? (await generateBrowserCredential());
  const req = [...new Set(requested)].sort();
  const pipe = await relay(qr.sid, "scanner");
  let ch = null;
  try {
    onStep("waiting");
    const { encap, keys } = scanner.accept(await pipe.next(), now());
    pipe.send(encap);
    ch = new QrSecureChannel(keys, "scanner", { now });
    onStep("code");
    if (!(await onSas(ch.sas))) throw new QrPipeError("session-closed");
    ch.confirmSas();
    const transcript = hex(ch.transcript);
    pipe.send(ch.seal({ t: "enrol-request", record: cred.record, requested: req, label }));
    const challenge = ch.open(await pipe.next());
    onStep("approval");
    let secrets = await openBrowserCredential(cred.stored);
    try {
      pipe.send(ch.seal(await enrolProve(secrets, { record: cred.record, credId: cred.credId, recordHash: cred.recordHash }, challenge, transcript)));
    } finally {
      wipeSecrets(secrets);
    }
    const message = ch.open(await pipe.next());
    secrets = await openBrowserCredential(cred.stored);
    try {
      let receipt = null;
      const accepted = acceptEnrolResult({
        message, now: now(), credId: cred.credId, recordHash: cred.recordHash, requested: req, channel: transcript,
        kemBackupSeed: secrets.kemBackupSeed, verifyReceipt: enrolReceiptVerifier(message, now(), (r) => (receipt = r), receiptKeyList),
      });
      ch.close();
      pipe.close();
      return {
        stored: cred.stored, credId: cred.credId, accountId: accepted.state.body.accountId, state: accepted.state, permissions: accepted.permissions,
        secrets: accepted.secrets, enrolSecrets: accepted.stored, result: message, receipt,
      };
    } finally {
      wipeSecrets(secrets);
    }
  } catch (e) {
    ch?.close();
    pipe.abort();
    throw e instanceof QrPipeError || e instanceof EnrolError ? e : Object.assign(new QrPipeError(e?.code ?? "session-closed"), { cause: e });
  }
}
