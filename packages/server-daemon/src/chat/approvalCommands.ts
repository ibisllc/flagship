/**
 * The owner's answer to an app-chat request as `app.chat-approval` (Q01 P30b, pq-suites §29.5): the box command gate
 * has already verified the credential, its `order:apps` permission, the head receipt (allow, always) and the window.
 * `ref` is the receiving app (or, for an outgoing start, the sending app); `sender` is the SHA-256 (hex) of the held
 * request's id, or, for `revoke`, of `<author>/<slug>` of the claimed sending app (64 zeros = every sender).
 */
import { createHash } from "node:crypto";
import { parseServiceId, type Command } from "@flagship/protocol";
import { CommandEffectError, type CommandExecution } from "../commandRoute.js";
import type { ChatHarness } from "./harness.js";

const sha256Hex = (s: string) => createHash("sha256").update(s).digest("hex");
export const ALL_SENDERS = "0".repeat(64);

/** What a client signs as `sender` for a held request. */
export const chatRequestDigest = (requestId: string): string => sha256Hex(requestId);
/** What a client signs as `sender` to end one claimed sender's Always allow. */
export const chatSenderDigest = (author: string, slug: string): string => sha256Hex(`${author}/${slug}`);

export function chatApprovalExecutor(o: { harness: () => ChatHarness | undefined }) {
  return async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; sender: string; decision: "allow" | "always" | "deny" | "revoke" };
    const harness = o.harness();
    if (!harness) throw new CommandEffectError("chat-not-ready", "app chat is not running on this server");
    const app = parseServiceId(p.ref);
    if (!app) throw new CommandEffectError("bad-ref", "that is not an app reference");
    const me = { author: app.creator, slug: app.slug };
    if (p.decision === "revoke") {
      let sender: { author: string; slug: string } | undefined;
      if (p.sender !== ALL_SENDERS) {
        const m = harness.alwaysList().find((a) => a.receiverApp.author === me.author && a.receiverApp.slug === me.slug && chatSenderDigest(a.claimedSender.author, a.claimedSender.slug) === p.sender);
        if (!m) return { outcome: { ended: 0 } };
        sender = { author: m.claimedSender.author, slug: m.claimedSender.slug };
      }
      return { outcome: { ended: await harness.revokeAlwaysAllow(me, sender) } };
    }
    const req = harness.pendingList().find(
      (r) => chatRequestDigest(r.requestId) === p.sender &&
        (r.kind === "incoming" ? r.receiverApp.author === me.author && r.receiverApp.slug === me.slug : r.claimedSender.author === me.author && r.claimedSender.slug === me.slug),
    );
    if (!req) throw new CommandEffectError("request-gone", "that request is no longer waiting");
    if (p.decision === "always" && req.kind !== "incoming") throw new CommandEffectError("bad-decision", "always allow applies to incoming requests only");
    const found = req.kind === "incoming"
      ? await harness.answerIncoming(req.requestId, p.decision)
      : await harness.approveOutgoing(req.requestId, p.decision === "deny" ? "deny" : "allow");
    if (!found) throw new CommandEffectError("request-gone", "that request is no longer waiting");
    return { outcome: { kind: req.kind, decision: p.decision } };
  };
}
