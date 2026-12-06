/**
 * The admin's screens for app chat (SECURITY-HARDENING-PLAN.md 17.6, 18.8). Read only: the owner's answers and the
 * withdrawal of an Always allow are `app.chat-approval` commands (`approvalCommands.ts`, Q01 P30b).
 *
 *   GET  /api/screens/chat/requests          -> { requests: [...], always: [{receiverApp, claimedSender}] }
 *
 * The wording the clients show is "a remote machine claiming to run <author>/<app>": the sender is a claim, never
 * an identity.
 */
import type { HttpRequest, HttpResponse } from "../runtime.js";
import type { ChatHarness } from "./harness.js";

const J = { "content-type": "application/json" } as const;
export const CHAT_REQUESTS_PATH = "/api/screens/chat/requests";

export function isChatApprovalPath(path: string): boolean {
  return path === CHAT_REQUESTS_PATH;
}

export interface ChatApprovalsOptions {
  harness: ChatHarness;
}

const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });

export function buildChatApprovalsHttp(o: ChatApprovalsOptions) {
  return async function handle(path: string, method: string, _req: HttpRequest): Promise<HttpResponse | null> {
    if (path !== CHAT_REQUESTS_PATH) return null;
    if (method !== "GET") return json(405, { error: "method not allowed" });
    return json(200, { requests: o.harness.pendingList(), always: o.harness.alwaysList() });
  };
}
