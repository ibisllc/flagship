// The org trust checks of 0.5, end to end against a `.com` (docs/enterprise-accounts.md §7 "Invitations", "Delayed
// changes", "Servers"): a throwaway org with fresh keys, then
//   - an invitation whose link key is the only way in: the offer read and the accept need the invite key the link
//     key derives (orgId + seatId alone read and claim nothing, and answer exactly as "no invitation"); an admin
//     withdraws it, the link stops working, the seat id is never invited again;
//   - a founder-removal notice `.com` observes on its own clock: one open at a time, refused before its wait,
//     vetoed by one other admin inside the window, after which another notice may open;
//   - server codes bound to an enrolment key: a registration without the enrolment signature, or signed by another
//     enrolment key, registers nothing; a code naming the phone's delegated key as its enrolment key is refused.
// Orgs are never deleted; every run makes a new one with a random name. No box, no UpCloud.
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ORG_GENESIS_PREV,
  canonicalOrgAuthority,
  canonicalOrgDelayedChange,
  canonicalOrgInviteWithdraw,
  canonicalOrgSeatAccept,
  canonicalOrgSeatInvite,
  canonicalOrgServerCode,
  canonicalOrgServerRegister,
  canonicalOrgVeto,
  deriveOrgInviteKeys,
  hybridSign,
  newOrgServerEnrolmentKey,
  orgAuthorityHash,
  orgFounderRemovalOf,
  orgInviteAcceptSignature,
  orgInviteReadSignature,
  orgSeatReadSubject,
  orgSeatRolesHash,
  orgServerCodeSha256,
  orgSha256Hex,
  signOrgApproval,
  signOrgReadTokenRequest,
  signOrgServerEnrolment,
  signOrgServerRegister,
  signServerRevokeBySelf,
  type OrgAuthorityRecord,
} from "@flagship/protocol";
import { orgKey, type OrgKey } from "./orgReadFlow.js";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const rand = (n: number): string => randomBytes(n).toString("hex");
const MIN = 60_000;
const DAY = 24 * 60 * MIN;

export interface OrgTrustFlowOptions {
  /** `https://<control apex>` */
  control: string;
  servicesApex: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  namePrefix?: string;
}

type Json = { status: number; body: any };

export function orgTrustFlow(o: OrgTrustFlowOptions) {
  const f = o.fetchImpl ?? ((...a) => fetch(...a));
  const now = o.now ?? Date.now;
  const base = o.control.replace(/\/+$/, "");
  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Json> => {
    const r = await f(`${base}${path}`, {
      method,
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(30_000),
    });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: r.status, body: parsed };
  };
  const want = (r: Json, status: number, what: string, code?: string) => {
    if (r.status !== status || (code !== undefined && r.body?.code !== code)) {
      throw new Error(`${what}: HTTP ${r.status} ${r.body?.code ?? ""}, expected ${status}${code ? ` ${code}` : ""}: ${JSON.stringify(r.body).slice(0, 240)}`);
    }
    return r;
  };

  const t0 = now();
  const orgId = rand(16);
  const name = `${o.namePrefix ?? "gymtrust"}${rand(4)}`;
  const [A, B, C, D] = [0, 1, 2, 3].map(() => orgKey(orgId, t0 - 10 * MIN)) as [OrgKey, OrgKey, OrgKey, OrgKey];
  let genesis: OrgAuthorityRecord | null = null;
  const orgPath = (sub: string) => `/api/orgs/${orgId}/${sub}`;
  const approve = (k: OrgKey, order: Uint8Array, at = now()) =>
    signOrgApproval({ orgId, oarVersion: 0, order, seatId: k.seatId, adminKeyId: k.keyId, issuedAt: at, notAfter: at + DAY }, k.secret);
  const adminAuth = async (k: OrgKey = A): Promise<Record<string, string>> => {
    const request = { orgId, subject: orgSeatReadSubject(k.seatId), pubHex: k.ed25519PubHex, issuedAt: now(), nonceHex: rand(16) };
    const r = want(await call("POST", orgPath("read-token"), { request, signature: signOrgReadTokenRequest(request, (m) => ed25519.sign(m, k.edSeed)) }), 200, "an admin's seat token");
    return { authorization: `Bearer ${r.body.token}` };
  };

  // The invitation: a fresh link key (what the link carries), and a squatter's key (someone who knows only the ids).
  const link = deriveOrgInviteKeys(new Uint8Array(randomBytes(32)));
  const squat = deriveOrgInviteKeys(new Uint8Array(randomBytes(32)));
  const member = orgKey(orgId, t0 - 10 * MIN, "org-seat-member");
  const roles = [{ role: "member" }];
  const sealedLabelHex = rand(40);
  let invite: Record<string, unknown> | null = null;
  const readProof = (secret: Uint8Array, seat: string, at = now()) => ({ "x-flagship-issued-at": String(at), "x-flagship-signature": orgInviteReadSignature(secret, orgId, seat, at) });

  // The notices.
  let noticeSha = "";
  let noticeEntry: unknown = null;

  return {
    orgId,
    name,

    /** A fresh org: genesis with three admins and a board seat, founder A, approved by all four. */
    async createOrg(): Promise<string> {
      const at = now();
      const record = {
        orgId,
        version: 0,
        prevHash: ORG_GENESIS_PREV,
        admins: [
          { seatId: A.seatId, kind: "admin", binding: A.binding },
          { seatId: B.seatId, kind: "admin", binding: B.binding },
          { seatId: C.seatId, kind: "admin", binding: C.binding },
          { seatId: D.seatId, kind: "board", binding: D.binding },
        ],
        bylaws: { overturnSeats: [B.seatId, C.seatId, D.seatId], overturnK: 2, vetoK: 1 },
        founderSeatId: A.seatId,
        kGov: 2,
        kGrant: 1,
        kDestroy: 2,
        kSite: 3,
        issuedAt: at - 5 * MIN,
      } as unknown as OrgAuthorityRecord;
      genesis = record;
      const order = canonicalOrgAuthority(record);
      const entry = { record, via: "genesis", approvals: [A, B, C, D].map((k) => approve(k, order, at - 4 * MIN)) };
      const r = want(await call("POST", "/api/orgs", { name, entry }), 200, "create the org");
      if (r.body?.orgId !== orgId || r.body?.genesisHash !== orgAuthorityHash(record)) throw new Error(`.com answered another org: ${JSON.stringify(r.body).slice(0, 200)}`);
      return `org ${name} (${orgId.slice(0, 8)})`;
    },

    /** The offer read needs a fresh proof by the invite key; anything else answers exactly as an unknown seat. */
    async inviteRead(): Promise<string> {
      const at = now();
      invite = { orgId, seatId: member.seatId, labelSha256: orgSha256Hex(Buffer.from(sealedLabelHex, "hex")), rolesHash: orgSeatRolesHash(roles as never), oarVersion: 0, issuedAt: at, expiresAt: at + DAY, inviteKeyPub: link.inviteKeyPub };
      want(
        await call("POST", orgPath("invites"), { invite, roles, approvals: [approve(B, canonicalOrgSeatInvite(invite as never), at)], sealedLabelHex, offerHex: "0102" }),
        200,
        "an admin invites a seat (the link key's invite key on it)",
      );
      const path = orgPath(`invites/${member.seatId}`);
      const unknownSeat = rand(16);
      const unknown = await call("GET", orgPath(`invites/${unknownSeat}`), undefined, readProof(link.hybridSecret, unknownSeat));
      if (unknown.status !== 404) throw new Error(`an unknown seat's offer: HTTP ${unknown.status}`);
      const tries: [string, Record<string, string>][] = [
        ["no proof", {}],
        ["a squatter's key", readProof(squat.hybridSecret, member.seatId)],
        ["the link's key over another seat", readProof(link.hybridSecret, unknownSeat)],
        ["a stale proof (6 min old)", readProof(link.hybridSecret, member.seatId, now() - 6 * MIN)],
      ];
      for (const [what, h] of tries) {
        const r = await call("GET", path, undefined, h);
        if (r.status !== unknown.status || JSON.stringify(r.body) !== JSON.stringify(unknown.body)) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 120)}, not the unknown-seat answer`);
      }
      const okRead = want(await call("GET", path, undefined, readProof(link.hybridSecret, member.seatId)), 200, "the offer with the link's proof");
      if (okRead.body?.offerHex !== "0102" || okRead.body?.accepted !== false) throw new Error(`the offer: ${JSON.stringify(okRead.body).slice(0, 160)}`);
      return `${tries.length} reads without the link answer as an unknown seat (404); the link's proof reads the offer`;
    },

    /** The accept needs the invite key's signature too: a squatter with only the ids claims nothing. */
    async inviteAccept(): Promise<string> {
      if (!invite) throw new Error("no invitation (the read step did not run)");
      const accept = { orgId, seatId: member.seatId, inviteSha256: orgSha256Hex(canonicalOrgSeatInvite(invite as never)), memberKeyId: member.keyId, adminKeyId: "", issuedAt: now() };
      const signature = hex(hybridSign(member.secret, "flagship/org-seat-accept/v1", canonicalOrgSeatAccept(accept as never)));
      const path = orgPath(`invites/${member.seatId}/accept`);
      const base0 = { accept, memberBinding: member.binding, adminBinding: null, signature };
      want(await call("POST", path, base0), 404, "an accept without the invite key's signature");
      want(await call("POST", path, { ...base0, inviteSignature: orgInviteAcceptSignature(squat.hybridSecret, accept as never) }), 404, "an accept signed by a squatter's key");
      const before = want(await call("GET", orgPath("seats"), undefined, await adminAuth()), 200, "the seats");
      if ((before.body?.accepts ?? []).length !== 0) throw new Error("a refused accept was stored");
      want(await call("POST", path, { ...base0, inviteSignature: orgInviteAcceptSignature(link.hybridSecret, accept as never) }), 200, "the accept with the link's signature");
      const seats = want(await call("GET", orgPath("seats"), undefined, await adminAuth()), 200, "the seats");
      if ((seats.body?.accepts ?? []).length !== 1) throw new Error(`accepts: ${JSON.stringify(seats.body?.accepts).slice(0, 160)}`);
      return "no signature 404, a squatter's 404, nothing stored; the link's signature 200, one accept waiting for an admin";
    },

    /** An admin withdraws the invitation: the link stops working and the seat id is never invited again. */
    async inviteWithdraw(): Promise<string> {
      if (!invite) throw new Error("no invitation");
      const withdraw = { orgId, seatId: member.seatId, oarVersion: 0, issuedAt: now() };
      const r = want(await call("POST", orgPath(`invites/${member.seatId}/withdraw`), { withdraw, approvals: [approve(B, canonicalOrgInviteWithdraw(withdraw))] }), 200, "the withdraw");
      if (r.body?.withdrawn !== member.seatId) throw new Error(`withdraw answered ${JSON.stringify(r.body)}`);
      want(await call("GET", orgPath(`invites/${member.seatId}`), undefined, readProof(link.hybridSecret, member.seatId)), 404, "the offer after the withdraw");
      const seats = want(await call("GET", orgPath("seats"), undefined, await adminAuth()), 200, "the seats");
      if ((seats.body?.invites ?? []).length || (seats.body?.accepts ?? []).length) throw new Error("the withdrawn invitation is still listed");
      const again = await call("POST", orgPath("invites"), { invite, roles, approvals: [approve(B, canonicalOrgSeatInvite(invite as never))], sealedLabelHex, offerHex: "0102" });
      if (again.status !== 409) throw new Error(`inviting the withdrawn seat again: HTTP ${again.status}`);
      return "withdrawn; the link reads 404; inviting the seat again 409";
    },

    /** The founder opens a removal notice; `.com` stamps it, keeps it the only one open and refuses it early. */
    async founderNotice(): Promise<string> {
      if (!genesis) throw new Error("no org");
      const removal = (target: OrgKey, at: number) => {
        const record = orgFounderRemovalOf(genesis!, target.seatId, at + 7 * DAY);
        const body = { orgId, oarVersion: 0, kind: "founder-removal" as const, nextRecordSha256: orgAuthorityHash(record), effectiveAt: record.issuedAt, issuedAt: at };
        const order = canonicalOrgDelayedChange(body);
        const approvals = [approve(A, order, at)];
        return { sha: orgSha256Hex(order), open: { order: new TextDecoder().decode(order), payload: { record }, approvals }, entry: { record, via: "founder-removal", approvals: [], notice: { body, approvals } } };
      };
      const at = now();
      const n = removal(C, at);
      const opened = want(await call("POST", orgPath("ceremonies"), n.open), 200, "the founder opens a removal notice for admin C");
      if (typeof opened.body?.openedAt !== "number" || Math.abs(opened.body.openedAt - now()) > 5 * MIN) throw new Error(`openedAt ${opened.body?.openedAt} is not .com's clock`);
      noticeSha = n.sha;
      noticeEntry = n.entry;
      want(await call("POST", orgPath("ceremonies"), removal(B, now()).open), 409, "a second notice while one is open", "org-notice-open");
      const auth = want(await call("GET", orgPath("authority"), undefined, await adminAuth()), 200, "the authority read");
      if (auth.body?.noticeOpenedAt?.[n.sha] !== opened.body.openedAt) throw new Error(`the authority read does not serve the observed time: ${JSON.stringify(auth.body?.noticeOpenedAt)}`);
      // The removed record is dated at its effective time, so `.com` refuses it as from the future or as early.
      const early = await call("POST", orgPath("authority"), { entry: n.entry });
      if (early.status !== 403 || !["org-notice-early", "org-future"].includes(early.body?.code)) throw new Error(`the removal before its wait: HTTP ${early.status} ${JSON.stringify(early.body).slice(0, 160)}`);
      return `observed at ${new Date(opened.body.openedAt).toISOString()}; a second notice 409 org-notice-open; applying now 403 ${early.body.code}`;
    },

    /** One other admin vetoes inside the window; then the founder may open another notice. */
    async founderVeto(): Promise<string> {
      if (!noticeSha) throw new Error("no notice open");
      const unobserved = { orgId, noticeSha256: rand(32), issuedAt: now() };
      want(await call("POST", orgPath("vetoes"), { body: unobserved, approvals: [approve(B, canonicalOrgVeto(unobserved))] }), 403, "a veto of a notice .com never saw", "org-notice-unobserved");
      const veto = { orgId, noticeSha256: noticeSha, issuedAt: now() };
      const r = want(await call("POST", orgPath("vetoes"), { body: veto, approvals: [approve(B, canonicalOrgVeto(veto))] }), 200, "admin B vetoes the notice");
      if (r.body?.vetoed !== noticeSha) throw new Error(`veto answered ${JSON.stringify(r.body)}`);
      const applied = await call("POST", orgPath("authority"), { entry: noticeEntry });
      if (applied.status === 200) throw new Error("the vetoed removal applied");
      // The window is closed by the veto, so a new notice may open (one at a time, not one ever).
      const at = now();
      const record = orgFounderRemovalOf(genesis!, B.seatId, at + 7 * DAY);
      const body = { orgId, oarVersion: 0, kind: "founder-removal" as const, nextRecordSha256: orgAuthorityHash(record), effectiveAt: record.issuedAt, issuedAt: at };
      const order = canonicalOrgDelayedChange(body);
      want(await call("POST", orgPath("ceremonies"), { order: new TextDecoder().decode(order), payload: { record }, approvals: [approve(A, order, at)] }), 200, "a new notice after the veto");
      return `an unobserved notice's veto 403; B's veto 200; the vetoed removal refused (${applied.status} ${applied.body?.code ?? ""}); a new notice opens`;
    },

    /** Server codes bound to an enrolment key: only the box holding the recipe's enrolment key registers. */
    async enrolmentBound(): Promise<string> {
      const at = now();
      const stkSeed = new Uint8Array(randomBytes(32));
      const stkPub = ed25519.getPublicKey(stkSeed);
      const serverDomain = `home.${name}.${o.servicesApex}`;
      const delegated = newOrgServerEnrolmentKey();
      const sameAsDelegated = { orgId, genesisHash: orgAuthorityHash(genesis!), serial: `gymtrust-${rand(8)}`, serverName: "home", serverDomain, delegatedPubKeyHex: delegated.pubKeyHex, enrolmentPubKeyHex: delegated.pubKeyHex, issuedAt: at, expiresAt: at + 6 * 60 * MIN };
      // The protocol refuses to even encode such a code, so no approval can be signed: `.com` must refuse it unsigned.
      const bad = await call("POST", orgPath("servers/code"), { code: sameAsDelegated, approvals: [] });
      if (bad.status === 200) throw new Error("a code whose enrolment key is the phone's delegated key was issued");
      const enrolment = newOrgServerEnrolmentKey();
      const other = newOrgServerEnrolmentKey();
      const code = { ...sameAsDelegated, serial: `gymtrust-${rand(8)}`, delegatedPubKeyHex: rand(32), enrolmentPubKeyHex: enrolment.pubKeyHex };
      want(await call("POST", orgPath("servers/code"), { code, approvals: [approve(B, canonicalOrgServerCode(code as never), at)] }), 200, "an admin issues a server code with an enrolment key");
      const request = { orgId, serial: code.serial, serverDomain, codeSha256: orgServerCodeSha256(code as never), serverIdentityPubKeyHex: hex(stkPub), issuedAt: now(), nonceHex: rand(16) };
      const signature = signOrgServerRegister(request as never, stkSeed);
      const path = orgPath("servers/register");
      want(await call("POST", path, { request, signature }), 403, "a registration without the enrolment signature", "org-enrolment-signature");
      want(await call("POST", path, { request, signature, enrolmentSignature: hex(ed25519.sign(canonicalOrgServerRegister(request as never), Buffer.from(other.seedHex, "hex"))) }), 403, "a registration signed by another enrolment key", "org-enrolment-signature");
      want(await call("POST", path, { request, signature, enrolmentSignature: signOrgServerEnrolment(request as never, code as never, enrolment.seedHex) }), 200, "the registration with the recipe's enrolment key");
      // Clean-up: the stand-in box revokes itself, so the org holds no live server.
      const rv = { serverId: serverDomain, reason: "gym org-trust check", issuedAt: now() };
      want(await call("POST", `/api/server/by-domain/${encodeURIComponent(serverDomain)}/revoke`, { request: rv, signature: hex(signServerRevokeBySelf(rv, { publicKey: stkPub, privateKey: stkSeed })) }), 200, "the stand-in box's revoke-self");
      return `delegated-key code refused (${bad.status} ${bad.body?.code ?? ""}); no enrolment signature 403, another key 403, the recipe's key registers ${serverDomain}`;
    },
  };
}
