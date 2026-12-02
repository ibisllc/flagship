#if DEBUG
import Foundation
import FlagshipAPI
import FlagshipCore

extension GymSweepSeams {
    /// 0.5 screens (docs/runbooks/0.5-plan.md step E). The box's own sentences arrive as launch arguments, so the
    /// app sources carry no copy of them (percent-encoded: launch arguments lose quotes and spaces):
    ///
    /// - `-smoke-app-sync off|master|plan|shared-db|app` (`-smoke-app-sync-blocked <box sentence>`): Plants' live
    ///   sync as each server reports it. `master`: Home is the master and every other server keeps a live copy.
    /// - `-smoke-plan-tier free|hobby|maker|business`: the account's plan, as `.com` answers it.
    /// - `-smoke-domain-connect <provider>`: `.com` has a Domain Connect link for the ordered domain.
    /// - `-smoke-boot-relay-down`: the pending start-up request (`-smoke-approval-pending`) came without the
    ///   private relay; `-smoke-boot-relay-down-detail <box sentence>` adds the box's Activity entry.
    static func release05(_ args: [String], _ app: AppState, _ mocks: GymMocks) {
        if let tier = value(args, "-smoke-plan-tier") { mocks.server?.accountTierAnswer = tier }
        if let provider = value(args, "-smoke-domain-connect"),
           let url = URL(string: "https://domainconnect.example/v2/domainTemplates/providers/flagshipserver.com/services/app/apply") {
            mocks.server?.domainConnectAnswer = DomainConnectLink(provider: provider, applyUrl: url)
        }
        if let state = value(args, "-smoke-app-sync") { appSync05(state, blocked: value(args, "-smoke-app-sync-blocked")?.removingPercentEncoding, app, mocks) }
        if args.contains("-smoke-boot-relay-down") { bootRelayDown05(detail: value(args, "-smoke-boot-relay-down-detail")?.removingPercentEncoding, mocks) }
    }

    private static func appSync05(_ state: String, blocked: String?, _ app: AppState, _ mocks: GymMocks) {
        let sid = "bright-maple--plants"
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let pods = app.pods
        guard let home = pods.first(where: { $0.status == .online }) ?? pods.first else { return }
        let others = pods.map(\.fqdn).filter { $0 != home.fqdn }
        for fqdn in others {
            guard let label = fqdn.lowercased().split(separator: ".").first.map(String.init), podClients[label] == nil else { continue }
            let box = MockScreensClient()
            box.podContext = label
            box.simulatedLatency = mocks.screens.simulatedLatency
            podClients[label] = box
        }
        func boxes() -> [(String, MockScreensClient)] {
            [(home.fqdn, mocks.screens)] + others.compactMap { f in
                f.lowercased().split(separator: ".").first.flatMap { podClients[String($0)] }.map { (f, $0) }
            }
        }
        let all = pods.map(\.fqdn)
        for (fqdn, box) in boxes() {
            let isHome = fqdn == home.fqdn
            let members = all.filter { $0 != fqdn }
            switch state {
            case "master", "app":
                box.mockAppSync[sid] = AppSyncView(
                    serviceId: sid, on: true, source: state == "app" ? .app : .owner, orderIssuedAt: state == "app" ? 0 : now - 3_600_000,
                    members: members, role: isHome ? .primary : .standby, term: 2, primary: home.fqdn, cloned: true,
                    changedAt: now - 3_000_000)
            case "plan", "shared-db":
                box.mockAppSync[sid] = AppSyncView(
                    serviceId: sid, on: false, source: .owner, blocked: blocked, orderIssuedAt: now - 600_000, members: members,
                    role: .off, lastError: nil, changedAt: now - 600_000)
            default:
                box.mockAppSync[sid] = nil
            }
        }
    }

    private static func bootRelayDown05(detail: String?, _ mocks: GymMocks) {
        mocks.mailbox.pending = mocks.mailbox.pending.map { r in
            let info = r.deviceInfo
            return PendingSecretRequest(
                serverDomain: r.serverDomain, requestNonceHex: r.requestNonceHex, stkPub: r.stkPub, purpose: r.purpose,
                issuedAt: r.issuedAt, requestSignature: r.requestSignature,
                deviceInfo: DeviceInfoHint(ip: info?.ip, region: info?.region, os: info?.os, hostname: info?.hostname,
                                           enrollmentProof: info?.enrollmentProof, privateRelay: "unavailable"),
                postedAt: r.postedAt, expiresAt: r.expiresAt, pqJSON: r.pqJSON)
        }
        if let detail {
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            mocks.screens.mockBoxActivity.insert(
                BoxActivityEntry(seq: 99, ts: now - 30_000, action: "server.boot.private-relay-down", kind: "server.boot.private-relay-down",
                                 detail: detail, ok: false), at: 0)
        }
    }
}
#endif
