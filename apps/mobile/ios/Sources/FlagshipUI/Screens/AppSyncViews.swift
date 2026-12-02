import SwiftUI
import UIKit
import FlagshipAPI
import FlagshipCore

/// "Keep running if a server goes down" on an app's page
/// (docs/app-sync-and-failover.md §3, §7).
struct AppSyncSection: View {
    @Environment(\.colorScheme) private var scheme
    let controller: AppSyncController

    var body: some View {
        let c = FSColors.scheme(scheme)
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(AppSyncCopy.title)
            if controller.showsRequest { request(c: c) }
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s3) {
                    Text(AppSyncCopy.note).font(FS.font.bodySm()).foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(controller.planLine).font(FS.font.caption()).foregroundColor(c.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("app-sync-plan")
                    if !controller.canChange {
                        Text(AppSyncCopy.adminOnly).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .accessibilityIdentifier("app-sync-admin-only")
                    }
                    if !controller.loaded {
                        HStack(spacing: FS.space.s2) {
                            ProgressView()
                            Text(AppSyncCopy.checking).font(FS.font.caption()).foregroundColor(c.textMuted)
                        }
                    } else {
                        body(c: c)
                    }
                    if let m = controller.message {
                        Text(m).font(FS.font.bodySm()).foregroundColor(c.success)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("app-sync-message")
                    }
                    ForEach(controller.errors, id: \.self) { e in
                        Text(e).font(FS.font.bodySm()).foregroundColor(c.danger)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("app-sync-error")
                    }
                }
            }
        }
        .accessibilityIdentifier("app-sync-section")
    }

    private func request(c: FSColors) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                Text(AppSyncCopy.requestTitle).font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.text)
                    .fixedSize(horizontal: false, vertical: true)
                Text(AppSyncCopy.requestNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                if controller.canChange && controller.enoughServers {
                    FSSecondaryButton(AppSyncCopy.requestGo) { controller.startFromRequest() }
                        .accessibilityIdentifier("app-sync-request-go")
                }
            }
        }
        .accessibilityIdentifier("app-sync-request")
    }

    @ViewBuilder
    private func body(c: FSColors) -> some View {
        Toggle(isOn: Binding(get: { controller.draft.on }, set: { controller.setOn($0) })) {
            Text(AppSyncCopy.switchLabel).font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.text)
        }
        .disabled(!controller.switchEnabled)
        .accessibilityIdentifier("app-sync-switch")
        if !controller.enoughServers && !controller.currentOrder.enabled {
            Text(AppSyncCopy.needsTwo).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("app-sync-needs-two")
        }
        if controller.draft.on {
            VStack(spacing: FS.space.s2) {
                ForEach(controller.rows) { row in serverRow(row, c: c) }
            }
            if controller.draft.servers.count >= 2 {
                HStack {
                    Text(AppSyncCopy.mainServer).font(FS.font.bodySm()).foregroundColor(c.text)
                    Spacer()
                    Picker(AppSyncCopy.mainServer, selection: Binding(
                        get: { controller.draft.primary },
                        set: { controller.setPrimary($0) })) {
                        ForEach(controller.draft.servers, id: \.self) { f in
                            Text(controller.row(f)?.name ?? f).tag(f)
                        }
                    }
                    .pickerStyle(.menu)
                    .disabled(!controller.canChange || controller.busy)
                    .accessibilityIdentifier("app-sync-primary")
                }
            }
            Text(AppSyncCopy.mirrorNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let label = controller.applyLabel, let next = controller.pendingOrder {
            if next.enabled {
                FSPrimaryButton(label, enabled: !controller.busy, block: true) { Task { await controller.apply() } }
                    .accessibilityIdentifier("app-sync-apply")
            } else {
                FSDangerButton(label, block: true) { Task { await controller.apply() } }
                    .disabled(controller.busy)
                    .accessibilityIdentifier("app-sync-apply")
            }
        }
    }

    private func serverRow(_ row: AppSyncController.Row, c: FSColors) -> some View {
        let ticked = controller.draft.servers.contains(row.fqdn)
        return HStack(alignment: .top, spacing: FS.space.s3) {
            Button { controller.toggle(row.fqdn) } label: {
                Image(systemName: ticked ? "checkmark.square.fill" : "square")
                    .font(FS.font.scaled(20))
                    .foregroundColor(ticked ? c.primary : c.textMuted)
            }
            .buttonStyle(.plain)
            .disabled(!controller.canToggle(row.fqdn))
            .accessibilityLabel(ticked ? String(localized: "Live copy on \(row.name)") : String(localized: "No live copy on \(row.name)"))
            .accessibilityIdentifier("app-sync-server-\(row.fqdn)")
            VStack(alignment: .leading, spacing: 2) {
                Text(row.name).font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.text)
                if let problem = controller.lastProblem(for: row.fqdn) {
                    Text(problem).font(FS.font.caption()).foregroundColor(c.danger)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            if let pill = controller.roleLabel(for: row.fqdn) {
                FSPill(pill.label, kind: Self.kind(pill.tone))
                    .accessibilityIdentifier("app-sync-role-\(row.fqdn)")
            }
        }
    }

    static func kind(_ t: AppSyncController.Tone) -> FSPillKind {
        switch t {
        case .plain: return .idle
        case .ok: return .online
        case .busy: return .provisioning
        case .warn: return .renewing
        }
    }
}

/// The custom-domain wizard's records, the Cloudflare panel and the registrar links.
struct CustomDomainWizardPanel: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.openURL) private var openURL
    @Bindable var wizard: CustomDomainWizard
    /// Add is held back while the custom-domain change cools down.
    let cooling: Bool
    let onUse: (String) -> Void

    var body: some View {
        let c = FSColors.scheme(scheme)
        VStack(alignment: .leading, spacing: FS.space.s3) {
            HStack(alignment: .center, spacing: FS.space.s2) {
                TextField(CustomDomainCopy.placeholder, text: $wizard.input)
                    .font(FS.font.body())
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    .submitLabel(.go)
                    .onSubmit { Task { await wizard.showRecords() } }
                    .fsInputBox()
                    .accessibilityIdentifier("custom-domain-input")
                FSSecondaryButton(CustomDomainCopy.showRecords) { Task { await wizard.showRecords() } }
                    .accessibilityIdentifier("custom-domain-plan")
            }
            if let p = wizard.problem {
                Text(p).font(FS.font.bodySm()).foregroundColor(c.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("custom-domain-problem")
            }
            if let plan = wizard.plan {
                apexChoice(c: c)
                records(plan, c: c)
                cloudflarePanel(c: c)
                FSPrimaryButton(CustomDomainCopy.use(plan.www), enabled: !cooling, block: true) { onUse(plan.www) }
                    .accessibilityIdentifier("custom-domain-use")
            }
            Text(CustomDomainCopy.footer).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            buyDomain(c: c)
        }
        .onDisappear { wizard.forgetToken() }
    }

    private func apexChoice(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            Text(CustomDomainCopy.apexTitle).font(FS.font.scaled(13, weight: .medium)).foregroundColor(c.text)
            Picker(CustomDomainCopy.apexTitle, selection: Binding(get: { wizard.apexMode }, set: { wizard.setApexMode($0) })) {
                Text(CustomDomainCopy.apexRelay).tag(DnsApexMode.relay)
                Text(CustomDomainCopy.apexForward).tag(DnsApexMode.forward)
            }
            .pickerStyle(.menu)
            .disabled(!wizard.relayAvailable)
            .accessibilityIdentifier("custom-domain-apex")
        }
    }

    private func records(_ plan: DnsPlan, c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            Text(CustomDomainCopy.addRecords).font(FS.font.scaled(13, weight: .medium)).foregroundColor(c.text)
            ForEach(plan.records, id: \.self) { r in
                HStack(alignment: .firstTextBaseline, spacing: FS.space.s2) {
                    Text(verbatim: r.type).font(FS.font.mono()).foregroundColor(c.textMuted).frame(minWidth: 48, alignment: .leading)
                    Text(verbatim: DnsSetup.relativeName(r.name, domain: plan.domain)).font(FS.font.mono()).foregroundColor(c.text)
                    Text(verbatim: r.content).font(FS.font.mono()).foregroundColor(c.text)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button {
                        UIPasteboard.general.string = r.content
                    } label: {
                        Image(systemName: "doc.on.doc").foregroundColor(c.textMuted)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(String(localized: "Copy \(r.content)"))
                }
                .accessibilityIdentifier("custom-domain-record-\(r.type)")
            }
            Text(CustomDomainCopy.atMeans(plan.domain)).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Text(plan.apexMode == .forward ? CustomDomainCopy.apexForwardLine(plan.domain, plan.www)
                                           : CustomDomainCopy.apexRelayLine(plan.domain, plan.www))
                .font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Text(CustomDomainCopy.caaLine(plan.domain)).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            FSGhostButton(CustomDomainCopy.copyAll) { UIPasteboard.general.string = DnsSetup.recordsText(plan) }
                .accessibilityIdentifier("custom-domain-copy-all")
        }
    }

    private func cloudflarePanel(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            Text(CustomDomainCopy.cloudflareNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Button(CustomDomainCopy.createToken) {
                if let u = URL(string: CloudflareDns.tokensUrl) { openURL(u) }
            }
            .font(FS.font.caption())
            SecureField(CustomDomainCopy.tokenPlaceholder, text: $wizard.cloudflareToken)
                .textContentType(.none)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .privacySensitive()
                .fsInputBox()
                .accessibilityIdentifier("custom-domain-cf-token")
            FSSecondaryButton(CustomDomainCopy.preview, block: true) { Task { await wizard.previewCloudflare() } }
                .disabled(!wizard.canPreview)
                .accessibilityIdentifier("custom-domain-cf-preview")
            cloudflareResult(c: c)
        }
    }

    @ViewBuilder
    private func cloudflareResult(c: FSColors) -> some View {
        switch wizard.cloudflare {
        case .idle:
            EmptyView()
        case .asking, .applying:
            HStack(spacing: FS.space.s2) {
                ProgressView()
                Text(CustomDomainCopy.asking).font(FS.font.caption()).foregroundColor(c.textMuted)
            }
        case .preview(_, let diff):
            if diff.isEmpty {
                Text(CustomDomainCopy.nothingToDo).font(FS.font.bodySm()).foregroundColor(c.text)
                    .accessibilityIdentifier("custom-domain-cf-nothing")
            } else {
                VStack(alignment: .leading, spacing: FS.space.s1) {
                    ForEach(diff.create, id: \.self) { r in
                        Text(CustomDomainCopy.willAdd(r)).font(FS.font.bodySm()).foregroundColor(c.text)
                            .accessibilityIdentifier("custom-domain-cf-create")
                    }
                    ForEach(diff.update, id: \.to) { u in
                        Text(CustomDomainCopy.willChange(u.to)).font(FS.font.bodySm()).foregroundColor(c.text)
                            .accessibilityIdentifier("custom-domain-cf-update")
                    }
                    ForEach(diff.conflict, id: \.record) { k in
                        Text(CustomDomainCopy.fixFirst(k.record)).font(FS.font.bodySm()).foregroundColor(c.danger)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("custom-domain-cf-conflict")
                    }
                }
                if diff.conflict.isEmpty {
                    FSPrimaryButton(CustomDomainCopy.apply, block: true) { Task { await wizard.applyCloudflare() } }
                        .accessibilityIdentifier("custom-domain-cf-apply")
                }
            }
        case .done:
            Text(CustomDomainCopy.done).font(FS.font.bodySm()).foregroundColor(c.success)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("custom-domain-cf-done")
        case .failed(let m):
            Text(m).font(FS.font.bodySm()).foregroundColor(c.danger)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("custom-domain-cf-error")
        }
    }

    private func buyDomain(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s1) {
            Text(CustomDomainCopy.buyTitle).font(FS.font.scaled(13, weight: .medium)).foregroundColor(c.text)
            Text(CustomDomainCopy.buyNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 96), alignment: .leading)], alignment: .leading, spacing: FS.space.s2) {
                ForEach(Registrar.all) { r in
                    Link(destination: r.url) { Text(verbatim: r.name).font(FS.font.caption()) }
                }
            }
        }
        .accessibilityIdentifier("custom-domain-buy")
    }
}
