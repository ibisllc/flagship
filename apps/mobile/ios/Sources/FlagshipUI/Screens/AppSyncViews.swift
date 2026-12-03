import SwiftUI
import UIKit
import FlagshipAPI
import FlagshipCore

/// Live sync on an app's page: one switch (docs/app-sync-and-failover.md §2, §7).
struct AppSyncSection: View {
    @Environment(\.colorScheme) private var scheme
    let controller: AppSyncController

    var body: some View {
        let c = FSColors.scheme(scheme)
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(AppSyncCopy.title)
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s3) {
                    Toggle(isOn: Binding(get: { controller.isOn }, set: { v in Task { await controller.setOn(v) } })) {
                        Text(AppSyncCopy.switchLabel).font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.text)
                    }
                    .disabled(!controller.switchEnabled)
                    .accessibilityIdentifier("app-sync-switch")
                    Text(AppSyncCopy.rule).font(FS.font.bodySm()).foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                    if controller.turnedOnByApp {
                        Text(AppSyncCopy.fromDefinition).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .accessibilityIdentifier("app-sync-from-app")
                    }
                    if let why = controller.blocked {
                        Text(why).font(FS.font.bodySm()).foregroundColor(c.danger)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("app-sync-blocked")
                    }
                    if controller.showsPlanLine {
                        Text(controller.planLine).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("app-sync-plan")
                    }
                    if !controller.canChange {
                        Text(AppSyncCopy.adminOnly).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .accessibilityIdentifier("app-sync-admin-only")
                    } else if controller.loaded && !controller.enoughServers && !controller.isOn {
                        Text(AppSyncCopy.needsTwo).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("app-sync-needs-two")
                    }
                    if !controller.loaded {
                        HStack(spacing: FS.space.s2) {
                            ProgressView()
                            Text(AppSyncCopy.checking).font(FS.font.caption()).foregroundColor(c.textMuted)
                        }
                    } else {
                        VStack(spacing: FS.space.s2) {
                            ForEach(controller.rows) { row in serverRow(row, c: c) }
                        }
                    }
                    if controller.isOn {
                        Text(AppSyncCopy.mirrorNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if controller.busy {
                        HStack(spacing: FS.space.s2) {
                            ProgressView()
                            Text(AppSyncCopy.sending).font(FS.font.caption()).foregroundColor(c.textMuted)
                        }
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
        // `.contain`: the section's identifier must not swallow its children's (app-sync-switch, app-sync-plan …).
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("app-sync-section")
    }

    private func serverRow(_ row: AppSyncController.Row, c: FSColors) -> some View {
        HStack(alignment: .top, spacing: FS.space.s3) {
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
        .accessibilityIdentifier("app-sync-server-\(row.fqdn)")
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

/// The custom-domain wizard's records, the DNS host's one-click setup and the registrar links.
struct CustomDomainWizardPanel: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.openURL) private var openURL
    @Bindable var wizard: CustomDomainWizard
    /// Add is held back while the custom-domain change cools down.
    let cooling: Bool
    /// The domain the app's order already names (sent and recorded): shown as saved, not as a dimmed button.
    var savedDomain: String? = nil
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
                if savedDomain?.lowercased() == plan.www.lowercased() {
                    // The order for this domain was sent: say so, instead of a primary button dimmed by the cooldown.
                    HStack(alignment: .firstTextBaseline, spacing: FS.space.s2) {
                        Image(systemName: "checkmark.circle.fill").foregroundColor(c.success)
                            .accessibilityHidden(true)
                        Text(CustomDomainCopy.saved).font(FS.font.bodySm()).foregroundColor(c.text)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("custom-domain-saved")
                } else {
                    FSPrimaryButton(CustomDomainCopy.use, enabled: !cooling, block: true) { onUse(plan.www) }
                        .accessibilityIdentifier("custom-domain-use")
                }
                if let link = wizard.domainConnect {
                    FSSecondaryButton(CustomDomainCopy.setUpAt(link.provider), block: true) { openURL(link.applyUrl) }
                        .accessibilityIdentifier("custom-domain-domain-connect")
                }
            }
            Text(CustomDomainCopy.footer).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            buyDomain(c: c)
        }
    }

    private func apexChoice(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            Text(CustomDomainCopy.apexTitle).font(FS.font.scaled(13, weight: .medium)).foregroundColor(c.text)
            Picker(CustomDomainCopy.apexTitle, selection: Binding(get: { wizard.apexMode }, set: { wizard.setApexMode($0) })) {
                Text(CustomDomainCopy.apexRelay).tag(DnsApexMode.relay)
                Text(CustomDomainCopy.apexForward).tag(DnsApexMode.forward)
            }
            .pickerStyle(.menu)
            .tint(c.text)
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

    private func buyDomain(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s1) {
            Text(CustomDomainCopy.buyTitle).font(FS.font.scaled(13, weight: .medium)).foregroundColor(c.text)
            Text(CustomDomainCopy.buyNote).font(FS.font.caption()).foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 96), alignment: .leading)], alignment: .leading, spacing: FS.space.s2) {
                ForEach(Registrar.all) { r in
                    Link(destination: r.url) { Text(verbatim: r.name).font(FS.font.caption()) }
                        .tint(c.primary)
                }
            }
        }
        .accessibilityIdentifier("custom-domain-buy")
    }
}
