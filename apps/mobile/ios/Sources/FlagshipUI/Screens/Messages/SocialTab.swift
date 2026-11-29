import SwiftUI
import FlagshipAPI
import FlagshipCore

enum MessagesRoute: Hashable {
    case thread(conv: String)
    /// This device's calls: placed, answered, missed (docs/voici-calls.md "Calling from the app").
    case calls
    /// A conversation this account started on someone else's page.
    case visitor(username: String, pageId: String, title: String)
}

/// The Social tab (docs/social-tab.md, docs/social-tabs.md): the account's voi.ci page, drawn as visitors see it and
/// edited in place, and the conversations people started from it. Title row: "Your page", the Public switch, Page
/// options. Under it, Profile / Inbox / Requests, each with its red count. A round call button floats in the bottom
/// corner and opens Calls. Changes wait in one bar that shows only while something is unpublished.
public struct SocialTab: View {
    enum Section { case profile, inbox, requests }

    @Environment(AppState.self) private var app
    @Environment(DeepLinker.self) private var linker
    @Environment(\.voiciComClient) private var client
    @Environment(\.openURL) private var openURL
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var path: [MessagesRoute] = []
    /// On a wide screen (iPad), what the pane beside the list shows: the open conversation, or Calls.
    @State private var detail: MessagesRoute?
    @State private var section: Section = .profile
    /// How far the Profile has scrolled, and the profile box's height: past it, the compact header shows.
    @State private var profileOffset: CGFloat = 0
    @State private var profileBoxHeight: CGFloat = 320
    @State private var flow = PagePublicFlow()
    /// Set by the new account's "Turn on" before it opens the Profile: go public once there.
    @MainActor static var goPublicOnOpen = false
    @State private var draft = PageDraft()
    @State private var showOptions = false
    @State private var calling: VoiciOutgoingCall?
    private let store = MessagesStore.shared
    private let badges = SocialBadges.shared

    public init() {}

    /// A wide screen shows the list and the open conversation (or Calls) side by side.
    private var twoPane: Bool { sizeClass == .regular && store.hasAccount && !store.isSampleReadOnly }

    public var body: some View {
        Group {
            if twoPane {
                HStack(spacing: 0) {
                    listStack.frame(width: 400)
                    Divider().ignoresSafeArea()
                    detailStack
                }
            } else {
                listStack
            }
        }
        .fullScreenCover(item: $calling) { c in VoiciOutgoingCallScreen(call: c) { calling = nil } }
        .task(id: app.currentUser) { configure() }
        .onAppear {
            configure()
            store.startPolling()
        }
        .onDisappear {
            store.stopPolling()
            Task { await draft.commit() }
        }
        .onChange(of: linker.pending) { _, link in consume(link) }
        .task(id: linker.pending) { consume(linker.pending) }
    }

    private var listStack: some View {
        NavigationStack(path: $path) {
            content
                .navigationTitle(Text("Social"))
                .navigationDestination(for: MessagesRoute.self) { routeView($0) }
        }
    }

    /// The pane beside the list: Calls until a conversation is picked. Calls counts as seen only once opened from
    /// the call button, as on a phone.
    private var detailStack: some View {
        NavigationStack {
            Group {
                if let detail { routeView(detail) } else { VoiciCallsScreen() }
            }
            .navigationDestination(for: MessagesRoute.self) { routeView($0) }
        }
        .id(detail)
        .accessibilityIdentifier("social-detail-pane")
    }

    @ViewBuilder
    private func routeView(_ route: MessagesRoute) -> some View {
        switch route {
        case .thread(let conv): ThreadScreen(conv: conv)
        case .calls: VoiciCallsScreen().onAppear { badges.callsSeen() }.onDisappear { badges.callsSeen() }
        case .visitor(let u, let p, let title):
            if let client {
                VisitorConversationScreen(model: .live(callee: VoiciCallee(username: u, pageId: p), displayName: title, client: client))
            }
        }
    }

    /// A row that opens [route]: pushed on a phone, shown in the pane beside the list on a wide screen.
    @ViewBuilder
    private func routeRow<RowLabel: View>(_ route: MessagesRoute, @ViewBuilder label: () -> RowLabel) -> some View {
        if twoPane {
            Button { detail = route } label: {
                HStack { label(); Spacer(minLength: 0) }.contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .listRowBackground(detail == route ? Color(.tertiarySystemFill) : FSColors.scheme(scheme).surface)
            .accessibilityAddTraits(detail == route ? .isSelected : [])
        } else {
            NavigationLink(value: route, label: label)
        }
    }

    private func openCalls() {
        if twoPane { detail = .calls } else { path.append(.calls) }
    }

    private func configure() {
        guard let client else { return }
        store.configure(client: client, username: app.currentUser, deviceId: app.activeProfile?.deviceId, isDemo: app.isDemoAccount)
    }

    private func consume(_ link: DeepLink?) {
        switch link {
        case .messages?:
            _ = linker.consume()
            path = []
            detail = nil
            if !store.isSampleReadOnly { section = store.requests.isEmpty || !store.accepted.filter(store.isUnread).isEmpty ? .inbox : .requests }
            Task { await store.refresh() }
        case .pageEditor?:
            _ = linker.consume()
            path = []
            section = .profile
            let goPublic = Self.goPublicOnOpen
            Self.goPublicOnOpen = false
            Task {
                await store.refresh()
                // The new account's "Turn on" (VoiciIntro): the Public switch's own steps, so the rules and the public
                // warning still come first; a refusal shows its sentence here, on the Profile.
                if goPublic { flow.setPublic(true) }
            }
        case .voiciRepost(let quote, let ref)?:
            _ = linker.consume()
            path = []
            section = .profile
            store.pendingRepost = VoiciRepostRequest(quote: quote, ref: ref)
        default:
            break
        }
    }

    @ViewBuilder
    private var content: some View {
        if store.isSampleReadOnly {
            // A sample account's page is the operator's example (docs/sample-users.md): shown, never edited here.
            List {
                SwiftUI.Section {
                    DemoPageHeaderView {
                        if let url = URL(string: store.pageURL) { openURL(url) }
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("messages-demo-page")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(Text("Your page"))
            .refreshable { await store.refresh() }
        } else if !store.hasAccount {
            ContentUnavailableView {
                Label("Social", systemImage: RootDestination.messages.systemImage)
            }
        } else {
            VStack(spacing: 0) {
                titleRow
                sectionPicker
                switch section {
                case .profile:
                    ScrollView {
                        PageEditorView(draft: draft, profileBoxHeight: $profileBoxHeight)
                            .padding(.horizontal, 12)
                            .padding(.top, 4)
                            .padding(.bottom, 88)
                    }
                    .scrollDismissesKeyboard(.interactively)
                    .refreshable { await store.refresh() }
                    .onScrollGeometryChange(for: CGFloat.self, of: { $0.contentOffset.y + $0.contentInsets.top }) { _, y in profileOffset = y }
                    .overlay(alignment: .top) { compactHeader }
                    .onAppear { badges.profileSeen() }
                case .inbox:
                    conversationList(requests: false)
                case .requests:
                    conversationList(requests: true)
                }
            }
            .background(FSColors.scheme(scheme).bg.ignoresSafeArea())
            .toolbar(.hidden, for: .navigationBar)
            .safeAreaInset(edge: .bottom, spacing: 0) { publishBar }
            .overlay(alignment: .bottomTrailing) { callButton }
            .animation(reduceMotion ? nil : .snappy(duration: 0.22), value: draft.unpublished > 0 || store.isPublishing)
            .pagePublicFlow(flow)
            .sheet(isPresented: $showOptions) { PageOptionsSheet(flow: flow, draft: draft) }
        }
    }

    // MARK: title row

    private var titleRow: some View {
        let title = VStack(alignment: .leading, spacing: 2) {
            Text(sectionTitle)
                .font(.largeTitle.weight(.bold))
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("social-title")
            Text(verbatim: "voi.ci/\(store.username)")
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        let controls = HStack(spacing: 6) {
            Text(store.isPublic ? String(localized: "Public") : String(localized: "Not public"))
                .font(.footnote.weight(.semibold))
                .foregroundStyle(store.isPublic ? .primary : .secondary)
                .lineLimit(1)
                .fixedSize()
                .accessibilityIdentifier("messages-page-status")
            PagePublicToggle(flow: flow, labelsHidden: true)
                .fixedSize()
                .accessibilityLabel(Text("Public"))
            Button { showOptions = true } label: {
                Image(systemName: "ellipsis")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.primary)
                    .frame(width: 32, height: 32)
                    .background(Circle().fill(Color(.tertiarySystemFill)))
                    .frame(width: 44, height: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Social options"))
            .accessibilityIdentifier("page-options")
        }
        return VStack(alignment: .leading, spacing: 4) {
            if typeSize.isAccessibilitySize {
                title
                controls
            } else {
                HStack(alignment: .bottom, spacing: 8) {
                    title
                    Spacer(minLength: 8)
                    controls
                }
            }
            if !store.isAdmin {
                Text("Only an admin device can publish your page.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("page-admin-only")
            }
            if let e = store.publishError {
                Text(verbatim: e)
                    .font(.footnote)
                    .foregroundStyle(FSColors.scheme(scheme).danger)
                    .accessibilityIdentifier("page-publish-error")
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 8)
        .padding(.bottom, 6)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("social-header")
    }

    private var sectionTitle: String {
        switch section {
        case .profile: return String(localized: "Your page")
        case .inbox: return String(localized: "Inbox")
        case .requests: return String(localized: "Requests")
        }
    }

    // MARK: Profile / Inbox / Requests

    private var sectionPicker: some View {
        HStack(spacing: 2) {
            sectionButton(.profile, String(localized: "Profile"), id: "social-tab-profile", badge: badges.profile)
            sectionButton(.inbox, String(localized: "Inbox"), id: "social-tab-inbox", badge: badges.inbox)
            sectionButton(.requests, String(localized: "Requests"), id: "social-tab-requests", badge: badges.requests)
        }
        .padding(2)
        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color(.tertiarySystemFill)))
        .padding(.horizontal, 16)
        .padding(.bottom, 10)
    }

    private func sectionButton(_ s: Section, _ title: String, id: String, badge: Int) -> some View {
        let on = section == s
        return Button { section = s } label: {
            HStack(spacing: 6) {
                Text(verbatim: title).font(.subheadline.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
                CountBadge(count: badge)
            }
            .foregroundStyle(.primary)
            .frame(maxWidth: .infinity, minHeight: 34)
            .background {
                if on {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(Color(.systemBackground))
                        .shadow(color: .black.opacity(0.12), radius: 2, y: 1)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityValue(badge > 0 ? Text(CountBadge.spoken(badge)) : Text(verbatim: ""))
        .accessibilityIdentifier(id)
    }

    // MARK: compact header

    /// The page photo and name, pinned at the top once the profile box has scrolled away.
    @ViewBuilder
    private var compactHeader: some View {
        if profileOffset > profileBoxHeight - 24 {
            HStack(spacing: 10) {
                AvatarView(sha: draft.avatar, bytes: draft.avatarBytes, size: 30)
                    .accessibilityHidden(true)
                Text(verbatim: draft.displayName.isEmpty ? store.username : draft.displayName)
                    .font(.headline)
                    .lineLimit(1)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 48)
            .background(.bar)
            .overlay(alignment: .bottom) { Divider() }
            .transition(.opacity)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("social-compact-header")
        }
    }

    // MARK: call button

    /// Round, in the bottom corner above everything on the page; opens Calls. Its count is the missed calls not
    /// seen yet. It rides above the publish bar while that shows.
    private var callButton: some View {
        let c = FSColors.scheme(scheme)
        let missed = badges.missedCalls
        return Button { openCalls() } label: {
            Image(systemName: "phone.fill")
                .font(.title3.weight(.semibold))
                .foregroundStyle(c.onPrimary)
                .frame(width: 56, height: 56)
                .background(Circle().fill(c.primaryFill))
                .shadow(color: .black.opacity(0.25), radius: 8, y: 4)
                .overlay(alignment: .topTrailing) { CountBadge(count: missed).offset(x: 4, y: -4) }
        }
        .buttonStyle(.plain)
        .padding(.trailing, 16)
        .padding(.bottom, draft.unpublished > 0 || store.isPublishing ? 72 : 16)
        .accessibilityLabel(Text("Calls"))
        .accessibilityValue(missed > 0 ? Text(CountBadge.spoken(missed)) : Text(verbatim: ""))
        .accessibilityIdentifier("social-call-button")
        .zIndex(10)
    }

    // MARK: Inbox / Requests

    private func conversationList(requests: Bool) -> some View {
        List {
            Group {
                if !store.replyNotices.isEmpty && !requests {
                    SwiftUI.Section {
                        ForEach(store.replyNotices) { n in
                            HStack {
                                Button {
                                    store.openedReply(n)
                                    openURL(n.url)
                                } label: {
                                    Label {
                                        Text(verbatim: String(localized: "You have a reply on voi.ci/\(n.username)"))
                                            .foregroundStyle(.primary)
                                    } icon: {
                                        Image(systemName: "arrowshape.turn.up.left.fill")
                                    }
                                }
                                .buttonStyle(.borderless)
                                .accessibilityIdentifier("messages-reply-notice")
                                Spacer()
                                VoiciCallButtons(callee: VoiciCallee(username: n.username, pageId: n.pageId)) { calling = $0 }
                            }
                        }
                    } footer: {
                        Text("Your conversations with other pages are on voi.ci.")
                    }
                }
                if !requests && !store.callablePages.isEmpty {
                    SwiftUI.Section {
                        ForEach(store.callablePages, id: \.pageId) { page in
                            routeRow(MessagesRoute.visitor(username: page.username, pageId: page.pageId, title: page.title)) {
                                Label { Text(verbatim: page.title) } icon: { Image(systemName: "bubble.left.and.text.bubble.right") }
                            }
                            .accessibilityIdentifier("messages-visitor-\(page.username)")
                        }
                    } header: {
                        Text("Your conversations on other pages")
                    }
                }
                let rows = requests ? store.requests : store.accepted
                if rows.isEmpty {
                    SwiftUI.Section {
                        Text(emptyText(requests: requests))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .accessibilityIdentifier("messages-empty")
                    }
                } else {
                    SwiftUI.Section {
                        ForEach(rows) { c in
                            routeRow(MessagesRoute.thread(conv: c.conv)) { ConversationRow(c: c, store: store) }
                                .accessibilityIdentifier("messages-row-\(store.name(c))")
                        }
                    }
                }
                if let err = store.lastError {
                    SwiftUI.Section { Text(verbatim: err).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .listRowBackground(FSColors.scheme(scheme).surface)
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .contentMargins(.top, 0, for: .scrollContent)
        .contentMargins(.bottom, 80, for: .scrollContent)
        .refreshable { await store.refresh() }
    }

    private func emptyText(requests: Bool) -> String {
        if requests { return String(localized: "No requests. New conversations wait here until you reply or accept them.") }
        if store.isPublic && store.index?.acceptsMessages == 1 {
            return String(localized: "No messages yet. People who sign in on your page can write to you here.")
        }
        return String(localized: "No messages yet. Turn on Accept messages in Social options to get them.")
    }

    // MARK: publish bar

    /// Only while something is unpublished: "N changes not published · Publish", spinning while it publishes; on a
    /// device that can't sign the page, "Waiting for an admin device to publish".
    @ViewBuilder
    private var publishBar: some View {
        let n = draft.unpublished
        if n > 0 || store.isPublishing {
            let c = FSColors.scheme(scheme)
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(store.isPublishing ? String(localized: "Publishing your page…") : String(localized: "\(n) changes not published"))
                        .font(.subheadline.weight(.semibold))
                        .accessibilityIdentifier("page-pending-count")
                    if !store.isAdmin {
                        Text("Waiting for an admin device to publish")
                            .font(.footnote)
                            .opacity(0.8)
                            .accessibilityIdentifier("page-waiting-admin")
                    }
                }
                Spacer(minLength: 8)
                if store.isAdmin {
                    Button {
                        Task {
                            if await draft.commit() { flow.publishAll() }
                        }
                    } label: {
                        Group {
                            if store.isPublishing {
                                ProgressView().tint(c.onPrimary)
                            } else {
                                Text("Publish").fontWeight(.bold)
                            }
                        }
                        .padding(.horizontal, 18)
                        .frame(minWidth: 104, minHeight: 40)
                        .background(Capsule().fill(c.primaryFill))
                        .foregroundStyle(c.onPrimary)
                    }
                    .buttonStyle(.plain)
                    .disabled(store.isPublishing)
                    .accessibilityIdentifier("page-publish")
                }
            }
            .padding(.leading, 18)
            .padding(.trailing, 6)
            .padding(.vertical, 6)
            .frame(minHeight: 52)
            .foregroundStyle(Color(.systemBackground))
            .background(Capsule().fill(Color(.label)))
            .shadow(color: .black.opacity(0.22), radius: 12, y: 6)
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("page-publish-bar")
            .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }
}

/// Social options, behind the title row's ⋯: the theme, the link, Accept messages, the visitor-side settings (websites
/// signed in to, the inbox key, the rules) and Turn off social features (the page, its messages and calls).
struct PageOptionsSheet: View {
    let flow: PagePublicFlow
    @Bindable var draft: PageDraft
    private let store = MessagesStore.shared
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme
    @State private var copied = false
    @State private var confirmRotate = false
    @State private var confirmRemove = false
    @State private var showRules = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Theme") {
                    HStack(spacing: 10) {
                        ForEach(VoiciPageTheme.ids, id: \.self) { id in swatch(id) }
                    }
                    .padding(.vertical, 4)
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("page-theme")
                }
                if store.isPublic {
                    Section {
                        Button(copied ? String(localized: "Copied") : String(localized: "Copy link")) {
                            UIPasteboard.general.string = store.pageURL
                            copied = true
                            UIAccessibility.post(notification: .announcement, argument: String(localized: "Copied"))
                        }
                        .accessibilityIdentifier("page-copy-link")
                        if let url = URL(string: store.pageURL) {
                            ShareLink(item: url) { Text("Share") }
                                .accessibilityIdentifier("page-share")
                        }
                    } footer: {
                        Text(verbatim: store.pageURL)
                    }
                }
                Section {
                    Toggle("Accept messages", isOn: Binding(get: { store.acceptsMessages }, set: { on in Task { await store.setAcceptsMessages(on) } }))
                        .accessibilityIdentifier("page-accept-messages")
                } footer: {
                    Text("People with a Flagship account can write to you. They appear as visitors, not by name.")
                }
                if store.isPublic {
                    Section {
                        Toggle("Show in search engines", isOn: Binding(get: { store.showsInSearch },
                                                                        set: { on in Task { await store.setShowInSearch(on) } }))
                            .disabled(!store.isAdmin || store.isPublishing)
                            .accessibilityIdentifier("page-search")
                    } footer: {
                        VStack(alignment: .leading, spacing: 4) {
                            if !store.isAdmin { Text("Only an admin device can change this") }
                            Text("When this is off, search engines are asked not to list your page. Anyone with the link can still open it.")
                            #if DEBUG
                            if ProcessInfo.processInfo.arguments.contains("-smoke-mode") {
                                // Gym only: what the published index says, for GymMessagesTests (not a user string).
                                Text(verbatim: "search=\(store.index?.showInSearch ?? 0) share=\(store.index?.pieces.filter { $0.role == "share" }.count ?? 0)")
                                    .font(.caption2)
                                    .accessibilityIdentifier("gym-page-index")
                            }
                            #endif
                        }
                    }
                }
                #if os(iOS)
                VoiciCallsSettingsSection()
                #endif
                Section {
                    NavigationLink { SignedInSitesScreen() } label: { Text("Websites you're signed in to") }
                        .accessibilityIdentifier("messages-settings-sites")
                    if store.isAdmin, store.index != nil {
                        Button("Rotate inbox key") { confirmRotate = true }
                            .accessibilityIdentifier("messages-settings-rotate")
                    }
                    Button("Page and message rules") { showRules = true }
                        .accessibilityIdentifier("messages-settings-rules")
                } footer: {
                    if store.isAdmin, store.index != nil {
                        Text("New messages are sealed to a new key. This device keeps reading the old ones.")
                    }
                }
                if store.isAdmin, store.isPublic {
                    Section {
                        Button("Turn off social features", role: .destructive) { confirmRemove = true }
                            .accessibilityIdentifier("page-remove")
                    }
                }
                if let e = store.lastError ?? store.publishError {
                    Section { Text(verbatim: e).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .navigationTitle(Text("Social options"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.accessibilityIdentifier("page-options-done") }
            }
            .confirmationDialog("Rotate your inbox key?", isPresented: $confirmRotate, titleVisibility: .visible) {
                Button("Rotate") { Task { await store.rotateInbox() } }
            } message: {
                Text("Your page is published again with the new key.")
            }
            .alert("Turn off social features?", isPresented: $confirmRemove) {
                Button("Cancel", role: .cancel) {}
                Button("Turn off", role: .destructive) {
                    flow.remove()
                    dismiss()
                }
                .accessibilityIdentifier("page-remove-confirm")
            } message: {
                Text("Your voi.ci page is removed, and messages and calls to it stop. Your posts and profile stay on your devices, so you can turn it on again.")
            }
            .sheet(isPresented: $showRules) { VoiciRulesSheet {} }
        }
    }

    private func swatch(_ id: String) -> some View {
        let t = VoiciPageTheme.of(id, id == "ink" ? .dark : scheme)
        let on = draft.theme == id
        let c = FSColors.scheme(scheme)
        return Button {
            draft.theme = id
            Task { await draft.commit() }
        } label: {
            Text(verbatim: VoiciPageTheme.label(id))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(t.ink)
                .frame(maxWidth: .infinity, minHeight: 60)
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(t.canvas))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(on ? c.text : t.ruleStrong, lineWidth: on ? 2.5 : 1))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityIdentifier("page-theme-\(id)")
    }
}

/// A red count circle (docs/social-tabs.md). Nothing at 0; "99+" past 99.
struct CountBadge: View {
    let count: Int

    var body: some View {
        if count > 0 {
            Text(verbatim: count > 99 ? String(localized: "99+") : count.formatted())
                .font(.caption2.weight(.bold))
                .monospacedDigit()
                .padding(.horizontal, 5)
                .frame(minWidth: 18, minHeight: 18)
                .background(Capsule().fill(Color.red))
                .foregroundStyle(.white)
                .accessibilityHidden(true)
        }
    }

    static func spoken(_ n: Int) -> String { String(localized: "\(n) new") }
}

struct ConversationRow: View {
    let c: VoiciConversation
    let store: MessagesStore

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Circle()
                .fill(store.isUnread(c) ? Color.accentColor : Color.clear)
                .frame(width: 8, height: 8)
                .padding(.top, 7)
                .accessibilityLabel(store.isUnread(c) ? Text("Unread") : Text(verbatim: ""))
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text(verbatim: store.name(c)).font(.headline).lineLimit(1)
                    Spacer()
                    Text(Date(timeIntervalSince1970: TimeInterval(c.lastAt) / 1000), format: .relative(presentation: .named))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text(verbatim: c.messages.last.map { oneLine($0.text) } ?? "")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }

    private func oneLine(_ s: String) -> String { s.split(whereSeparator: \.isNewline).joined(separator: " ") }
}
