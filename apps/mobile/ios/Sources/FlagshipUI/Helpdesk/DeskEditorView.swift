import SwiftUI

/// The organization's Social tab, the slides part (docs/voici-helpdesk.md §9): what the page shows, its look, the slides,
/// and one place to preview and publish. Nothing here is HTML or code: five layouts in three themes.
struct DeskEditorView: View {
    @Bindable var desk: HelpdeskDesk
    @State private var path: [String] = []
    @State private var showPreview = false
    @Environment(\.colorScheme) private var scheme

    init(desk: HelpdeskDesk, startAt: [String] = [], preview: Bool = false) {
        self.desk = desk
        _path = State(initialValue: startAt)
        _showPreview = State(initialValue: preview)
    }

    var body: some View {
        let c = FSColors.scheme(scheme)
        NavigationStack(path: $path) {
            FSScreen {
                if let d = desk.draft {
                    ScrollView {
                        VStack(alignment: .leading, spacing: FS.space.s6) {
                            intro(c)
                            showsChoice(d, c)
                            themeChoice(d, c)
                            slideList(d, c)
                        }
                        .padding(FS.space.s4).padding(.bottom, 96)
                        .fsReadingColumn()
                    }
                    .safeAreaInset(edge: .bottom) { publishBar(d, c) }
                } else {
                    ProgressView()
                }
            }
            .navigationTitle(String(localized: "Your page"))
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(for: String.self) { id in
                if let d = desk.draft, let idx = d.slides.firstIndex(where: { $0.id == id }) {
                    SlideEditView(desk: desk, index: idx)
                }
            }
            .fullScreenCover(isPresented: $showPreview) {
                if let d = desk.draft { DeckPreviewView(deck: d) { showPreview = false } }
            }
        }
    }

    private func intro(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(desk.draft?.address ?? "").font(FS.font.mono()).foregroundColor(c.primary)
            Text("Build what callers see while you talk to them. Pick a layout, write a few words, publish.")
                .font(FS.font.body()).foregroundColor(c.textMuted)
        }
    }

    private func showsChoice(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "Under your name, the page shows"))
            HStack(spacing: FS.space.s3) {
                ForEach(PageShows.allCases, id: \.self) { m in
                    let on = d.shows == m
                    Button { desk.edit { $0.shows = m } } label: {
                        VStack(alignment: .leading, spacing: 8) {
                            Image(systemName: m == .slideshow ? "rectangle.on.rectangle.angled" : "text.bubble")
                                .font(.system(size: 20, weight: .semibold)).foregroundColor(on ? c.onPrimary : c.accent)
                            Text(m == .slideshow ? String(localized: "A slideshow") : String(localized: "Comments")).font(FS.font.h4()).foregroundColor(on ? c.onPrimary : c.text)
                            Text(m == .slideshow ? String(localized: "Visitors flip through it. You drive it in a call.") : String(localized: "One thread. You accept each comment."))
                                .font(FS.font.bodySm()).foregroundColor(on ? c.onPrimary.opacity(0.8) : c.textMuted).multilineTextAlignment(.leading)
                        }
                        .padding(FS.space.s4).frame(maxWidth: .infinity, alignment: .leading)
                        .background(on ? c.primaryFill : c.surface)
                        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(on ? Color.clear : c.border, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
                    }
                    .buttonStyle(FSPressStyle())
                }
            }
        }
    }

    private func themeChoice(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "Look"))
            HStack(spacing: FS.space.s3) {
                ForEach(DeskTheme.allCases, id: \.self) { t in
                    let on = d.theme == t
                    Button { desk.edit { $0.theme = t } } label: {
                        VStack(spacing: 6) {
                            SlideCanvas(slide: HelpdeskSlide(id: "t", layout: .cover, title: "Aa", symbol: "sparkles"), theme: t, compact: true).allowsHitTesting(false)
                            Text(t.label).font(FS.font.scaled(13, weight: on ? .semibold : .regular)).foregroundColor(c.text)
                        }
                        .padding(6)
                        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(on ? c.accent : Color.clear, lineWidth: 2))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func slideList(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "Slides"))
            DeskListCard {
                ForEach(Array(d.slides.enumerated()), id: \.element.id) { i, s in
                    NavigationLink(value: s.id) {
                        HStack(spacing: FS.space.s3) {
                            Text("\(i + 1)").font(FS.font.scaled(12, weight: .semibold).monospacedDigit()).foregroundColor(c.textMuted).frame(width: 16)
                            SlideCanvas(slide: s, theme: d.theme, compact: true).frame(width: 84).allowsHitTesting(false)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.title).font(FS.font.body()).foregroundColor(c.text).lineLimit(1)
                                Text(s.layout.label).font(FS.font.bodySm()).foregroundColor(c.textMuted)
                            }
                            Spacer()
                            Image(systemName: "line.3.horizontal").foregroundColor(c.border).accessibilityHidden(true)
                        }
                        .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3)
                    }
                    .buttonStyle(.plain)
                    if i < d.slides.count - 1 { Divider().overlay(c.border).padding(.leading, 56) }
                }
            }
            Button {
                desk.edit { $0.slides.append(HelpdeskSlide(id: "n\($0.slides.count + 1)", layout: .pictureText, title: String(localized: "New slide"), body: "", symbol: "photo")) }
            } label: {
                Label(String(localized: "Add a slide"), systemImage: "plus").font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.primary)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).strokeBorder(c.primary.opacity(0.5), style: StrokeStyle(lineWidth: 1.5, dash: [5, 4])))
            }
        }
    }

    private func publishBar(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(spacing: 10) {
            HStack {
                Circle().fill(d.hasUnpublishedChanges ? c.warning : c.success).frame(width: 8, height: 8)
                Text(d.hasUnpublishedChanges ? String(format: String(localized: "Version %lld is live. You have changes to publish."), d.publishedVersion)
                                              : String(format: String(localized: "Version %lld is live."), d.publishedVersion))
                    .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                Spacer()
            }
            HStack(spacing: FS.space.s3) {
                FSSecondaryButton(String(localized: "Preview"), block: true) { showPreview = true }
                FSPrimaryButton(desk.publishing ? String(localized: "Publishing…") : String(localized: "Publish"), enabled: d.hasUnpublishedChanges && !desk.publishing, block: true) {
                    Task { await desk.publish() }
                }
            }
        }
        .padding(.horizontal, FS.space.s4).padding(.top, FS.space.s3).padding(.bottom, FS.space.s2)
        .background(.regularMaterial)
        .overlay(Rectangle().fill(c.border).frame(height: 0.5), alignment: .top)
    }
}

/// One slide: its preview, its layout, its words, and, on a form slide, its fields.
struct SlideEditView: View {
    @Bindable var desk: HelpdeskDesk
    let index: Int
    @Environment(\.colorScheme) private var scheme

    private var slide: HelpdeskSlide { desk.draft?.slides[index] ?? HelpdeskSlide(id: "", layout: .cover, title: "") }
    private func change(_ f: @escaping (inout HelpdeskSlide) -> Void) { desk.edit { f(&$0.slides[index]) } }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s5) {
                    SlideCanvas(slide: slide, theme: desk.draft?.theme ?? .classic).shadow(color: .black.opacity(0.10), radius: 10, y: 4)
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        FSSectionLabel(String(localized: "Layout"))
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 10) {
                                ForEach(SlideLayout.allCases, id: \.self) { l in
                                    let on = slide.layout == l
                                    Button { change { $0.layout = l } } label: {
                                        VStack(spacing: 6) {
                                            Image(systemName: l.symbol).font(.system(size: 20, weight: .medium))
                                            Text(l.label).font(FS.font.scaled(11.5, weight: .semibold)).lineLimit(2).multilineTextAlignment(.center)
                                        }
                                        .frame(width: 100, height: 72)
                                        .foregroundColor(on ? c.onPrimary : c.text)
                                        .background(on ? c.primaryFill : c.surface)
                                        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(on ? Color.clear : c.border, lineWidth: 1))
                                        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
                                    }
                                    .buttonStyle(FSPressStyle())
                                }
                            }
                        }
                    }
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        FSSectionLabel(String(localized: "Words"))
                        FSCard {
                            field(String(localized: "Title"), text: Binding(get: { slide.title }, set: { v in change { $0.title = v } }), c)
                            field(String(localized: "Text"), text: Binding(get: { slide.body }, set: { v in change { $0.body = v } }), c, lines: 3)
                        }
                    }
                    if slide.layout == .form { fieldsEditor(c) }
                    Button(role: .destructive) { } label: {
                        Label(String(localized: "Delete this slide"), systemImage: "trash").font(FS.font.body()).foregroundColor(c.danger)
                            .frame(maxWidth: .infinity, minHeight: 44)
                    }
                }
                .padding(FS.space.s4).fsReadingColumn()
            }
        }
        .navigationTitle(String(localized: "Edit slide"))
        .navigationBarTitleDisplayMode(.inline)
    }

    private func field(_ label: String, text: Binding<String>, _ c: FSColors, lines: Int = 1) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(FS.font.caption()).foregroundColor(c.textMuted)
            TextField(label, text: text, axis: .vertical).lineLimit(lines...max(lines, 4)).font(FS.font.body())
                .padding(12).background(c.surfaceSunken).clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
        }
    }

    private func fieldsEditor(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "Form fields"))
            DeskListCard {
                ForEach(Array(slide.fields.enumerated()), id: \.element.id) { i, f in
                    HStack(spacing: FS.space.s3) {
                        Image(systemName: f.kind.symbol).font(.system(size: 15, weight: .semibold)).foregroundColor(c.accent)
                            .frame(width: 32, height: 32).background(c.accent.opacity(0.12)).clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(f.label).font(FS.font.body()).foregroundColor(c.text)
                            Text(f.kind.label + (f.required ? " · " + String(localized: "Required") : "")).font(FS.font.bodySm()).foregroundColor(c.textMuted)
                        }
                        Spacer()
                        Image(systemName: "chevron.right").font(.system(size: 12, weight: .semibold)).foregroundColor(c.border)
                    }
                    .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3)
                    if i < slide.fields.count - 1 { Divider().overlay(c.border).padding(.leading, 60) }
                }
            }
            Button {
                change { $0.fields.append(HelpdeskField(id: "x\($0.fields.count + 1)", label: String(localized: "New field"), kind: .text)) }
            } label: {
                Label(String(localized: "Add a field"), systemImage: "plus").font(FS.font.scaled(15, weight: .semibold)).foregroundColor(c.primary)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            Text("A consent box is never filled in for the caller.").font(FS.font.bodySm()).foregroundColor(c.textMuted)
        }
    }
}

extension FieldKind {
    var label: String {
        switch self {
        case .text: return String(localized: "Text")
        case .phone: return String(localized: "Phone number")
        case .choice: return String(localized: "Choice")
        case .consent: return String(localized: "Consent box")
        }
    }
    var symbol: String {
        switch self {
        case .text: return "textformat"
        case .phone: return "phone"
        case .choice: return "list.bullet"
        case .consent: return "checkmark.square"
        }
    }
}

/// The deck as a caller sees it, without a call.
struct DeckPreviewView: View {
    let deck: HelpdeskDeck
    var onClose: () -> Void
    @State private var page = 0

    var body: some View {
        let s = DeskThemeStyle.of(deck.theme)
        ZStack(alignment: .top) {
            Color(red: 0.05, green: 0.06, blue: 0.06).ignoresSafeArea()
            VStack(spacing: FS.space.s5) {
                HStack {
                    Label(String(localized: "Preview"), systemImage: "eye").font(FS.font.h4()).foregroundColor(.white)
                    Spacer()
                    Button(action: onClose) {
                        Image(systemName: "xmark").font(.system(size: 14, weight: .bold)).foregroundColor(.white)
                            .frame(width: 34, height: 34).background(Color.white.opacity(0.14)).clipShape(Circle())
                    }
                    .accessibilityLabel(String(localized: "Close preview"))
                }
                Text(deck.address).font(FS.font.mono()).foregroundColor(.white.opacity(0.6))
                TabView(selection: $page) {
                    ForEach(Array(deck.slides.enumerated()), id: \.element.id) { i, sl in
                        SlideCanvas(slide: sl, theme: deck.theme).padding(.horizontal, 4).tag(i)
                    }
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
                .frame(height: 240)
                HStack(spacing: 6) {
                    ForEach(0..<deck.slides.count, id: \.self) { i in
                        Capsule().fill(i == page ? s.accent : Color.white.opacity(0.25)).frame(width: i == page ? 18 : 6, height: 6)
                    }
                }
                Text("This is how a caller sees your slides. Nothing here is live until you publish.").font(FS.font.bodySm()).foregroundColor(.white.opacity(0.6))
                    .multilineTextAlignment(.center)
                Spacer()
            }
            .padding(FS.space.s4)
        }
    }
}
