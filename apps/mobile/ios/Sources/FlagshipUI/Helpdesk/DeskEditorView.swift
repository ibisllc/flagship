import SwiftUI

/// The organization's Social tab, the page and slides (docs/voici-helpdesk.md §9, fix-list "Editor"): the business, what
/// callers see under the Call button, the look, the slides, and one publish bar. Nothing here is HTML or code.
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
                            business(d, c)
                            showsChoice(d, c)
                            themeChoice(d, c)
                            slideList(d, c)
                        }
                        .padding(FS.space.s4).padding(.bottom, 120)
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

    // MARK: the business

    private func business(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            HStack(spacing: FS.space.s4) {
                Text(String(d.orgName.prefix(1)).uppercased()).font(.system(size: 28, weight: .bold, design: .rounded)).foregroundColor(c.onPrimary)
                    .frame(width: 64, height: 64).background(c.primaryFill).clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                VStack(alignment: .leading, spacing: 4) {
                    Text("Logo").font(DeskFont.label).foregroundColor(c.text)
                    DeskButton(title: String(localized: "Choose a picture"), kind: .secondary, block: false) {}
                }
            }
            labelled(String(localized: "Business name"), text: Binding(get: { d.orgName }, set: { v in desk.edit { $0.orgName = v } }), c)
            labelled(String(localized: "Short description"), text: Binding(get: { d.shortDescription }, set: { v in desk.edit { $0.shortDescription = v } }), c, lines: 2)
            VStack(alignment: .leading, spacing: 8) {
                Text("Your link").font(DeskFont.label).foregroundColor(c.textMuted)
                Text(d.address).font(Font.system(.callout, design: .monospaced)).foregroundColor(c.text)
                HStack(spacing: FS.space.s3) {
                    DeskButton(title: String(localized: "Copy link"), icon: "doc.on.doc", kind: .secondary) {}
                    DeskButton(title: String(localized: "Share"), icon: "square.and.arrow.up", kind: .secondary) {}
                }
            }
        }
    }

    private func labelled(_ label: String, text: Binding<String>, _ c: FSColors, lines: Int = 1) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(DeskFont.label).foregroundColor(c.textMuted)
            TextField(label, text: text, axis: .vertical).lineLimit(lines...max(lines, 3)).font(DeskFont.body)
                .padding(12).frame(minHeight: 48, alignment: .leading)
                .background(c.surface).overlay(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous).stroke(c.border, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
        }
    }

    // MARK: what callers see, look

    private func showsChoice(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "What callers see under the Call button"))
            HStack(spacing: FS.space.s3) {
                ForEach(PageShows.allCases, id: \.self) { m in
                    let on = d.shows == m
                    Button { desk.edit { $0.shows = m } } label: {
                        VStack(alignment: .leading, spacing: 10) {
                            PageMiniature(shows: m, theme: d.theme, compact: false).frame(height: 96)
                            HStack {
                                Text(m == .slideshow ? String(localized: "Slides") : String(localized: "Comments")).font(Font.system(.callout).weight(.semibold)).foregroundColor(c.text)
                                Spacer()
                                if on { Image(systemName: "checkmark.circle.fill").foregroundColor(c.primary) }
                            }
                            Text(m == .slideshow ? String(localized: "Visitors flip through them. You drive them in a call.") : String(localized: "One thread. You accept each comment."))
                                .font(DeskFont.secondary).foregroundColor(c.textMuted).multilineTextAlignment(.leading)
                        }
                        .padding(FS.space.s3).frame(maxWidth: .infinity, alignment: .leading)
                        .background(c.surface)
                        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(on ? c.primary : c.border, lineWidth: on ? 2 : 1))
                        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
                    }
                    .buttonStyle(FSPressStyle())
                }
            }
        }
    }

    private func themeChoice(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "Look"))
            HStack(spacing: FS.space.s3) {
                ForEach(DeskTheme.allCases, id: \.self) { t in
                    let on = d.theme == t
                    Button { desk.edit { $0.theme = t } } label: {
                        VStack(spacing: 6) {
                            PageMiniature(shows: d.shows, theme: t, compact: true).frame(height: 110)
                            HStack(spacing: 4) {
                                if on { Image(systemName: "checkmark.circle.fill").font(.system(size: 14)).foregroundColor(c.primary) }
                                Text(t.label).font(DeskFont.secondary).foregroundColor(c.text)
                            }
                        }
                        .padding(6).frame(maxWidth: .infinity)
                        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(on ? c.primary : Color.clear, lineWidth: 2))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: slides

    private func slideList(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "Slides"))
            DeskListCard {
                ForEach(Array(d.slides.enumerated()), id: \.element.id) { i, s in
                    NavigationLink(value: s.id) {
                        HStack(spacing: FS.space.s3) {
                            Image(systemName: "line.3.horizontal").font(.system(size: 16)).foregroundColor(c.textMuted).frame(width: 28, height: 48)
                                .accessibilityLabel(String(localized: "Drag to move"))
                            SlideCanvas(slide: s, theme: d.theme, compact: true, examples: true).frame(width: 84).allowsHitTesting(false)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.title).font(DeskFont.body).foregroundColor(c.text).lineLimit(1)
                                Text(s.layout.label).font(DeskFont.secondary).foregroundColor(c.textMuted)
                            }
                            Spacer()
                            Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundColor(c.textMuted)
                        }
                        .padding(.horizontal, FS.space.s3).padding(.vertical, FS.space.s2).frame(minHeight: 64)
                    }
                    .buttonStyle(.plain)
                    if i < d.slides.count - 1 { Divider().overlay(c.border).padding(.leading, 44) }
                }
            }
            DeskButton(title: String(localized: "Add slide"), icon: "plus", kind: .secondary) {
                desk.edit { $0.slides.append(HelpdeskSlide(id: "n\($0.slides.count + 1)", layout: .pictureText, title: String(localized: "New slide"), body: "", symbol: "photo")) }
            }
        }
    }

    // MARK: one publish model

    private func publishBar(_ d: HelpdeskDeck, _ c: FSColors) -> some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                Circle().fill(d.hasUnpublishedChanges ? c.warning : c.success).frame(width: 9, height: 9)
                Text(d.hasUnpublishedChanges ? String(localized: "Not published yet") : String(localized: "Published. Callers see this now."))
                    .font(Font.system(.callout).weight(.semibold)).foregroundColor(c.text)
                Spacer()
            }
            HStack(spacing: FS.space.s3) {
                DeskButton(title: String(localized: "Preview"), kind: .secondary) { showPreview = true }
                DeskButton(title: desk.publishing ? String(localized: "Publishing…") : String(localized: "Publish changes"), enabled: d.hasUnpublishedChanges && !desk.publishing) {
                    Task { await desk.publish() }
                }
            }
        }
        .padding(.horizontal, FS.space.s4).padding(.top, FS.space.s3).padding(.bottom, FS.space.s2)
        .background(.regularMaterial)
        .overlay(Rectangle().fill(c.border).frame(height: 0.5), alignment: .top)
    }
}

/// A tiny phone page: header, Call button, then comments or slides. Used to show the two choices and the three looks.
struct PageMiniature: View {
    let shows: PageShows
    let theme: DeskTheme
    let compact: Bool

    var body: some View {
        let s = DeskThemeStyle.of(theme)
        GeometryReader { g in
            let w = g.size.width
            ZStack(alignment: .top) {
                RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color(red: 0.97, green: 0.96, blue: 0.94))
                VStack(spacing: 5) {
                    HStack(spacing: 5) {
                        RoundedRectangle(cornerRadius: 3).fill(s.accent).frame(width: 12, height: 12)
                        RoundedRectangle(cornerRadius: 2).fill(Color.black.opacity(0.35)).frame(width: w * 0.32, height: 4)
                        Spacer()
                    }
                    RoundedRectangle(cornerRadius: 5).fill(s.accent).frame(height: 14)
                    if shows == .slideshow {
                        RoundedRectangle(cornerRadius: 5).fill(s.background).frame(height: compact ? 48 : 38)
                            .overlay(RoundedRectangle(cornerRadius: 5).stroke(Color.black.opacity(0.10), lineWidth: 0.5))
                    } else {
                        ForEach(0..<(compact ? 3 : 2), id: \.self) { _ in
                            HStack(spacing: 4) {
                                Circle().fill(Color.black.opacity(0.18)).frame(width: 8, height: 8)
                                RoundedRectangle(cornerRadius: 2).fill(Color.black.opacity(0.14)).frame(height: 5)
                            }
                        }
                    }
                    Spacer(minLength: 0)
                }
                .padding(8)
            }
        }
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(Color.black.opacity(0.12), lineWidth: 1))
        .accessibilityHidden(true)
    }
}

/// One slide: its preview, its layout, its words, and, on a form slide, its fields.
struct SlideEditView: View {
    @Bindable var desk: HelpdeskDesk
    let index: Int
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss

    private var slide: HelpdeskSlide { desk.draft?.slides[index] ?? HelpdeskSlide(id: "", layout: .cover, title: "") }
    private func change(_ f: @escaping (inout HelpdeskSlide) -> Void) { desk.edit { f(&$0.slides[index]) } }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s5) {
                    SlideCanvas(slide: slide, theme: desk.draft?.theme ?? .classic, examples: true).shadow(color: .black.opacity(0.10), radius: 10, y: 4)
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        DeskSection(title: String(localized: "Layout"))
                        ScrollViewReader { proxy in
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 10) {
                                    ForEach(SlideLayout.allCases, id: \.self) { l in
                                        let on = slide.layout == l
                                        Button { change { $0.layout = l } } label: {
                                            VStack(spacing: 6) {
                                                Image(systemName: l.symbol).font(.system(size: 20, weight: .medium))
                                                Text(l.label).font(Font.system(.footnote).weight(.semibold)).lineLimit(2).multilineTextAlignment(.center)
                                            }
                                            .frame(width: 100, height: 76)
                                            .foregroundColor(on ? c.primary : c.text)
                                            .background(on ? c.primary.opacity(0.08) : c.surface)
                                            .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(on ? c.primary : c.border, lineWidth: on ? 2 : 1))
                                            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
                                        }
                                        .buttonStyle(FSPressStyle())
                                        .id(l)
                                    }
                                }
                                .padding(2)
                            }
                            .onAppear { proxy.scrollTo(slide.layout, anchor: .center) }
                        }
                    }
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        DeskSection(title: String(localized: "Words"))
                        field(String(localized: "Title"), text: Binding(get: { slide.title }, set: { v in change { $0.title = v } }), c)
                        field(String(localized: "Text"), text: Binding(get: { slide.body }, set: { v in change { $0.body = v } }), c, lines: 3)
                    }
                    if slide.layout == .form { fieldsEditor(c) }
                    Button(role: .destructive) { } label: {
                        Label(String(localized: "Delete this slide"), systemImage: "trash").font(DeskFont.body).foregroundColor(c.danger)
                            .frame(maxWidth: .infinity, minHeight: 48)
                    }
                }
                .padding(FS.space.s4).fsReadingColumn()
            }
        }
        .navigationTitle(String(localized: "Edit slide"))
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .toolbar { ToolbarItem(placement: .topBarTrailing) { Button(String(localized: "Done")) { dismiss() }.font(Font.system(.body).weight(.semibold)) } }
    }

    private func field(_ label: String, text: Binding<String>, _ c: FSColors, lines: Int = 1) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(DeskFont.label).foregroundColor(c.textMuted)
            TextField(label, text: text, axis: .vertical).lineLimit(lines...max(lines, 4)).font(DeskFont.body)
                .padding(12).frame(minHeight: 48, alignment: .leading)
                .background(c.surface).overlay(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous).stroke(c.border, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
        }
    }

    private func fieldsEditor(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "Form fields"))
            DeskListCard {
                ForEach(Array(slide.fields.enumerated()), id: \.element.id) { i, f in
                    HStack(spacing: FS.space.s3) {
                        Image(systemName: f.kind.symbol).font(.system(size: 15, weight: .semibold)).foregroundColor(c.primary)
                            .frame(width: 36, height: 36).background(c.primary.opacity(0.10)).clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(f.label).font(DeskFont.body).foregroundColor(c.text)
                            Text(f.kind.label + (f.required ? " · " + String(localized: "Required") : "")).font(DeskFont.secondary).foregroundColor(c.textMuted)
                        }
                        Spacer()
                        Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundColor(c.textMuted)
                    }
                    .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3).frame(minHeight: 60)
                    if i < slide.fields.count - 1 { Divider().overlay(c.border).padding(.leading, 64) }
                }
            }
            DeskButton(title: String(localized: "Add field"), icon: "plus", kind: .secondary) {
                change { $0.fields.append(HelpdeskField(id: "x\($0.fields.count + 1)", label: String(localized: "New field"), kind: .text)) }
            }
            Text("A consent box is never filled in for the caller.").font(DeskFont.secondary).foregroundColor(c.textMuted)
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

/// What callers will see: the real caller page (header, Call button, the slides with pager arrows, a form with its
/// consent box), not a bare slide.
struct DeckPreviewView: View {
    let deck: HelpdeskDeck
    var onClose: () -> Void
    @State var page: Int
    @Environment(\.colorScheme) private var scheme

    init(deck: HelpdeskDeck, page: Int = 0, onClose: @escaping () -> Void) { self.deck = deck; _page = State(initialValue: page); self.onClose = onClose }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            VStack(spacing: 0) {
                HStack {
                    Text(String(localized: "What callers will see")).font(Font.system(.headline)).foregroundColor(c.text)
                    Spacer()
                    Button(String(localized: "Done"), action: onClose).font(Font.system(.body).weight(.semibold)).frame(minWidth: 48, minHeight: 48)
                }
                .padding(.horizontal, FS.space.s4)
                ScrollView {
                    VStack(spacing: FS.space.s4) {
                        VStack(spacing: FS.space.s4) {
                            HStack(spacing: 12) {
                                Text(String(deck.orgName.prefix(1)).uppercased()).font(.system(size: 22, weight: .bold, design: .rounded)).foregroundColor(c.onPrimary)
                                    .frame(width: 52, height: 52).background(c.primaryFill).clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(deck.orgName).font(Font.system(.title3).weight(.bold)).foregroundColor(Color(red: 0.08, green: 0.08, blue: 0.06))
                                    Text(deck.shortDescription).font(DeskFont.secondary).foregroundColor(Color(red: 0.33, green: 0.32, blue: 0.29)).lineLimit(2)
                                }
                                Spacer(minLength: 0)
                            }
                            Label(String(localized: "Call us"), systemImage: "phone.fill").font(Font.system(.title3).weight(.semibold)).foregroundColor(c.onPrimary)
                                .frame(maxWidth: .infinity, minHeight: 56).background(c.primaryFill).clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                            slides
                        }
                        .padding(FS.space.s4)
                        .background(Color(red: 0.99, green: 0.99, blue: 0.97))
                        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).stroke(c.border, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                        Text("Nothing here is live until you publish.").font(DeskFont.secondary).foregroundColor(c.textMuted)
                    }
                    .padding(FS.space.s4).fsReadingColumn()
                }
            }
        }
    }

    @ViewBuilder
    private var slides: some View {
        let slide = deck.slides[page]
        VStack(spacing: 10) {
            SlideCanvas(slide: slide, theme: deck.theme)
            if slide.layout == .form, let consent = slide.fields.first(where: { $0.kind == .consent }) {
                HStack(spacing: 10) {
                    Image(systemName: "square").font(.system(size: 20)).foregroundColor(Color(red: 0.33, green: 0.32, blue: 0.29))
                    Text(consent.label).font(DeskFont.secondary).foregroundColor(Color(red: 0.08, green: 0.08, blue: 0.06))
                    Spacer(minLength: 0)
                }
                .frame(minHeight: 44)
            }
            HStack {
                pagerArrow("chevron.left", page > 0) { page -= 1 }
                Spacer()
                Text("\(page + 1) / \(deck.slides.count)").font(DeskFont.secondary.monospacedDigit()).foregroundColor(Color(red: 0.33, green: 0.32, blue: 0.29))
                Spacer()
                pagerArrow("chevron.right", page < deck.slides.count - 1) { page += 1 }
            }
            .accessibilityElement(children: .contain)
        }
    }

    private func pagerArrow(_ icon: String, _ enabled: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: icon).font(.system(size: 16, weight: .bold)).foregroundColor(Color(red: 0.08, green: 0.08, blue: 0.06).opacity(enabled ? 1 : 0.25))
                .frame(width: 48, height: 48).background(Color.black.opacity(0.05)).clipShape(Circle())
        }
        .disabled(!enabled)
    }
}
