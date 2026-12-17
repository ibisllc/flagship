import SwiftUI

enum OperatorTab: String, CaseIterable, Identifiable {
    case script, notes, slides
    var id: String { rawValue }
    var label: String {
        switch self {
        case .script: return String(localized: "Script")
        case .notes: return String(localized: "Notes")
        case .slides: return String(localized: "Slides")
        }
    }
}

/// The rep's screen during a call (docs/voici-helpdesk.md §5, §8): the caller on top, then three tabs: the script, the
/// rep's own notes (the caller never sees them), and the slides the rep drives on the caller's page.
struct OperatorCallView: View {
    let deck: HelpdeskDeck
    let caller: HelpdeskCaller
    @State var tab: OperatorTab = .script
    @State var slideIndex = 0
    @State var stepIndex = 1
    @State var highlighted: String?
    @State var suggested = Set<String>()
    @State var muted = false
    @State var videoOn = true
    @State private var outcome = 0
    @State private var notes = "Wants the Family plan. Phone ends in 56."
    @Environment(\.colorScheme) private var scheme

    init(deck: HelpdeskDeck, caller: HelpdeskCaller, tab: OperatorTab = .script, slideIndex: Int = 0, highlighted: String? = nil, suggested: Set<String> = []) {
        self.deck = deck; self.caller = caller
        _tab = State(initialValue: tab); _slideIndex = State(initialValue: slideIndex)
        _highlighted = State(initialValue: highlighted); _suggested = State(initialValue: suggested)
    }

    var body: some View {
        let c = FSColors.scheme(scheme)
        VStack(spacing: 0) {
            top
            VStack(spacing: FS.space.s4) {
                Picker("", selection: $tab) {
                    ForEach(OperatorTab.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, FS.space.s4).padding(.top, FS.space.s4)
                ScrollView {
                    Group {
                        switch tab {
                        case .script: script(c)
                        case .notes: notesTab(c)
                        case .slides: slides(c)
                        }
                    }
                    .padding(.horizontal, FS.space.s4).padding(.bottom, FS.space.s6)
                    .fsReadingColumn()
                }
            }
            .background(c.bg)
            .clipShape(UnevenRoundedRectangle(topLeadingRadius: 22, topTrailingRadius: 22))
            .offset(y: -18).padding(.bottom, -18)
        }
        .background(Color(red: 0.03, green: 0.09, blue: 0.11).ignoresSafeArea())
    }

    // MARK: the caller

    private var top: some View {
        ZStack(alignment: .topLeading) {
            LinearGradient(colors: [Color(red: 0.04, green: 0.28, blue: 0.30), Color(red: 0.03, green: 0.09, blue: 0.11)], startPoint: .topLeading, endPoint: .bottomTrailing)
            if videoOn {
                Image(systemName: "person.fill").font(.system(size: 78)).foregroundColor(.white.opacity(0.22)).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            VStack(alignment: .leading) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(caller.name ?? String(localized: "Anonymous caller")).font(FS.font.h3()).foregroundColor(.white)
                        HStack(spacing: 6) {
                            Circle().fill(Color(red: 0.30, green: 0.87, blue: 0.50)).frame(width: 7, height: 7)
                            Text(verbatim: "06:12").font(FS.font.body().monospacedDigit()).foregroundColor(.white.opacity(0.85))
                            Text("· \(caller.place)").font(FS.font.body()).foregroundColor(.white.opacity(0.7))
                        }
                    }
                    Spacer()
                    selfTile
                }
                Spacer()
                HStack(spacing: 14) {
                    ctl(muted ? "mic.slash.fill" : "mic.fill", String(localized: "Mute"), on: muted) { muted.toggle() }
                    ctl(videoOn ? "video.fill" : "video.slash.fill", String(localized: "Video"), on: !videoOn) { videoOn.toggle() }
                    Spacer()
                    Button {} label: {
                        Label(String(localized: "End call"), systemImage: "phone.down.fill")
                            .font(FS.font.scaled(15, weight: .semibold)).foregroundColor(.white)
                            .padding(.horizontal, 18).frame(height: 44)
                            .background(Color(red: 0.86, green: 0.25, blue: 0.25)).clipShape(Capsule())
                    }
                }
            }
            .padding(FS.space.s4)
        }
        .frame(height: 252)
    }

    private var selfTile: some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.white.opacity(0.14))
            .frame(width: 64, height: 86)
            .overlay(Image(systemName: "person.crop.circle").font(.system(size: 26)).foregroundColor(.white.opacity(0.7)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(Color.white.opacity(0.25), lineWidth: 1))
    }

    private func ctl(_ icon: String, _ label: String, on: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: icon).font(.system(size: 17, weight: .semibold)).foregroundColor(on ? .black : .white)
                .frame(width: 44, height: 44).background(on ? Color.white : Color.white.opacity(0.16)).clipShape(Circle())
        }
        .accessibilityLabel(label)
    }

    // MARK: script

    private func script(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            ForEach(Array(deck.script.enumerated()), id: \.element.id) { i, step in
                let state = i < stepIndex ? 0 : (i == stepIndex ? 1 : 2)
                HStack(alignment: .top, spacing: FS.space.s3) {
                    ZStack {
                        Circle().fill(state == 0 ? c.success.opacity(0.14) : (state == 1 ? c.primaryFill : c.surfaceSunken)).frame(width: 28, height: 28)
                        if state == 0 { Image(systemName: "checkmark").font(.system(size: 12, weight: .bold)).foregroundColor(c.success) }
                        else { Text("\(i + 1)").font(FS.font.scaled(13, weight: .semibold)).foregroundColor(state == 1 ? c.onPrimary : c.textMuted) }
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        Text(step.text).font(state == 1 ? FS.font.h4() : FS.font.body())
                            .foregroundColor(state == 2 ? c.textMuted : c.text)
                        if state == 1, let sid = step.slideId, let idx = deck.slides.firstIndex(where: { $0.id == sid }) {
                            Button { slideIndex = idx; tab = .slides } label: {
                                Label(String(format: String(localized: "Show “%@”"), deck.slides[idx].title), systemImage: "rectangle.on.rectangle")
                                    .font(FS.font.scaled(13, weight: .semibold)).foregroundColor(c.primary)
                                    .padding(.horizontal, 12).frame(height: 32).background(c.primary.opacity(0.10)).clipShape(Capsule())
                            }
                        }
                    }
                    Spacer(minLength: 0)
                }
                .padding(state == 1 ? FS.space.s4 : 0)
                .background(state == 1 ? c.surface : Color.clear)
                .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(state == 1 ? c.border : Color.clear, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            }
            HStack {
                FSSecondaryButton(String(localized: "Back"), block: true) { stepIndex = max(0, stepIndex - 1) }
                FSPrimaryButton(String(localized: "Next step"), block: true) { stepIndex = min(deck.script.count - 1, stepIndex + 1) }
            }
            .padding(.top, FS.space.s2)
        }
        .padding(.top, FS.space.s2)
    }

    // MARK: notes (the rep's own form)

    private func notesTab(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            Label(String(localized: "Only you see this. The caller never does."), systemImage: "eye.slash")
                .font(FS.font.bodySm()).foregroundColor(c.textMuted)
            FSCard {
                Text("How did it go?").font(FS.font.caption()).foregroundColor(c.textMuted)
                HStack(spacing: 8) {
                    ForEach(Array([String(localized: "Sold"), String(localized: "Follow up"), String(localized: "Not now")].enumerated()), id: \.offset) { i, t in
                        Button { outcome = i } label: {
                            Text(t).font(FS.font.scaled(14, weight: .semibold)).frame(maxWidth: .infinity, minHeight: 40)
                                .background(outcome == i ? c.primaryFill : c.surfaceSunken)
                                .foregroundColor(outcome == i ? c.onPrimary : c.text)
                                .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
                        }
                    }
                }
                Text("Notes").font(FS.font.caption()).foregroundColor(c.textMuted).padding(.top, 4)
                Text(notes).font(FS.font.body()).foregroundColor(c.text)
                    .padding(12).frame(maxWidth: .infinity, minHeight: 92, alignment: .topLeading)
                    .background(c.surfaceSunken).clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
            }
            FSCard {
                Toggle(isOn: .constant(true)) { Text("Call back tomorrow").font(FS.font.body()) }.tint(c.accent)
            }
        }
        .padding(.top, FS.space.s2)
    }

    // MARK: slides

    private func slides(_ c: FSColors) -> some View {
        let slide = deck.slides[min(slideIndex, deck.slides.count - 1)]
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            HStack {
                Label(String(localized: "The caller sees this"), systemImage: "dot.radiowaves.left.and.right").font(FS.font.bodySm()).foregroundColor(c.primary)
                Spacer()
                Text("\(slideIndex + 1) / \(deck.slides.count)").font(FS.font.bodySm().monospacedDigit()).foregroundColor(c.textMuted)
            }
            SlideCanvas(slide: slide, theme: deck.theme, highlightedField: highlighted)
                .shadow(color: .black.opacity(0.10), radius: 10, y: 4)
            HStack(spacing: FS.space.s3) {
                roundCtl("chevron.left", String(localized: "Previous slide")) { slideIndex = max(0, slideIndex - 1); highlighted = nil }
                Spacer()
                ForEach(0..<deck.slides.count, id: \.self) { i in
                    Capsule().fill(i == slideIndex ? c.accent : c.border).frame(width: i == slideIndex ? 18 : 6, height: 6)
                }
                Spacer()
                roundCtl("chevron.right", String(localized: "Next slide")) { slideIndex = min(deck.slides.count - 1, slideIndex + 1); highlighted = nil }
            }
            if !slide.fields.isEmpty {
                FSSectionLabel(String(localized: "Help with the form"))
                DeskListCard {
                    ForEach(Array(slide.fields.enumerated()), id: \.element.id) { i, f in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(f.label).font(FS.font.body()).foregroundColor(c.text)
                                if f.required { Text(verbatim: "•").foregroundColor(c.accent) }
                                Spacer()
                                if f.kind == .consent { Text("Never prefilled").font(FS.font.bodySm()).foregroundColor(c.textMuted) }
                            }
                            if f.kind != .consent {
                                HStack(spacing: 8) {
                                    chip(highlighted == f.id ? String(localized: "Pointing") : String(localized: "Point at it"), icon: "scope", on: highlighted == f.id, c) {
                                        highlighted = highlighted == f.id ? nil : f.id
                                    }
                                    if let s = f.suggestion {
                                        chip(suggested.contains(f.id) ? String(format: String(localized: "Suggested: %@"), s) : String(format: String(localized: "Suggest “%@”"), s),
                                             icon: "sparkles", on: suggested.contains(f.id), c) {
                                            if suggested.contains(f.id) { suggested.remove(f.id) } else { suggested.insert(f.id) }
                                        }
                                    }
                                }
                            }
                        }
                        .padding(FS.space.s4)
                        if i < slide.fields.count - 1 { Divider().overlay(c.border) }
                    }
                }
                Text("The caller can change any suggestion, and only they send the form.").font(FS.font.bodySm()).foregroundColor(c.textMuted)
            }
        }
        .padding(.top, FS.space.s2)
    }

    private func roundCtl(_ icon: String, _ label: String, _ action: @escaping () -> Void) -> some View {
        let c = FSColors.scheme(scheme)
        return Button(action: action) {
            Image(systemName: icon).font(.system(size: 16, weight: .bold)).foregroundColor(c.text)
                .frame(width: 44, height: 44).background(c.surface).overlay(Circle().stroke(c.border, lineWidth: 1)).clipShape(Circle())
        }
        .accessibilityLabel(label)
    }

    private func chip(_ text: String, icon: String, on: Bool, _ c: FSColors, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(text, systemImage: icon).font(FS.font.scaled(13, weight: .semibold)).lineLimit(1)
                .padding(.horizontal, 12).frame(height: 34)
                .background(on ? c.primaryFill : c.surfaceSunken).foregroundColor(on ? c.onPrimary : c.text).clipShape(Capsule())
        }
    }
}
