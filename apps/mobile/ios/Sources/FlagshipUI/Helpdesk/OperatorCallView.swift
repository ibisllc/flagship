import SwiftUI

enum OperatorTab: String, CaseIterable, Identifiable {
    case script, slides, form, notes
    var id: String { rawValue }
    var label: String {
        switch self {
        case .script: return String(localized: "Script")
        case .slides: return String(localized: "Slides")
        case .form: return String(localized: "Form")
        case .notes: return String(localized: "Notes")
        }
    }
}

/// Who typed what in the form the caller sees.
enum FieldOrigin: Equatable { case waiting, typedByPerson(String), sentByCaller(String) }

/// The staff screen during a call (fix-list "Call screen"): a compact header, one row of three labelled controls, a fixed
/// line saying what the caller sees right now, then the script, the slides, the form and the notes.
struct OperatorCallView: View {
    let deck: HelpdeskDeck
    let caller: HelpdeskCaller
    @State var tab: OperatorTab
    /// The slide being previewed, and the slide the caller has (nil: none yet).
    @State var preview: Int
    @State var shown: Int?
    @State var stepIndex: Int
    @State var stepNote: String?
    @State var fields: [String: FieldOrigin]
    @State var muted = false
    @State var videoOn: Bool
    @State var outcome: Int?
    @State var callBackWhen: Int?
    @State private var note: String
    @State private var saved: Bool
    @Environment(\.colorScheme) private var scheme

    init(deck: HelpdeskDeck, caller: HelpdeskCaller, tab: OperatorTab = .script, preview: Int = 0, shown: Int? = nil, stepIndex: Int = 1,
         stepNote: String? = nil, fields: [String: FieldOrigin] = [:], videoOn: Bool = false, outcome: Int? = nil, callBackWhen: Int? = nil,
         note: String = "", saved: Bool = false) {
        self.deck = deck; self.caller = caller
        _tab = State(initialValue: tab); _preview = State(initialValue: preview); _shown = State(initialValue: shown)
        _stepIndex = State(initialValue: stepIndex); _stepNote = State(initialValue: stepNote); _fields = State(initialValue: fields)
        _videoOn = State(initialValue: videoOn); _outcome = State(initialValue: outcome); _callBackWhen = State(initialValue: callBackWhen)
        _note = State(initialValue: note); _saved = State(initialValue: saved)
    }

    private var first: String { caller.name?.split(separator: " ").first.map(String.init) ?? String(localized: "the caller") }

    var body: some View {
        let c = FSColors.scheme(scheme)
        let outer = scheme
        ZStack {
            Color(red: 0.03, green: 0.09, blue: 0.11).ignoresSafeArea()
            VStack(spacing: 0) {
                header
                controls
                VStack(spacing: 0) {
                    Picker("", selection: $tab) { ForEach(OperatorTab.allCases) { Text($0.label).tag($0) } }
                        .pickerStyle(.segmented).padding(.horizontal, FS.space.s4).padding(.top, FS.space.s4)
                    seesLine(c).padding(.horizontal, FS.space.s4).padding(.top, FS.space.s3)
                    ScrollView {
                        Group {
                            switch tab {
                            case .script: script(c)
                            case .slides: slides(c)
                            case .form: form(c)
                            case .notes: notes(c)
                            }
                        }
                        .padding(.horizontal, FS.space.s4).padding(.top, FS.space.s3).padding(.bottom, FS.space.s6)
                        .fsReadingColumn()
                    }
                    if tab == .slides {
                        DeskButton(title: String(format: String(localized: "Show to %@"), first), icon: "paperplane.fill", enabled: shown != preview) { shown = preview }
                            .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3).fsReadingColumn()
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(UnevenRoundedRectangle(topLeadingRadius: 20, topTrailingRadius: 20).fill(c.bg).ignoresSafeArea(edges: .bottom))
                .environment(\.colorScheme, outer)
            }
        }
        .preferredColorScheme(.dark)
    }

    // MARK: header and controls

    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(caller.name ?? String(localized: "Anonymous caller")).font(Font.system(.title3).weight(.semibold)).foregroundColor(.white)
                HStack(spacing: 6) {
                    Circle().fill(Color(red: 0.30, green: 0.87, blue: 0.50)).frame(width: 8, height: 8)
                    Text(verbatim: "06:12").font(DeskFont.secondary.monospacedDigit()).foregroundColor(.white.opacity(0.9))
                    Text("· \(caller.place)").font(DeskFont.secondary).foregroundColor(.white.opacity(0.7))
                }
            }
            Spacer()
        }
        .padding(.horizontal, FS.space.s4).padding(.vertical, 12)
        .frame(minHeight: 72)
        .modifier(VideoArea(on: videoOn && (tab == .script || tab == .notes)))
    }

    private struct VideoArea: ViewModifier {
        let on: Bool
        func body(content: Content) -> some View {
            VStack(spacing: 0) {
                content
                if on {
                    ZStack(alignment: .bottomTrailing) {
                        LinearGradient(colors: [Color(red: 0.05, green: 0.30, blue: 0.32), Color(red: 0.03, green: 0.12, blue: 0.14)], startPoint: .topLeading, endPoint: .bottomTrailing)
                        Image(systemName: "person.fill").font(.system(size: 64)).foregroundColor(.white.opacity(0.22)).frame(maxWidth: .infinity, maxHeight: .infinity)
                        RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.white.opacity(0.14)).frame(width: 52, height: 70)
                            .overlay(Image(systemName: "person.crop.circle").foregroundColor(.white.opacity(0.7)))
                            .padding(10)
                    }
                    .frame(height: 120).clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous)).padding(.horizontal, FS.space.s4)
                }
            }
        }
    }

    private var controls: some View {
        HStack(spacing: 10) {
            control(muted ? "mic.slash.fill" : "mic.fill", muted ? String(localized: "Muted") : String(localized: "Mute"), off: muted) { muted.toggle() }
            control(videoOn ? "video.fill" : "video.slash.fill", videoOn ? String(localized: "Camera on") : String(localized: "Camera off"), off: !videoOn) { videoOn.toggle() }
            Button {} label: {
                VStack(spacing: 4) {
                    Image(systemName: "phone.down.fill").font(.system(size: 18, weight: .semibold))
                    Text("End call").font(Font.system(.footnote).weight(.semibold))
                }
                .foregroundColor(.white).frame(maxWidth: .infinity, minHeight: 56)
                .background(Color(red: 0.84, green: 0.24, blue: 0.24)).clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
        }
        .padding(.horizontal, FS.space.s4).padding(.vertical, 12)
    }

    private func control(_ icon: String, _ label: String, off: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Image(systemName: icon).font(.system(size: 18, weight: .semibold))
                Text(label).font(Font.system(.footnote).weight(.semibold))
            }
            .foregroundColor(off ? .black : .white).frame(maxWidth: .infinity, minHeight: 56)
            .background(off ? Color.white : Color.white.opacity(0.14)).clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
    }

    // MARK: the fixed line

    private func seesLine(_ c: FSColors) -> some View {
        HStack(spacing: 8) {
            Image(systemName: shown == nil ? "eye.slash" : "dot.radiowaves.left.and.right").font(.system(size: 14, weight: .semibold))
                .foregroundColor(shown == nil ? c.textMuted : c.primary)
            Text(shown.map { String(format: String(localized: "%@ sees: slide %lld, “%@”"), first, $0 + 1, deck.slides[$0].title) } ?? String(format: String(localized: "%@ sees: nothing yet"), first))
                .font(DeskFont.secondary).foregroundColor(c.text).lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).frame(minHeight: 40)
        .background(c.surfaceSunken).clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
    }

    // MARK: script

    private func script(_ c: FSColors) -> some View {
        let step = deck.script[min(stepIndex, deck.script.count - 1)]
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            Text(String(format: String(localized: "Step %lld of %lld"), stepIndex + 1, deck.script.count)).font(DeskFont.label).foregroundColor(c.textMuted)
            Text("“\(step.text)”").font(.system(size: 24, weight: .semibold, design: .rounded)).foregroundColor(c.text)
                .fixedSize(horizontal: false, vertical: true)
            if let sid = step.slideId, let idx = deck.slides.firstIndex(where: { $0.id == sid }) {
                Label(String(format: String(localized: "Goes with “%@”"), deck.slides[idx].title), systemImage: "rectangle.on.rectangle")
                    .font(DeskFont.secondary).foregroundColor(c.textMuted)
            }
            if let n = stepNote {
                Label(n, systemImage: "info.circle").font(DeskFont.secondary).foregroundColor(c.primary)
            }
            HStack(spacing: FS.space.s3) {
                DeskButton(title: String(localized: "Back"), kind: .secondary) { stepIndex = max(0, stepIndex - 1); stepNote = nil }
                DeskButton(title: String(localized: "Next step")) {
                    stepIndex = min(deck.script.count - 1, stepIndex + 1)
                    let next = deck.script[stepIndex]
                    if let sid = next.slideId, let idx = deck.slides.firstIndex(where: { $0.id == sid }) {
                        shown = idx; preview = idx
                        stepNote = String(format: String(localized: "This step showed “%@” to %@."), deck.slides[idx].title, first)
                    } else { stepNote = nil }
                }
            }
        }
    }

    // MARK: slides

    private func slides(_ c: FSColors) -> some View {
        let slide = deck.slides[min(preview, deck.slides.count - 1)]
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            SlideCanvas(slide: slide, theme: deck.theme)
            HStack {
                arrow("chevron.left", String(localized: "Previous slide")) { preview = max(0, preview - 1) }
                Spacer()
                Text("\(preview + 1) / \(deck.slides.count)").font(DeskFont.secondary.monospacedDigit()).foregroundColor(c.textMuted)
                Spacer()
                arrow("chevron.right", String(localized: "Next slide")) { preview = min(deck.slides.count - 1, preview + 1) }
            }
        }
    }

    private func arrow(_ icon: String, _ label: String, _ action: @escaping () -> Void) -> some View {
        let c = FSColors.scheme(scheme)
        return Button(action: action) {
            Image(systemName: icon).font(.system(size: 16, weight: .bold)).foregroundColor(c.text)
                .frame(width: 48, height: 48).background(c.surface).overlay(Circle().stroke(c.border, lineWidth: 1)).clipShape(Circle())
        }
        .accessibilityLabel(label)
    }

    // MARK: form (what the caller fills in)

    private func form(_ c: FSColors) -> some View {
        let slide = deck.slides.first { $0.layout == .form }
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            if let slide {
                let formIndex = deck.slides.firstIndex { $0.id == slide.id }
                DeskButton(title: String(format: String(localized: "Show form to %@"), first), icon: "paperplane.fill", enabled: shown != formIndex) { shown = formIndex }
                DeskListCard {
                    ForEach(Array(slide.fields.enumerated()), id: \.element.id) { i, f in
                        let state = fields[f.id] ?? .waiting
                        VStack(alignment: .leading, spacing: 8) {
                            Text(f.label).font(DeskFont.label).foregroundColor(c.text)
                            switch state {
                            case .waiting:
                                Text("Waiting for \(first)").font(DeskFont.secondary).foregroundColor(c.textMuted)
                                if f.kind != .consent { DeskButton(title: String(localized: "Type for caller"), kind: .secondary, block: false) {} }
                            case .typedByPerson(let v):
                                Text(v).font(DeskFont.body).foregroundColor(c.text)
                                Text("You typed this. \(first) must check it").font(DeskFont.secondary).foregroundColor(c.warning)
                                DeskButton(title: String(localized: "Change"), kind: .secondary, block: false) {}
                            case .sentByCaller(let v):
                                Text(v).font(DeskFont.body).foregroundColor(c.text)
                                Label("\(first) sent this", systemImage: "checkmark.circle.fill").font(DeskFont.secondary).foregroundColor(c.success)
                            }
                        }
                        .padding(FS.space.s4)
                        if i < slide.fields.count - 1 { Divider().overlay(c.border) }
                    }
                }
                Text("The caller can change anything you type, and only they send the form.").font(DeskFont.secondary).foregroundColor(c.textMuted)
            } else {
                Text("This page has no form slide yet.").font(DeskFont.body).foregroundColor(c.textMuted)
            }
        }
    }

    // MARK: notes (after the call)

    private func notes(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            Label(String(localized: "Only you see this. The caller never does."), systemImage: "eye.slash").font(DeskFont.secondary).foregroundColor(c.textMuted)
            DeskSection(title: String(localized: "How did it go?"))
            HStack(spacing: 8) {
                ForEach(Array([String(localized: "Sold"), String(localized: "Call back"), String(localized: "Not sold")].enumerated()), id: \.offset) { i, t in
                    Button { outcome = i; if i != 1 { callBackWhen = nil } } label: {
                        Text(t).font(Font.system(.callout).weight(.semibold)).frame(maxWidth: .infinity, minHeight: 48)
                            .background(outcome == i ? c.primaryFill : c.surface).foregroundColor(outcome == i ? c.onPrimary : c.text)
                            .overlay(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous).stroke(outcome == i ? Color.clear : c.border, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
                    }
                }
            }
            if outcome == 1 {
                HStack(spacing: 8) {
                    ForEach(Array([String(localized: "Today"), String(localized: "Tomorrow"), String(localized: "Pick a day")].enumerated()), id: \.offset) { i, t in
                        Button { callBackWhen = i } label: {
                            Text(t).font(DeskFont.label).frame(maxWidth: .infinity, minHeight: 44)
                                .background(callBackWhen == i ? c.primary.opacity(0.14) : c.surfaceSunken).foregroundColor(callBackWhen == i ? c.primary : c.text)
                                .clipShape(Capsule())
                        }
                    }
                }
            }
            DeskSection(title: String(localized: "Note"))
            Text(note.isEmpty ? String(localized: "What did the caller want?") : note).font(DeskFont.body)
                .foregroundColor(note.isEmpty ? c.textMuted : c.text)
                .padding(12).frame(maxWidth: .infinity, minHeight: 92, alignment: .topLeading)
                .background(c.surface).overlay(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous).stroke(c.border, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
            if saved { Label(String(localized: "Saved"), systemImage: "checkmark").font(DeskFont.secondary).foregroundColor(c.success) }
        }
    }
}
