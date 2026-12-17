import SwiftUI

enum AdminTab: String, CaseIterable, Identifiable {
    case calls, clocked
    var id: String { rawValue }
    var label: String {
        switch self {
        case .calls: return String(localized: "Calls by rep")
        case .clocked: return String(localized: "Who was clocked in")
        }
    }
}

/// What an admin sees (docs/voici-helpdesk.md §6, §10): every call and which rep's phone took it, and who was clocked
/// in when. A rep sees only their own calls and their own shifts.
struct DeskAdminView: View {
    var desk: HelpdeskDesk
    @State var tab: AdminTab = .calls
    @Environment(\.colorScheme) private var scheme

    init(desk: HelpdeskDesk, tab: AdminTab = .calls) { self.desk = desk; _tab = State(initialValue: tab) }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            if let s = desk.snapshot {
                ScrollView {
                    VStack(alignment: .leading, spacing: FS.space.s5) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(String(localized: "Your team")).font(FS.font.h2()).foregroundColor(c.text)
                            Text(s.day).font(FS.font.body()).foregroundColor(c.textMuted)
                        }
                        Picker("", selection: $tab) { ForEach(AdminTab.allCases) { Text($0.label).tag($0) } }.pickerStyle(.segmented)
                        if tab == .calls { calls(s, c) } else { clocked(s, c) }
                    }
                    .padding(FS.space.s4).fsReadingColumn()
                }
            }
        }
    }

    // MARK: calls

    private func calls(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let answered = s.queue.answeredToday, missed = s.queue.missedToday
        return VStack(alignment: .leading, spacing: FS.space.s5) {
            HStack(spacing: FS.space.s3) {
                tile("\(answered + missed)", String(localized: "Calls today"), c.text, c)
                tile("\(answered)", String(localized: "Answered"), c.success, c)
                tile("\(missed)", String(localized: "Missed"), missed > 0 ? c.warning : c.text, c)
            }
            VStack(alignment: .leading, spacing: FS.space.s3) {
                FSSectionLabel(String(localized: "By rep"))
                DeskListCard {
                    ForEach(Array(s.timesheet.enumerated()), id: \.element.id) { i, r in
                        let total = max(1, r.answered + r.missed)
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: FS.space.s3) {
                                Avatar(name: r.repName, size: 32, tint: c.accent)
                                Text(r.repName).font(FS.font.body()).foregroundColor(c.text)
                                Spacer()
                                Text("\(r.answered)").font(FS.font.scaled(17, weight: .semibold, design: .rounded)).foregroundColor(c.text)
                                if r.missed > 0 { Text("+\(r.missed)").font(FS.font.scaled(13, weight: .semibold)).foregroundColor(c.warning) }
                            }
                            GeometryReader { g in
                                HStack(spacing: 2) {
                                    Capsule().fill(c.accent).frame(width: g.size.width * CGFloat(r.answered) / CGFloat(total))
                                    if r.missed > 0 { Capsule().fill(c.warning.opacity(0.7)) }
                                }
                            }
                            .frame(height: 6)
                        }
                        .padding(FS.space.s4)
                        if i < s.timesheet.count - 1 { Divider().overlay(c.border) }
                    }
                }
            }
            VStack(alignment: .leading, spacing: FS.space.s3) {
                FSSectionLabel(String(localized: "Latest calls"))
                DeskListCard {
                    ForEach(Array(s.calls.enumerated()), id: \.element.id) { i, call in
                        HStack(spacing: FS.space.s3) {
                            Image(systemName: call.outcome == .answered ? (call.video ? "video.fill" : "phone.fill") : "phone.arrow.down.left")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundColor(call.outcome == .answered ? c.success : c.warning)
                                .frame(width: 32, height: 32).background((call.outcome == .answered ? c.successWash : c.warningWash)).clipShape(Circle())
                            VStack(alignment: .leading, spacing: 2) {
                                Text(call.caller).font(FS.font.body()).foregroundColor(c.text).lineLimit(1)
                                Text(call.outcome == .answered ? String(format: String(localized: "%@ · %@"), call.repName, DeskTime.clock(call.seconds))
                                                               : (call.outcome == .missed ? String(format: String(localized: "Missed on %@'s phone"), call.repName)
                                                                                          : String(format: String(localized: "Declined by %@"), call.repName)))
                                    .font(FS.font.bodySm()).foregroundColor(c.textMuted).lineLimit(1)
                            }
                            Spacer()
                            Text(call.time).font(FS.font.bodySm().monospacedDigit()).foregroundColor(c.textMuted)
                        }
                        .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3)
                        if i < s.calls.count - 1 { Divider().overlay(c.border).padding(.leading, 60) }
                    }
                }
            }
            FSSecondaryButton(String(localized: "Export as CSV"), block: true) {}
        }
    }

    // MARK: clocked in

    private func clocked(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let from = 7.0, to = 19.0
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            Text("Who was clocked in, and when. It shows who was on shift and which rings they answered, not who was looking at the phone.")
                .font(FS.font.bodySm()).foregroundColor(c.textMuted)
            FSCard(padding: FS.space.s4) {
                VStack(spacing: FS.space.s4) {
                    ForEach(s.timesheet) { r in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(r.repName).font(FS.font.scaled(14, weight: .semibold)).foregroundColor(c.text)
                                Spacer()
                                Text(hours(r)).font(FS.font.bodySm().monospacedDigit()).foregroundColor(c.textMuted)
                            }
                            GeometryReader { g in
                                ZStack(alignment: .leading) {
                                    Capsule().fill(c.surfaceSunken)
                                    ForEach(Array(r.spans.enumerated()), id: \.offset) { _, sp in
                                        let x = g.size.width * CGFloat((sp.from - from) / (to - from))
                                        let w = g.size.width * CGFloat((sp.to - sp.from) / (to - from))
                                        Capsule().fill(sp.endedBySystem ? c.warning : c.accent).frame(width: w).offset(x: x)
                                    }
                                }
                            }
                            .frame(height: 12)
                        }
                    }
                    HStack {
                        ForEach([7, 10, 13, 16, 19], id: \.self) { h in
                            Text(String(format: "%02d", h)).font(FS.font.scaled(10).monospacedDigit()).foregroundColor(c.textMuted)
                            if h != 19 { Spacer() }
                        }
                    }
                    HStack(spacing: FS.space.s4) {
                        legend(c.accent, String(localized: "Clocked in"), c)
                        legend(c.warning, String(localized: "Ended by the system"), c)
                        Spacer()
                    }
                }
            }
            FSSecondaryButton(String(localized: "Export as CSV"), block: true) {}
        }
    }

    private func hours(_ r: HelpdeskTimesheetRow) -> String {
        let h = r.spans.reduce(0.0) { $0 + ($1.to - $1.from) }
        return String(format: "%d h %02d", Int(h), Int((h - Double(Int(h))) * 60))
    }

    private func legend(_ color: Color, _ text: String, _ c: FSColors) -> some View {
        HStack(spacing: 6) {
            Capsule().fill(color).frame(width: 14, height: 6)
            Text(text).font(FS.font.bodySm()).foregroundColor(c.textMuted)
        }
    }

    private func tile(_ value: String, _ label: String, _ tint: Color, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(size: 28, weight: .bold, design: .rounded)).foregroundColor(tint)
            Text(label).font(FS.font.bodySm()).foregroundColor(c.textMuted)
        }
        .padding(FS.space.s4).frame(maxWidth: .infinity, alignment: .leading)
        .background(c.surface)
        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(c.border, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
    }
}
