import SwiftUI

enum AdminTab: String, CaseIterable, Identifiable {
    case calls, hours
    var id: String { rawValue }
    var label: String { self == .calls ? String(localized: "Calls") : String(localized: "Hours") }
}

/// What an admin sees (fix-list "Calls and Hours"): every call and whose phone took it, and when each person worked.
struct DeskAdminView: View {
    var desk: HelpdeskDesk
    @State var tab: AdminTab
    @Environment(\.colorScheme) private var scheme

    init(desk: HelpdeskDesk, tab: AdminTab = .calls) { self.desk = desk; _tab = State(initialValue: tab) }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            if let s = desk.snapshot {
                ScrollView {
                    VStack(alignment: .leading, spacing: FS.space.s5) {
                        Text(String(localized: "Your team")).font(DeskFont.title).foregroundColor(c.text)
                        Picker("", selection: $tab) { ForEach(AdminTab.allCases) { Text($0.label).tag($0) } }.pickerStyle(.segmented)
                        if tab == .calls { calls(s, c) } else { hours(s, c) }
                    }
                    .padding(.horizontal, FS.space.s4).padding(.bottom, FS.space.s6).fsReadingColumn()
                }
            }
        }
    }

    // MARK: calls

    private func calls(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let maxTotal = CGFloat(max(1, s.timesheet.map { $0.answered + $0.missed }.max() ?? 1))
        return VStack(alignment: .leading, spacing: FS.space.s5) {
            VStack(alignment: .leading, spacing: FS.space.s3) {
                DeskSection(title: String(localized: "Today, by person"))
                DeskListCard {
                    ForEach(Array(s.timesheet.enumerated()), id: \.element.id) { i, r in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(alignment: .top) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(r.repName).font(DeskFont.body).foregroundColor(c.text)
                                    if r.missed > 0 { Text(String(format: String(localized: "%lld missed"), r.missed)).font(DeskFont.secondary).foregroundColor(c.warning) }
                                }
                                Spacer()
                                Text("\(r.answered + r.missed)").font(Font.system(.title3, design: .rounded).weight(.semibold)).foregroundColor(c.text)
                            }
                            GeometryReader { g in
                                let total = CGFloat(r.answered + r.missed) / maxTotal * g.size.width
                                HStack(spacing: 2) {
                                    Capsule().fill(c.accent).frame(width: total * CGFloat(r.answered) / CGFloat(max(1, r.answered + r.missed)))
                                    if r.missed > 0 { Capsule().fill(c.warning).frame(width: total * CGFloat(r.missed) / CGFloat(r.answered + r.missed)) }
                                    Spacer(minLength: 0)
                                }
                            }
                            .frame(height: 8)
                        }
                        .padding(FS.space.s4)
                        if i < s.timesheet.count - 1 { Divider().overlay(c.border) }
                    }
                }
            }
            callList(String(localized: "Today"), s.calls.filter { !$0.yesterday }, c)
            callList(String(localized: "Yesterday"), s.calls.filter { $0.yesterday }, c)
            DeskButton(title: String(localized: "Export as CSV"), kind: .secondary) {}
        }
    }

    @ViewBuilder
    private func callList(_ title: String, _ list: [HelpdeskCall], _ c: FSColors) -> some View {
        if !list.isEmpty {
            VStack(alignment: .leading, spacing: FS.space.s3) {
                DeskSection(title: title)
                DeskListCard {
                    ForEach(Array(list.enumerated()), id: \.element.id) { i, call in
                        HStack(spacing: FS.space.s3) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(call.caller).font(DeskFont.body).foregroundColor(c.text).lineLimit(1)
                                    if call.video { Image(systemName: "video.fill").font(.system(size: 12)).foregroundColor(c.textMuted) }
                                }
                                Text(detail(call)).font(DeskFont.secondary).foregroundColor(call.outcome == .answered ? c.textMuted : c.warning).lineLimit(2)
                            }
                            Spacer(minLength: 0)
                            if call.outcome != .answered, call.callerNumber != nil {
                                DeskButton(title: String(localized: "Call back"), icon: "phone.fill", kind: .secondary, block: false) {}
                            } else {
                                Text(call.time).font(DeskFont.secondary.monospacedDigit()).foregroundColor(c.textMuted)
                            }
                        }
                        .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3)
                        if i < list.count - 1 { Divider().overlay(c.border) }
                    }
                }
            }
        }
    }

    private func detail(_ call: HelpdeskCall) -> String {
        switch call.outcome {
        case .answered: return String(format: String(localized: "%@ · Lasted %lld min"), call.repName, max(1, Int((Double(call.seconds) / 60).rounded())))
        case .missed: return String(format: String(localized: "Missed · rang %@’s phone · %@"), call.repName, call.time)
        case .declined: return String(format: String(localized: "Declined by %@ · %@"), call.repName, call.time)
        }
    }

    // MARK: hours

    private func hours(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let from = 7.0, to = 19.0
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            HStack {
                Image(systemName: "chevron.left").font(.system(size: 15, weight: .bold)).foregroundColor(c.text).frame(width: 48, height: 48)
                Spacer()
                VStack(spacing: 0) {
                    Text(String(localized: "Today")).font(DeskFont.label).foregroundColor(c.text)
                    Text(s.day).font(DeskFont.secondary).foregroundColor(c.textMuted)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.system(size: 15, weight: .bold)).foregroundColor(c.border).frame(width: 48, height: 48)
            }
            .background(c.surface).overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(c.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            DeskListCard {
                ForEach(Array(s.timesheet.enumerated()), id: \.element.id) { i, r in
                    VStack(alignment: .leading, spacing: 8) {
                        Text(r.repName).font(DeskFont.body).foregroundColor(c.text)
                        timeline(r, s.nowHour, from, to, c)
                        ForEach(Array(r.spans.enumerated()), id: \.offset) { _, sp in
                            Text(range(sp)).font(DeskFont.secondary).foregroundColor(sp.endedBySystem ? c.warning : c.textMuted)
                        }
                    }
                    .padding(FS.space.s4)
                    if i < s.timesheet.count - 1 { Divider().overlay(c.border) }
                }
            }
            HStack {
                ForEach([7, 10, 13, 16, 19], id: \.self) { h in
                    Text(String(format: "%02d", h)).font(DeskFont.secondary.monospacedDigit()).foregroundColor(c.textMuted)
                    if h != 19 { Spacer() }
                }
            }
            .padding(.horizontal, FS.space.s4)
            HStack(spacing: 8) {
                Rectangle().fill(c.text).frame(width: 2, height: 14)
                Text(String(localized: "Now")).font(DeskFont.secondary).foregroundColor(c.textMuted)
                Spacer()
            }
            DeskButton(title: String(localized: "Export as CSV"), kind: .secondary) {}
        }
    }

    private func timeline(_ r: HelpdeskTimesheetRow, _ now: Double, _ from: Double, _ to: Double, _ c: FSColors) -> some View {
        GeometryReader { g in
            let x: (Double) -> CGFloat = { g.size.width * CGFloat(($0 - from) / (to - from)) }
            ZStack(alignment: .leading) {
                Capsule().fill(c.surfaceSunken)
                ForEach(Array(r.spans.enumerated()), id: \.offset) { _, sp in
                    let end = min(sp.to ?? now, now)
                    Capsule().fill(c.accent).frame(width: max(4, x(end) - x(sp.from))).offset(x: x(sp.from))
                    if sp.endedBySystem {
                        Capsule().fill(c.warning).frame(width: max(4, x(end) - x(max(sp.from, end - 0.4)))).offset(x: x(max(sp.from, end - 0.4)))
                    }
                }
                Rectangle().fill(c.text).frame(width: 2, height: 18).offset(x: x(now) - 1)
            }
        }
        .frame(height: 12)
    }

    private func range(_ sp: ShiftSpan) -> String {
        guard let end = sp.to else { return "\(DeskTime.hhmm(sp.from)) – " + String(localized: "now") }
        let base = "\(DeskTime.hhmm(sp.from)) – \(DeskTime.hhmm(end))"
        return sp.endedBySystem ? base + " · " + String(format: String(localized: "Ended automatically at %@"), DeskTime.hhmm(end)) : base
    }
}
