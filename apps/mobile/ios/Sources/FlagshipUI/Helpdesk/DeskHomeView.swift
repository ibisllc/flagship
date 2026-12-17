import SwiftUI

/// The rep's desk: one big way in or out of the shift, and what the queue looks like right now.
struct DeskHomeView: View {
    var desk: HelpdeskDesk
    @Environment(\.colorScheme) private var scheme

    init(desk: HelpdeskDesk) { self.desk = desk }

    var body: some View {
        let c = FSColors.scheme(scheme)
        FSScreen {
            if let s = desk.snapshot {
                ScrollView {
                    VStack(alignment: .leading, spacing: FS.space.s5) {
                        header(s, c)
                        clockCard(s, c)
                        queueCard(s, c)
                        teamCard(s, c)
                    }
                    .padding(FS.space.s4)
                    .fsReadingColumn()
                }
            } else {
                ProgressView()
            }
        }
    }

    private func header(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        HStack(spacing: FS.space.s3) {
            Avatar(name: s.me.name, size: 44, tint: c.accent)
            VStack(alignment: .leading, spacing: 2) {
                Text(s.deckName).font(FS.font.h4()).foregroundColor(c.text)
                Text(s.me.name).font(FS.font.bodySm()).foregroundColor(c.textMuted)
            }
            Spacer()
            FSPill(s.me.state.label, kind: s.me.state.pill)
        }
        .padding(.top, FS.space.s2)
    }

    private func clockCard(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let on = s.clockedInAt != nil
        return VStack(alignment: .leading, spacing: FS.space.s4) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(on ? String(localized: "You are on shift") : String(localized: "You are off shift"))
                        .font(FS.font.h3()).foregroundColor(on ? c.onPrimary : c.text)
                    Text(on ? String(localized: "Calls ring this phone, one at a time.") : String(localized: "Clock in and calls start ringing this phone."))
                        .font(FS.font.body()).foregroundColor(on ? c.onPrimary.opacity(0.8) : c.textMuted)
                }
                Spacer()
            }
            if let at = s.clockedInAt, let m = s.me.shiftMinutes {
                HStack(spacing: FS.space.s5) {
                    stat(String(localized: "Since"), at, c, inverted: true)
                    stat(String(localized: "On shift"), "\(m / 60) h \(String(format: "%02d", m % 60))", c, inverted: true)
                }
            }
            Button { Task { await desk.toggleClock() } } label: {
                Text(on ? String(localized: "Clock out") : String(localized: "Clock in"))
                    .font(FS.font.scaled(17, weight: .semibold))
                    .frame(maxWidth: .infinity, minHeight: 52)
                    .background(on ? c.onPrimary.opacity(0.14) : c.primaryFill)
                    .foregroundColor(on ? c.onPrimary : c.onPrimary)
                    .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            }
            .buttonStyle(FSPressStyle())
            .accessibilityIdentifier("desk-clock-button")
            Text("Your own Flagship account stops ringing while you are on shift.")
                .font(FS.font.bodySm()).foregroundColor(on ? c.onPrimary.opacity(0.75) : c.textMuted)
        }
        .padding(FS.space.s5)
        .background(
            on ? AnyShapeStyle(LinearGradient(colors: [c.primaryFill, c.primaryFill.opacity(0.78)], startPoint: .topLeading, endPoint: .bottomTrailing))
               : AnyShapeStyle(c.surface)
        )
        .overlay(RoundedRectangle(cornerRadius: FS.radius.lg, style: .continuous).stroke(on ? Color.clear : c.border, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: FS.radius.lg, style: .continuous))
    }

    private func queueCard(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let q = s.queue
        return VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "The queue"))
            FSCard {
                HStack(alignment: .bottom) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(q.waiting)").font(.system(size: 56, weight: .bold, design: .rounded)).foregroundColor(c.text)
                        Text(q.waiting == 1 ? String(localized: "person waiting") : String(localized: "people waiting"))
                            .font(FS.font.body()).foregroundColor(c.textMuted)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(DeskTime.clock(q.longestWaitSeconds)).font(.system(size: 28, weight: .semibold, design: .rounded).monospacedDigit())
                            .foregroundColor(q.longestWaitSeconds > 90 ? c.warning : c.text)
                        Text("longest wait").font(FS.font.bodySm()).foregroundColor(c.textMuted)
                    }
                }
                Divider().overlay(c.border)
                HStack {
                    stat(String(localized: "Free"), "\(q.repsAvailable)", c)
                    Spacer()
                    stat(String(localized: "On a call"), "\(q.repsOnCall)", c)
                    Spacer()
                    stat(String(localized: "Answered today"), "\(q.answeredToday)", c)
                    Spacer()
                    stat(String(localized: "Missed"), "\(q.missedToday)", c)
                }
                Text(String(format: String(localized: "Open until %@"), q.opensUntil)).font(FS.font.bodySm()).foregroundColor(c.textMuted)
            }
        }
    }

    private func teamCard(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            FSSectionLabel(String(localized: "On shift now"))
            DeskListCard {
                ForEach(Array(s.team.enumerated()), id: \.element.id) { i, r in
                    HStack(spacing: FS.space.s3) {
                        Avatar(name: r.name, size: 34, tint: r.state == .clockedOut ? c.textMuted : c.accent)
                        Text(r.name).font(FS.font.body()).foregroundColor(c.text)
                        Spacer()
                        FSPill(r.state.label, kind: r.state.pill)
                    }
                    .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3)
                    if i < s.team.count - 1 { Divider().overlay(c.border).padding(.leading, 64) }
                }
            }
        }
    }

    private func stat(_ label: String, _ value: String, _ c: FSColors, inverted: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(FS.font.scaled(20, weight: .semibold, design: .rounded)).foregroundColor(inverted ? c.onPrimary : c.text)
            Text(label).font(FS.font.bodySm()).foregroundColor(inverted ? c.onPrimary.opacity(0.75) : c.textMuted)
        }
    }
}

struct Avatar: View {
    let name: String
    let size: CGFloat
    let tint: Color
    var body: some View {
        let initials = name.split(separator: " ").prefix(2).compactMap { $0.first.map(String.init) }.joined().uppercased()
        Text(initials)
            .font(.system(size: size * 0.38, weight: .semibold, design: .rounded))
            .foregroundColor(tint)
            .frame(width: size, height: size)
            .background(tint.opacity(0.14))
            .clipShape(Circle())
            .accessibilityHidden(true)
    }
}

extension RepState {
    var label: String {
        switch self {
        case .available: return String(localized: "Free")
        case .onCall: return String(localized: "On a call")
        case .clockedOut: return String(localized: "Off shift")
        }
    }
    var pill: FSPillKind {
        switch self {
        case .available: return .online
        case .onCall: return .pending
        case .clockedOut: return .idle
        }
    }
}

extension HelpdeskSnapshot {
    var deckName: String { deck.orgName }
}
