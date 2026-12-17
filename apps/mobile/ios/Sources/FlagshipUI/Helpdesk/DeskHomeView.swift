import SwiftUI

/// The person's desk (fix-list "Home"): who is waiting, whether they are working, who to call back, and the team.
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
                        if s.queue.waiting > 0 { waiting(s, c) }
                        status(s, c)
                        if !s.callbacks.isEmpty { callbacks(s, c) }
                        team(s, c)
                    }
                    .padding(.horizontal, FS.space.s4).padding(.bottom, FS.space.s6)
                    .fsReadingColumn()
                }
            } else {
                ProgressView()
            }
        }
    }

    private func header(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(s.deckName).font(DeskFont.title).foregroundColor(c.text)
            Text(s.me.name).font(DeskFont.secondary).foregroundColor(c.textMuted)
        }
    }

    private func waiting(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let q = s.queue
        let line = q.waiting == 1
            ? String(format: String(localized: "1 person waiting. Longest %@"), DeskTime.clock(q.longestWaitSeconds))
            : String(format: String(localized: "%lld people waiting. Longest %@"), q.waiting, DeskTime.clock(q.longestWaitSeconds))
        return HStack(alignment: .top, spacing: FS.space.s3) {
            Image(systemName: "hourglass").font(.system(size: 18, weight: .semibold)).foregroundColor(c.warning).padding(.top, 2)
            VStack(alignment: .leading, spacing: 2) {
                Text(line).font(Font.system(.callout).weight(.semibold)).foregroundColor(c.text)
                if let r = q.ringing { Text(String(format: String(localized: "Ringing now: %@"), r)).font(DeskFont.secondary).foregroundColor(c.textMuted) }
            }
            Spacer(minLength: 0)
        }
        .padding(FS.space.s4)
        .background(c.warningWash)
        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(c.warning.opacity(0.35), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
    }

    private func status(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let on = s.clockedInAt != nil
        return VStack(alignment: .leading, spacing: FS.space.s3) {
            HStack(spacing: FS.space.s3) {
                Circle().fill(on ? c.success : c.textMuted).frame(width: 10, height: 10)
                VStack(alignment: .leading, spacing: 2) {
                    Text(on ? String(localized: "You’re ready. Your phone will ring.") : String(localized: "You’re not working. Start work and your phone will ring."))
                        .font(Font.system(.callout).weight(.semibold)).foregroundColor(c.text)
                    if let at = s.clockedInAt, let m = s.me.shiftMinutes {
                        Text(String(format: String(localized: "Working since %@ · %lld h %02lld"), at, m / 60, m % 60))
                            .font(DeskFont.secondary).foregroundColor(c.textMuted)
                    }
                }
                Spacer(minLength: 0)
            }
            DeskButton(title: on ? String(localized: "Stop work") : String(localized: "Start work"), kind: on ? .secondary : .primary) {
                Task { await desk.toggleClock() }
            }
            .accessibilityIdentifier("desk-clock-button")
            Text("Your personal calls will not ring until you stop work.").font(DeskFont.secondary).foregroundColor(c.textMuted)
        }
        .padding(FS.space.s4)
        .background(c.surface)
        .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(c.border, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
    }

    private func callbacks(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "To call back"))
            DeskListCard {
                ForEach(Array(s.callbacks.enumerated()), id: \.element.id) { i, b in
                    HStack(spacing: FS.space.s3) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(b.name).font(DeskFont.body).foregroundColor(c.text)
                            Text("\(b.reason) · \(b.ago)").font(DeskFont.secondary).foregroundColor(c.textMuted)
                        }
                        Spacer(minLength: 0)
                        Image(systemName: "phone.fill").font(.system(size: 16, weight: .semibold)).foregroundColor(c.onPrimary)
                            .frame(width: 48, height: 48).background(c.primaryFill).clipShape(Circle())
                            .accessibilityLabel(String(format: String(localized: "Call back %@"), b.name))
                    }
                    .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s2)
                    if i < s.callbacks.count - 1 { Divider().overlay(c.border) }
                }
            }
        }
    }

    private func team(_ s: HelpdeskSnapshot, _ c: FSColors) -> some View {
        let sorted = s.team.sorted { ($0.state == .clockedOut ? 1 : 0) < ($1.state == .clockedOut ? 1 : 0) }
        return VStack(alignment: .leading, spacing: FS.space.s3) {
            DeskSection(title: String(localized: "Your team"))
            DeskListCard {
                ForEach(Array(sorted.enumerated()), id: \.element.id) { i, r in
                    HStack(spacing: FS.space.s3) {
                        Avatar(name: r.name, size: 36, tint: r.state == .clockedOut ? c.textMuted : c.accent)
                        Text(r.name).font(DeskFont.body).foregroundColor(r.state == .clockedOut ? c.textMuted : c.text)
                        Spacer()
                        FSPill(r.state.label, kind: r.state.pill)
                    }
                    .padding(.horizontal, FS.space.s4).padding(.vertical, FS.space.s3).frame(minHeight: 56)
                    if i < sorted.count - 1 { Divider().overlay(c.border).padding(.leading, 64) }
                }
            }
        }
    }
}
