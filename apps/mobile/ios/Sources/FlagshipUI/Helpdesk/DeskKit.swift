import SwiftUI

/// Shared pieces of the helpdesk screens (docs/helpdesk-screens/fix-list.md): sizes that stay readable (body 16,
/// secondary at least 14, touch targets 48), a heading with no decoration, and one button style.
enum DeskFont {
    static let body = Font.system(.callout)
    static let secondary = Font.system(.subheadline)
    static let label = Font.system(.subheadline).weight(.semibold)
    static let title = Font.system(.title3).weight(.semibold)
    static let big = Font.system(.title2, design: .rounded).weight(.bold)
}

struct DeskSection: View {
    @Environment(\.colorScheme) private var scheme
    let title: String
    var body: some View {
        Text(title).font(Font.system(.headline)).foregroundColor(FSColors.scheme(scheme).text)
            .accessibilityAddTraits(.isHeader)
    }
}

enum DeskButtonKind { case primary, secondary, danger, quiet }

struct DeskButton: View {
    @Environment(\.colorScheme) private var scheme
    let title: String
    var icon: String?
    var kind: DeskButtonKind = .primary
    var block = true
    var enabled = true
    let action: () -> Void

    var body: some View {
        let c = FSColors.scheme(scheme)
        let (bg, fg): (Color, Color) = {
            switch kind {
            case .primary: return (c.primaryFill, c.onPrimary)
            case .secondary: return (c.surface, c.text)
            case .danger: return (c.dangerWash, c.danger)
            case .quiet: return (Color.clear, c.primary)
            }
        }()
        Button(action: action) {
            HStack(spacing: 8) {
                if let icon { Image(systemName: icon).font(.system(size: 15, weight: .semibold)) }
                Text(title).font(Font.system(.callout).weight(.semibold)).multilineTextAlignment(.center)
            }
            .frame(maxWidth: block ? .infinity : nil, minHeight: 48)
            .padding(.horizontal, block ? 8 : 16)
            .background(bg.opacity(enabled ? 1 : 0.45))
            .foregroundColor(fg)
            .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(kind == .secondary ? c.border : Color.clear, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
        }
        .buttonStyle(FSPressStyle())
        .disabled(!enabled)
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
        case .available: return String(localized: "Ready")
        case .onCall: return String(localized: "On a call")
        case .clockedOut: return String(localized: "Not working")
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

enum DeskTime {
    static func clock(_ seconds: Int) -> String { String(format: "%d:%02d", seconds / 60, seconds % 60) }
    static func hhmm(_ hour: Double) -> String {
        let m = Int((hour * 60).rounded())
        return String(format: "%02d:%02d", (m / 60) % 24, m % 60)
    }
}

extension HelpdeskSnapshot {
    var deckName: String { deck.orgName }
}
