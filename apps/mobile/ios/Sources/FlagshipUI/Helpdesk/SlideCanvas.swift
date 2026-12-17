import SwiftUI

/// How a slide looks to the caller and in the editor: one of five layouts in one of three themes, no free positioning.
/// The same view draws the thumbnail, the editor's preview and the operator's slide, so what an admin builds is what
/// the caller sees.
struct DeskThemeStyle {
    let background: AnyShapeStyle
    let text: Color
    let muted: Color
    let accent: Color
    let chip: Color
    let onAccent: Color

    static func of(_ t: DeskTheme) -> DeskThemeStyle {
        switch t {
        case .classic:
            return DeskThemeStyle(background: AnyShapeStyle(Color(red: 0.97, green: 0.96, blue: 0.94)), text: Color(red: 0.08, green: 0.08, blue: 0.06),
                                  muted: Color(red: 0.33, green: 0.32, blue: 0.29), accent: Color(red: 0.06, green: 0.46, blue: 0.43), chip: Color.black.opacity(0.06), onAccent: .white)
        case .ink:
            return DeskThemeStyle(background: AnyShapeStyle(Color(red: 0.07, green: 0.07, blue: 0.06)), text: Color(red: 0.93, green: 0.91, blue: 0.84),
                                  muted: Color(red: 0.64, green: 0.62, blue: 0.56), accent: Color(red: 0.18, green: 0.83, blue: 0.75), chip: Color.white.opacity(0.08), onAccent: Color(red: 0.07, green: 0.07, blue: 0.06))
        case .sea:
            return DeskThemeStyle(background: AnyShapeStyle(LinearGradient(colors: [Color(red: 0.03, green: 0.30, blue: 0.30), Color(red: 0.05, green: 0.17, blue: 0.22)],
                                                                          startPoint: .topLeading, endPoint: .bottomTrailing)),
                                  text: .white, muted: Color.white.opacity(0.74), accent: Color(red: 0.37, green: 0.92, blue: 0.83), chip: Color.white.opacity(0.12), onAccent: Color(red: 0.03, green: 0.20, blue: 0.21))
        }
    }
}

struct SlideCanvas: View {
    let slide: HelpdeskSlide
    let theme: DeskTheme
    /// Thumbnails drop the small print.
    var compact = false
    /// A field the rep is pointing at.
    var highlightedField: String?
    /// Values on a form slide are examples in the editor.
    var examples = false

    var body: some View {
        let s = DeskThemeStyle.of(theme)
        GeometryReader { geo in
            let k = geo.size.width / 320
            ZStack(alignment: .topLeading) {
                Rectangle().fill(s.background)
                content(s, k: k)
                    .padding(14 * k)
            }
        }
        .aspectRatio(16.0 / 10.0, contentMode: .fit)
        .clipShape(RoundedRectangle(cornerRadius: compact ? 8 : 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: compact ? 8 : 14, style: .continuous).stroke(Color.black.opacity(0.12), lineWidth: 1))
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func content(_ s: DeskThemeStyle, k: CGFloat) -> some View {
        switch slide.layout {
        case .cover:
            VStack(alignment: .leading, spacing: 6 * k) {
                Spacer(minLength: 0)
                Text(String(slide.title.prefix(1)).uppercased())
                    .font(.system(size: 20 * k, weight: .bold, design: .rounded)).foregroundColor(s.onAccent)
                    .frame(width: 38 * k, height: 38 * k).background(s.accent).clipShape(RoundedRectangle(cornerRadius: 10 * k, style: .continuous))
                Text(slide.title).font(.system(size: 26 * k, weight: .bold, design: .rounded)).foregroundColor(s.text).lineLimit(2).minimumScaleFactor(0.6)
                if !slide.body.isEmpty { Text(slide.body).font(.system(size: 11 * k)).foregroundColor(s.muted).lineLimit(3) }
            }
        case .pictureText:
            HStack(alignment: .center, spacing: 12 * k) {
                picture(s, size: 64 * k)
                VStack(alignment: .leading, spacing: 5 * k) {
                    Text(slide.title).font(.system(size: 17 * k, weight: .bold, design: .rounded)).foregroundColor(s.text).lineLimit(3).minimumScaleFactor(0.6)
                    Text(slide.body).font(.system(size: 10.5 * k)).foregroundColor(s.muted).lineLimit(5)
                }
                Spacer(minLength: 0)
            }
        case .list:
            VStack(alignment: .leading, spacing: 7 * k) {
                Text(slide.title).font(.system(size: 18 * k, weight: .bold, design: .rounded)).foregroundColor(s.text).lineLimit(1)
                ForEach(Array(slide.bullets.prefix(4).enumerated()), id: \.offset) { i, b in
                    HStack(alignment: .top, spacing: 7 * k) {
                        Text("\(i + 1)").font(.system(size: 9 * k, weight: .bold)).foregroundColor(s.accent)
                            .frame(width: 15 * k, height: 15 * k).background(s.chip).clipShape(Circle())
                        Text(b).font(.system(size: 10.5 * k)).foregroundColor(s.text).lineLimit(2)
                    }
                }
                Spacer(minLength: 0)
            }
        case .form:
            VStack(alignment: .leading, spacing: 6 * k) {
                Text(slide.title).font(.system(size: 16 * k, weight: .bold, design: .rounded)).foregroundColor(s.text).lineLimit(1)
                ForEach(slide.fields.prefix(3)) { f in
                    VStack(alignment: .leading, spacing: 2 * k) {
                        Text(f.label).font(.system(size: 7.5 * k, weight: .semibold)).foregroundColor(s.muted).lineLimit(1)
                        HStack {
                            Text(f.suggestion ?? " ").font(.system(size: 9.5 * k)).foregroundColor(s.text.opacity(f.suggestion == nil ? 0 : 0.85)).lineLimit(1)
                            Spacer(minLength: 0)
                            if examples, f.suggestion != nil { Text("Example").font(.system(size: 7 * k, weight: .semibold)).foregroundColor(s.muted) }
                        }
                        .padding(.horizontal, 7 * k).frame(height: 17 * k)
                        .background(s.chip)
                        .overlay(RoundedRectangle(cornerRadius: 5 * k, style: .continuous)
                            .stroke(highlightedField == f.id ? s.accent : Color.clear, lineWidth: 1.6))
                        .clipShape(RoundedRectangle(cornerRadius: 5 * k, style: .continuous))
                    }
                }
                Spacer(minLength: 0)
            }
        case .closing:
            VStack(spacing: 6 * k) {
                Spacer(minLength: 0)
                picture(s, size: 34 * k)
                Text(slide.title).font(.system(size: 22 * k, weight: .bold, design: .rounded)).foregroundColor(s.text).lineLimit(2).minimumScaleFactor(0.6)
                if !slide.body.isEmpty { Text(slide.body).font(.system(size: 10.5 * k)).foregroundColor(s.muted).multilineTextAlignment(.center).lineLimit(3) }
                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func picture(_ s: DeskThemeStyle, size: CGFloat) -> some View {
        Image(systemName: slide.symbol)
            .font(.system(size: size * 0.46, weight: .medium))
            .foregroundColor(s.accent)
            .frame(width: size, height: size)
            .background(s.chip)
            .clipShape(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
    }
}

extension SlideLayout {
    var symbol: String {
        switch self {
        case .cover: return "rectangle.inset.filled"
        case .pictureText: return "photo.on.rectangle"
        case .list: return "list.number"
        case .form: return "text.badge.checkmark"
        case .closing: return "hand.wave"
        }
    }
    var label: String {
        switch self {
        case .cover: return String(localized: "Cover")
        case .pictureText: return String(localized: "Picture and text")
        case .list: return String(localized: "List")
        case .form: return String(localized: "Form")
        case .closing: return String(localized: "Closing")
        }
    }
}

extension DeskTheme {
    var label: String {
        switch self {
        case .classic: return String(localized: "Classic")
        case .ink: return String(localized: "Ink")
        case .sea: return String(localized: "Sea")
        }
    }
}

/// A card of rows with no gap between them (`FSCard` spaces its children, which a row list with dividers must not).
struct DeskListCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    @ViewBuilder var content: () -> Content
    var body: some View {
        let c = FSColors.scheme(scheme)
        VStack(alignment: .leading, spacing: 0) { content() }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(c.surface)
            .overlay(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous).stroke(c.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
    }
}
