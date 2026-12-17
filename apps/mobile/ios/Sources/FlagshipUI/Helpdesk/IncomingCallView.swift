import SwiftUI

/// A call from the queue rings this phone: who, what about, how long they have waited, and the two things to do.
struct IncomingCallView: View {
    let org: String
    let caller: HelpdeskCaller
    var onAnswer: () -> Void = {}
    var onDecline: () -> Void = {}

    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.02, green: 0.22, blue: 0.23), Color(red: 0.03, green: 0.09, blue: 0.11)], startPoint: .top, endPoint: .bottom)
                .ignoresSafeArea()
            RadialGradient(colors: [Color(red: 0.37, green: 0.92, blue: 0.83).opacity(0.22), .clear], center: .init(x: 0.5, y: 0.28), startRadius: 10, endRadius: 280)
                .ignoresSafeArea()
            VStack(spacing: 0) {
                Text(String(format: String(localized: "Desk call · %@"), org))
                    .font(FS.font.caption()).foregroundColor(.white.opacity(0.7))
                    .padding(.horizontal, 12).padding(.vertical, 6).background(Color.white.opacity(0.10)).clipShape(Capsule())
                    .padding(.top, 28)
                Spacer()
                ZStack {
                    ForEach(0..<3) { i in
                        Circle().stroke(Color(red: 0.37, green: 0.92, blue: 0.83).opacity(0.22 - Double(i) * 0.06), lineWidth: 1.5)
                            .frame(width: 150 + CGFloat(i) * 46, height: 150 + CGFloat(i) * 46)
                    }
                    Image(systemName: "person.fill").font(.system(size: 54)).foregroundColor(.white.opacity(0.9))
                        .frame(width: 124, height: 124).background(Color.white.opacity(0.12)).clipShape(Circle())
                }
                .frame(height: 260)
                Text(caller.name ?? String(localized: "Anonymous caller"))
                    .font(.system(size: 30, weight: .bold, design: .rounded)).foregroundColor(.white)
                Text(caller.place).font(FS.font.h4()).foregroundColor(.white.opacity(0.7)).padding(.top, 2)
                VStack(spacing: 10) {
                    infoRow("text.bubble", String(format: String(localized: "About: %@"), caller.topic))
                    infoRow("clock", String(format: String(localized: "Waited %@"), DeskTime.clock(caller.waitedSeconds)))
                    if caller.wantsVideo { infoRow("video.fill", String(localized: "Asks for video. You choose when to turn it on.")) }
                }
                .padding(.top, FS.space.s5)
                Spacer()
                HStack(spacing: 64) {
                    roundButton("phone.down.fill", String(localized: "Decline"), Color(red: 0.86, green: 0.25, blue: 0.25), onDecline)
                    roundButton("phone.fill", String(localized: "Answer"), Color(red: 0.20, green: 0.72, blue: 0.40), onAnswer)
                }
                .padding(.bottom, 44)
            }
            .padding(.horizontal, FS.space.s5)
        }
    }

    private func infoRow(_ icon: String, _ text: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.system(size: 14, weight: .semibold)).foregroundColor(Color(red: 0.37, green: 0.92, blue: 0.83)).frame(width: 22)
            Text(text).font(FS.font.body()).foregroundColor(.white.opacity(0.9))
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16).padding(.vertical, 11)
        .frame(maxWidth: 340)
        .background(Color.white.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private func roundButton(_ icon: String, _ label: String, _ tint: Color, _ action: @escaping () -> Void) -> some View {
        VStack(spacing: 8) {
            Button(action: action) {
                Image(systemName: icon).font(.system(size: 28, weight: .semibold)).foregroundColor(.white)
                    .frame(width: 74, height: 74).background(tint).clipShape(Circle())
            }
            .buttonStyle(FSPressStyle())
            Text(label).font(FS.font.body()).foregroundColor(.white.opacity(0.85))
        }
    }
}
