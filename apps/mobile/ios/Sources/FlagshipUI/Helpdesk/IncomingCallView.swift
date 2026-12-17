import SwiftUI

/// A customer call rings this phone (fix-list "Incoming"): the reason first and large, one line for wait and video,
/// two buttons pinned to the bottom, and where a declined call goes.
struct IncomingCallView: View {
    let org: String
    let caller: HelpdeskCaller
    var onAnswer: () -> Void = {}
    var onDecline: () -> Void = {}

    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.03, green: 0.20, blue: 0.21), Color(red: 0.03, green: 0.09, blue: 0.11)], startPoint: .top, endPoint: .bottom)
                .ignoresSafeArea()
            VStack(alignment: .leading, spacing: 0) {
                Text(String(format: String(localized: "Customer call · %@"), org))
                    .font(DeskFont.label).foregroundColor(.white.opacity(0.72))
                    .padding(.top, 20)
                Spacer(minLength: 24)
                HStack(spacing: 14) {
                    Image(systemName: "person.fill").font(.system(size: 26)).foregroundColor(.white.opacity(0.9))
                        .frame(width: 64, height: 64).background(Color.white.opacity(0.12)).clipShape(Circle())
                    VStack(alignment: .leading, spacing: 2) {
                        Text(caller.name ?? String(localized: "Anonymous caller")).font(Font.system(.title3).weight(.semibold)).foregroundColor(.white)
                        Text(caller.place).font(DeskFont.body).foregroundColor(.white.opacity(0.7))
                    }
                }
                Text(caller.topic)
                    .font(.system(size: 36, weight: .bold, design: .rounded)).foregroundColor(.white)
                    .fixedSize(horizontal: false, vertical: true).padding(.top, 28)
                HStack(spacing: 8) {
                    Image(systemName: caller.wantsVideo ? "video.fill" : "clock").font(.system(size: 14, weight: .semibold))
                        .foregroundColor(Color(red: 0.37, green: 0.92, blue: 0.83))
                    Text(caller.wantsVideo ? String(format: String(localized: "Waited %@ · Wants video"), DeskTime.clock(caller.waitedSeconds))
                                           : String(format: String(localized: "Waited %@"), DeskTime.clock(caller.waitedSeconds)))
                        .font(DeskFont.body).foregroundColor(.white.opacity(0.88))
                }
                .padding(.top, 14)
                Spacer()
                Button(action: onAnswer) {
                    Label(String(localized: "Answer"), systemImage: "phone.fill").font(Font.system(.title3).weight(.semibold)).foregroundColor(.white)
                        .frame(maxWidth: .infinity, minHeight: 60).background(Color(red: 0.16, green: 0.62, blue: 0.36))
                        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                }
                .buttonStyle(FSPressStyle())
                Button(action: onDecline) {
                    VStack(spacing: 2) {
                        Text(String(localized: "Decline")).font(Font.system(.headline)).foregroundColor(.white)
                        Text(String(localized: "The caller goes to the next person.")).font(DeskFont.secondary).foregroundColor(.white.opacity(0.65))
                    }
                    .frame(maxWidth: .infinity, minHeight: 60).background(Color.white.opacity(0.10))
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                }
                .buttonStyle(FSPressStyle())
                .padding(.top, 10).padding(.bottom, 24)
            }
            .padding(.horizontal, FS.space.s5)
        }
        .preferredColorScheme(.dark)
    }
}
