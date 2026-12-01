import SwiftUI
import FlagshipCore

/// W3 — list of clouds (profiles) this phone is a member of. Tapping
/// a row switches the active profile; the rest of the UI re-renders
/// against the new cloud's session state. "Add a profile" (always shown)
/// opens the onboarding flow in a sheet; the current profile stays.
///
/// Phase F demo case is one profile per phone, so the typical user
/// sees a single row. Multi-profile is the v2 capability that lets
/// corporate / family setups co-exist.
public struct ProfilesScreen: View {
    @Environment(\.colorScheme) private var scheme

    public let profiles: [Profile]
    public let activeCloudName: String?
    public let onSelect: (String) -> Void
    public let onAddProfile: () -> Void

    public init(
        profiles: [Profile],
        activeCloudName: String?,
        onSelect: @escaping (String) -> Void,
        onAddProfile: @escaping () -> Void = {}
    ) {
        self.profiles = profiles
        self.activeCloudName = activeCloudName
        self.onSelect = onSelect
        self.onAddProfile = onAddProfile
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s6) {
                Text("Switch the cloud this phone is using. Each profile has its own account key.")
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(spacing: FS.space.s3) {
                    ForEach(profiles, id: \.cloudName) { p in
                        row(p, c: c)
                    }
                    addRow(c: c)
                }
            }
            .padding(FS.space.s6)
        }
        .navigationTitle("Profiles")
        .navigationBarTitleDisplayMode(.inline)
    }

    /// Another account on this phone: sign in to it, create one, or join one with a code.
    private func addRow(c: FSColors) -> some View {
        Button(action: onAddProfile) {
            HStack(alignment: .center, spacing: FS.space.s3) {
                Image(systemName: "plus.circle").foregroundColor(c.accent)
                VStack(alignment: .leading, spacing: FS.space.s1) {
                    Text("Add a profile")
                        .font(FS.font.body())
                        .foregroundColor(c.text)
                    Text("Sign in to another account, create one, or join one with a code.")
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundColor(c.textMuted)
            }
            .padding(FS.space.s4)
            .background(c.surface)
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous)
                    .strokeBorder(c.border, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("profiles-add")
    }

    private func row(_ profile: Profile, c: FSColors) -> some View {
        let isActive = profile.cloudName == activeCloudName
        return Button(action: { onSelect(profile.cloudName) }) {
            HStack(alignment: .center, spacing: FS.space.s3) {
                VStack(alignment: .leading, spacing: FS.space.s1) {
                    Text(profile.accountDisplayName ?? "@\(profile.cloudName)")
                        .font(FS.font.body())
                        .foregroundColor(c.text)
                    if profile.accountDisplayName != nil {
                        Text("@\(profile.cloudName)")
                            .font(FS.font.caption())
                            .foregroundColor(c.textMuted)
                    }
                    if let deviceName = profile.deviceDisplayName {
                        Text("This device: \(deviceName)")
                            .font(FS.font.caption())
                            .foregroundColor(c.textMuted)
                    }
                }
                Spacer()
                if isActive {
                    Text("Active")
                        .font(FS.font.scaled(12, weight: .semibold))
                        .foregroundColor(c.text)
                }
            }
            .padding(FS.space.s4)
            .background(c.surface)
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous)
                    .strokeBorder(isActive ? c.primary : c.border, lineWidth: isActive ? 2 : 1)
            )
        }
        .buttonStyle(.plain)
    }
}
