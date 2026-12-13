import SwiftUI
import Flagship

/// Shown under a "choose a passphrase" field while the passphrase is easy to guess. Advice only: it never blocks
/// anything, and the check runs on this device (`PassphraseStrength`).
struct PassphraseStrengthNote: View {
    let passphrase: String
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        if PassphraseStrength.assess(passphrase).weak {
            let c = FSColors.scheme(scheme)
            Text("This passphrase is easy to guess. You can still use it, but a few random words are safer. This check ran on this device only.")
                .font(FS.font.caption())
                .foregroundColor(c.warning)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("passphrase-strength-note")
        }
    }
}
