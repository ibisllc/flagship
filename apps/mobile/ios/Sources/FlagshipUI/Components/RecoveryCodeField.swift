import SwiftUI
import FlagshipAPI

/// The 6-digit code from the authenticator app an admin set for cloud recovery's code check. Shown by every
/// flow that downloads the recovery record once `.com` (or the record's state) asked for it; it goes only to
/// `.com`'s gated fetch.
struct RecoveryCodeField: View {
    @Binding var code: String

    var body: some View {
        FSField(
            value: $code,
            label: String(localized: "Code from your authenticator app"),
            placeholder: String(localized: "123456"),
            helper: String(localized: "Your account asks for this code before cloud recovery can be downloaded."),
            keyboard: .numberPad
        )
        .textContentType(.oneTimeCode)
    }
}
