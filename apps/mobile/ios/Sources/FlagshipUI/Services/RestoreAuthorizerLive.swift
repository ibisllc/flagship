import Foundation
import Flagship
import FlagshipAPI
import FlagshipCore

/// The phone's own credential and `.com`'s copy of the box's receive key (checked under the STK the head lists).
@MainActor
func restoreAuthorizer(commander: any BoxCommanding, mailbox: any SecretMailboxClient) -> any RestoreAuthorizing {
    #if DEBUG
    if commander is MockBoxCommander { return MockRestoreAuthorizer() }
    #endif
    return LiveRestoreAuthorizer(
        commander: commander,
        me: { PhoneCredentialStore.shared.current().map { (accountId: $0.accountId, credId: $0.credId) } },
        boxKemPub: { domain, stkEd in
            guard let stk = HexUtil.decode(stkEd) else { throw BoxCommandRefusal(code: "not-in-account") }
            return try await BoxKem.fetchVerified(serverDomain: domain, stkPub: stk,
                                                  fetchBinding: { try await mailbox.fetchBoxPqKeyBinding(serverDomain: domain) },
                                                  fetchKem: { try await mailbox.fetchBoxKem(serverDomain: domain) })
        })
}
