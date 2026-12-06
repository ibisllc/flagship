import Foundation
import FlagshipAPI
import FlagshipCore

public extension BoxCommander {
    /// The commander of this phone's own credential (Q01 P07, P31): the active profile's chain, signed with the
    /// credential's seeds (one Face ID / passcode prompt unless the session is open), its chain kept after a refresh.
    /// `boxSession` is the box-pinned session, so a rogue `.com` certificate cannot intercept an order in flight.
    static func phone(boxSession: URLSession, comSession: URLSession = .shared, client: AuthStateClient = AuthStateClient(),
                      store: PhoneCredentialStore = .shared) -> BoxCommander {
        BoxCommander(
            session: { try store.session() },
            signer: { reason in try await store.signer(reason: reason) },
            client: client,
            transport: LiveBoxCommandTransport(boxSession: boxSession, comSession: comSession),
            persist: { chain in try? store.saveChain(chain) })
    }
}
