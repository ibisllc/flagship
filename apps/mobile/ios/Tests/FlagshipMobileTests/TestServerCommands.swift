import Foundation
import FlagshipCore
@testable import FlagshipUI

/// Stand-in for the credential's two create commands (`com.server-create`, `com.rck-register`): the mock `.com`
/// records them; the real signature and `.com`'s judgment are covered by the control-plane tests and the vectors.
enum TestServerCommands {
    static let stub: CreateServerViewModel.ServerCommandsSigner = { code, subdomain, rckPubHex, _ in
        let create: JSONValue = ["op": "com.server-create", "payload": .object(ServerCreateCommands.serverCreatePayload(code))]
        let rck: JSONValue = ["op": "com.rck-register", "payload": .object(ServerCreateCommands.rckRegisterPayload(subdomain: subdomain, rckPubHex: rckPubHex))]
        return (create, rck)
    }
}
