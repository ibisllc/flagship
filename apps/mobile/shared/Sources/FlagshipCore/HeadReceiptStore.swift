import Foundation

/// The newest verified head receipt a device keeps for its account (docs/architecture-v2/pq-suites.md §26.7, §29.5;
/// Q01 P07, the Swift port of the webapp's `lib/receiptStore.js`). It asks `AuthState.receiptFreshness` (P02R's hook)
/// whether the receipt makes the session's head fresh before an F action.
///
/// Receipts are verified with `HeadReceipt` (P46) under the receipt keys `.com` serves at `/api/receipt-keys`, each
/// certified by the cold CA key this app pins (`CaLeasePq.pin`). Once any certified key exists, only a receipt that
/// verifies counts: a missing or bad one leaves the session stale.
///
/// INTERIM until the owner's receipt-key ceremony (`release/head-receipt-keys.json` is empty, so `.com` signs nothing
/// yet): with **no** certified key the device uses an interim receipt, `.com`'s answer naming exactly the head this
/// device verified hop by hop over its own read-token request, or the head an approver just published to it
/// (enrolment). `interim` marks it; the bridge closes by itself the moment a certified key is served.
public struct HeldHeadReceipt: Codable, Equatable, Sendable {
    public var accountId: String
    public var version: Int64
    public var stateHash: String
    public var pending: String
    public var issuedAt: Int64
    public var firstVerifiedAt: Int64
    public var interim: Bool
    /// The signed receipt's canonical text (nil for an interim one).
    public var raw: String?

    public init(accountId: String, version: Int64, stateHash: String, pending: String, issuedAt: Int64, firstVerifiedAt: Int64, interim: Bool, raw: String?) {
        self.accountId = accountId; self.version = version; self.stateHash = stateHash; self.pending = pending
        self.issuedAt = issuedAt; self.firstVerifiedAt = firstVerifiedAt; self.interim = interim; self.raw = raw
    }

    /// The hook's input at `now` (a phone keeps no elapsed clock across launches: wall time since first verify).
    public func verified(now: Int64) -> AuthState.VerifiedHeadReceipt {
        AuthState.VerifiedHeadReceipt(accountId: accountId, version: version, stateHash: stateHash, pending: pending, issuedAt: issuedAt,
                                      firstVerifiedAt: firstVerifiedAt, elapsedSinceVerifyMs: max(0, now - firstVerifiedAt), verifiedThisBoot: true)
    }
}

public enum HeadReceiptStore {
    /// The CA keys this app trusts to certify receipt keys (the same pin as CA leases).
    public static var caPin: HeadReceipt.CaPin { HeadReceipt.CaPin(keyIds: CaLeasePq.pin.keyIds) }

    /// The certified receipt keys from `.com`'s certificates (`[]` when none verifies).
    public static func keys(from certs: [JSONValue], now: Int64, caPin: HeadReceipt.CaPin = caPin) -> [HeadReceipt.ReceiptKey] {
        HeadReceipt.receiptKeysFrom(certs, caPin: caPin, now: now)
    }

    /// A verified receipt for `accountId` as a held record, or nil when there is none or it does not verify.
    public static func record(_ receipt: JSONValue?, accountId: String, now: Int64, keys: [HeadReceipt.ReceiptKey]) -> HeldHeadReceipt? {
        guard let receipt, !receipt.isNull, !keys.isEmpty, let r = try? HeadReceipt.verifyHeadReceipt(receipt, keys: keys),
              r.accountId == accountId else { return nil }
        return HeldHeadReceipt(accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending, issuedAt: r.issuedAt,
                               firstVerifiedAt: now, interim: false, raw: try? CanonicalJson.canonicalJson(receipt))
    }

    /// INTERIM (no certified receipt key yet): `.com`'s head equal to the head this device verified, as issued now.
    public static func interim(head: (version: Int64, stateHash: String)?, accountId: String, version: Int64, stateHash: String,
                               now: Int64, keys: [HeadReceipt.ReceiptKey]) -> HeldHeadReceipt? {
        guard keys.isEmpty, let head, head.version == version, head.stateHash == stateHash else { return nil }
        return HeldHeadReceipt(accountId: accountId, version: version, stateHash: stateHash, pending: "none", issuedAt: now,
                               firstVerifiedAt: now, interim: true, raw: nil)
    }

    /// The verifier `EnrolmentV3.acceptResult` takes during an enrolment: the result's signed receipt under `keys`;
    /// INTERIM, with no certified key yet, the approver has just published the result's head, so its newest hop is
    /// taken as fresh. `keep` receives what the device stores.
    public static func enrolVerifier(message: JSONValue, at: Int64, keys: [HeadReceipt.ReceiptKey],
                                     keep: @escaping (HeldHeadReceipt) -> Void) -> (JSONValue?) -> AuthState.VerifiedHeadReceipt? {
        { receipt in
            if let receipt, !receipt.isNull {
                guard !keys.isEmpty, let r = try? HeadReceipt.verifyHeadReceipt(receipt, keys: keys) else { return nil }
                let held = HeldHeadReceipt(accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending,
                                           issuedAt: r.issuedAt, firstVerifiedAt: at, interim: false, raw: try? CanonicalJson.canonicalJson(receipt))
                keep(held)
                return held.verified(now: at)
            }
            guard keys.isEmpty, let last = message["hops"]?.array?.last?["body"],
                  let accountId = last["accountId"]?.string, let version = last["version"]?.safeInt,
                  let hash = try? AuthState.stateHash(last) else { return nil }
            let held = HeldHeadReceipt(accountId: accountId, version: version, stateHash: hash, pending: "none", issuedAt: at,
                                       firstVerifiedAt: at, interim: true, raw: nil)
            keep(held)
            return held.verified(now: at)
        }
    }

    /// "fresh" | "needs-fetch" | "auth-state-stale" for a head under the held receipt (§26.7.3).
    public static func freshness(accountId: String, version: Int64, stateHash: String, held: HeldHeadReceipt?, now: Int64) -> String {
        guard let held else { return "auth-state-stale" }
        return AuthState.receiptFreshness(accountId: accountId, version: version, stateHash: stateHash, receipts: [held.verified(now: now)])
    }

    /// The newer of two held receipts (a higher version wins; at the same version the later issue).
    public static func newest(_ a: HeldHeadReceipt?, _ b: HeldHeadReceipt?) -> HeldHeadReceipt? {
        guard let a else { return b }
        guard let b else { return a }
        if a.version != b.version { return a.version > b.version ? a : b }
        return a.issuedAt >= b.issuedAt ? a : b
    }
}
