import Foundation

/// Lock & power-off: the two modes of a `server.power` command (`BoxCommand.swift`; Q01 P31). The old
/// `power-off` PhoneOrder form is gone from this app (Android's port keeps it until P32).
///
/// The old dead-man switch (`set-deadman-policy/v1`, `deadman-affirm/v1`) is
/// retired: it is the serving policy's `lock-server` now (ServingAuthority.swift).
public enum PowerMode: String, Sendable, Equatable, CaseIterable {
    /// `systemctl poweroff` — the box stays off until power-cycled. On a
    /// LUKS-from-phone box this drops the in-memory disk key ("lock").
    case off
    /// `systemctl reboot` — fast resume; on a LUKS box the next boot lands at
    /// the phone-approval unlock prompt.
    case restart
}
