import Foundation

/// Release switches from release/version.json, kept in step by
/// `scripts/check-versions.mjs --write`.
public enum ProductFeatures {
    /// Off in 0.4 (owner, 2026-11-19); 0.5 turns it on. While false no screen
    /// links to the marketplace and its deep links are ignored.
    public static let marketplace = false
    /// voi.ci comments and reposts (docs/voici-and-messages.md §15.9). While false no
    /// screen shows them, nothing accepts comments and the repost link is ignored.
    public static let voiciComments = false
}
