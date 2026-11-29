import Foundation

/// The transport layer on iOS (docs/overlay-network.md §4): "reach this peer; here are the paths I
/// know; pick the best working one". Providers offer paths, `PeerPathPicker` orders them under the
/// privacy rule, and the request funnel (`LiveScreensClient`) takes the picked session or, with none,
/// the relay. Every path still runs TLS to the box's own name with its pin, so a path never adds trust.
public protocol PeerPathProvider: Sendable {
    /// The paths this provider knows to `host` right now. Never waits.
    func paths(for host: String) -> [PeerPathPicker.Path]
}

/// LAN-direct and direct access: the endpoint a background probe has proven for this network.
public struct LanDirectPathProvider: PeerPathProvider {
    let registry: LanDirectRegistry
    public init(registry: LanDirectRegistry) { self.registry = registry }
    public func paths(for host: String) -> [PeerPathPicker.Path] {
        guard let e = registry.provenEndpoint(for: host) else { return [] }
        let kind: PeerPathKind = LanHint.isLanAddress(e.address) ? .lan : .direct
        return [.init(id: "\(e.address)|\(e.port)", kind: kind, state: .proven)]
    }
}

/// The relay (the default session, then `RelayRoute` when DNS fails): always there, never shows an address.
public struct RelayPathProvider: PeerPathProvider {
    public static let id = "relay"
    public init() {}
    public func paths(for host: String) -> [PeerPathPicker.Path] { [.init(id: Self.id, kind: .relay, state: .unknown)] }
}

public final class PeerTransport: @unchecked Sendable {
    #if canImport(Network)
    public static let shared = PeerTransport(registry: .shared)
    #endif

    private let registry: LanDirectRegistry
    private let providers: [PeerPathProvider]
    private let trustOf: @Sendable (String) -> PeerTrust
    private let strangerDirectOptIn: @Sendable () -> Bool

    /// The only peers routed today are the device's own boxes and its shares' (hints come only from them).
    public init(
        registry: LanDirectRegistry,
        providers: [PeerPathProvider]? = nil,
        trustOf: @escaping @Sendable (String) -> PeerTrust = { _ in .own },
        strangerDirectOptIn: @escaping @Sendable () -> Bool = { false }
    ) {
        self.registry = registry
        self.providers = providers ?? [LanDirectPathProvider(registry: registry), RelayPathProvider()]
        self.trustOf = trustOf
        self.strangerDirectOptIn = strangerDirectOptIn
    }

    public func pick(host: String) -> PeerPathPicker.Pick {
        let policy = PeerPathPicker.Policy(trust: trustOf(host), strangerDirectOptIn: strangerDirectOptIn())
        // A peer that may not see an address isn't even probed for one.
        let paths = PeerPathPicker.mayShowAddress(policy)
            ? providers.flatMap { $0.paths(for: host) }
            : RelayPathProvider().paths(for: host)
        return PeerPathPicker.pick(paths, policy: policy)
    }

    /// A session through the picked LAN or direct path, or nil: the request takes the relay.
    public func directSession(for host: String) -> URLSession? {
        guard pick(host: host).use.contains(where: { $0 != RelayPathProvider.id }) else { return nil }
        return registry.session(for: host)
    }
}
