# The overlay network, stage 1 (0.5)

Status: milestone 1 built on `release/0.5` (2026-11-28): this design, the address derivation and its checks
(TS, Swift, Kotlin, shared vectors), the path picker with the privacy rule (same three ports, shared vectors),
the transport layer on the box and both phones with today's relay, direct (IPv6, or a forwarded IPv4) and
LAN-direct as its providers, and `.com` discovery. Milestone 2 (QUIC over UDP with hole punching) built on
`release/0.5` (2026-11-29), as §9 describes, with the owner's opt-in for strangers (§10); Android's QUIC stack is the
box's own quinn through the NDK (owner, 2026-11-30; §9.7). Owner's direction: `docs/networking-vision.md`, "The overlay" (2026-11-16).

Read with: `docs/lan-direct.md` (the first provider), `docs/relay-addresses.md` (how a phone reaches the relay
when DNS fails), `docs/architecture-v2/relay-mesh.md` (the relays), `docs/architecture-v2/pq-suites.md` §13
(`pq-session`), `docs/direct-access-and-domains.md` (public addresses, the owner's consent).

## 1. What stage 1 is

Stage 1 is an **app-layer overlay**: the Flagship apps (and the boxes, for their own traffic) reach a peer by
who it is, an overlay address derived from its key, and the transport layer finds a way there. No network
interface, no VPN permission, no routing table: only Flagship's own connections use it. Stage 2 (a real
interface on the Studios and servers) and stage 3 (an optional phone VPN mode) come later and reuse the same
addresses.

Milestone 1 builds the parts every later milestone stands on: the addresses, the rule that decides which paths
a peer may see, the one interface every caller goes through, and discovery. It changes no behaviour: the three
providers are exactly the paths that existed before (relay, LAN-direct, direct access), now behind the
interface.

## 2. Addresses

### 2.1 The Flagship prefix

One fixed unique-local /48, chosen once at random per RFC 4193 §3.2 (a 40-bit Global ID from a CSPRNG,
`openssl rand -hex 5` on 2026-11-28 gave `214e7edae4`):

    fd21:4e7e:dae4::/48

It is never re-chosen: every address ever handed out depends on it. It is not routed on the internet and Flagship
does not announce it anywhere. RFC 4193 makes a collision with someone else's ULA unlikely, not impossible; a
home network that happens to use the same /48 can't confuse a Flagship peer, because an overlay address is only
ever used together with the key it is derived from (§3).

### 2.2 A node's address

    digest  = SHA-512( UTF-8("flagship/overlay-address/v1|" || role || "|") || publicKey )
    address = fd21:4e7e:dae4 (6 bytes) || digest[0..10] (80 bits)

- `role` is the same vocabulary as `pq-session`'s `initiatorRole`: `box-stk` (a server; the key is its STK,
  the Ed25519 key `/pods` and the daemon-status report already name) or `device` (a phone, tablet, watch or
  Studio; the key is its account device key from the device book). The role is inside the hash, so the same key
  in two roles gets two unrelated addresses and a device key can never claim a server's address.
- `publicKey` is the raw 32-byte Ed25519 key. The PQ half of a hybrid identity (`flagship/pq-key-binding/v1`)
  is bound to that Ed25519 key, first ML-DSA key wins, so committing to the Ed25519 key commits to the whole
  identity without changing the address when a binding is added.
- Text form is RFC 5952 (lowercase, the longest run of two or more zero groups compressed, leftmost on a tie).
  Parsers accept any valid IPv6 text and compare bytes.

Like Yggdrasil and cjdns, nobody allocates addresses: a node has one the moment it has a key. Unlike them, the
prefix is fixed and the host part is a plain hash (no key grinding), which keeps key generation instant on a
phone. The trade-off is 80 bits of commitment instead of cjdns's 120. That is enough because the address is a
**name**, not a credential (§3): finding another key with the same 80 bits costs about 2^80 key generations and
still buys nothing a peer would trust.

Code: TS `packages/protocol/src/overlay.ts` (`overlayAddress`, `overlayAddressBytes`, `checkOverlayAddress`,
`isOverlayAddress`, `parseIpv6`, `formatIpv6`), Swift `apps/mobile/shared/Sources/FlagshipAPI/Client/Overlay.swift`
(`OverlayAddress`), Kotlin `apps/mobile/android/.../core/overlay/Overlay.kt` (`OverlayAddress`). Vectors
`packages/protocol/test-vectors/overlay/addresses.json` (`node scripts/gen-overlay-vectors.mjs [--check]`).

### 2.3 Never a LAN address

`fd21:4e7e:dae4::/48` sits inside `fc00::/7`, which LAN-direct treats as "this local network". An overlay address
is not a place on a LAN, so `isLanAddress` refuses it on all three ports (and with it any LAN hint that names
one): a box never offers one, a device never probes one. Today no box has such an address on any interface;
the rule is there before stage 2 gives one an interface.

## 3. What an address proves, and how a peer checks it

An overlay address proves exactly one thing: **whoever holds the key it was derived from can claim it.** It
says nothing about whose key that is. Trust still comes from where it always came from:

| peer | the key the caller already trusts | where it comes from |
|---|---|---|
| the account's own server | its STK | derived on the phone from the UMK (`deriveSTK(deriveSWK(UMK, serverId))`), or the STK `/pods` names, checked against the daemon-status signature |
| another server of the account (box to box) | its STK | the server order / `pq-sibling-pins.json`, as today |
| a shared server (co-manager) | its STK | the share acceptance (`.com`'s account-key attestation names no account) |
| a device of the account | its device key | the device book (grants verified under the admin root / IRK) |

The check (`checkOverlayAddress(address, role, key)`), on every port, in order: the text parses as IPv6
(`malformed`), it lies in the Flagship /48 (`not-overlay`), the key is 32 bytes (`bad-key`), and the address
equals the derivation (`key-mismatch`). A caller dialing an overlay address does it once before connecting,
against the key it trusts for that peer, and then requires the connection to prove that same key:

- **TLS to a box**: the leaf certificate must be the one the box's STK signed in its daemon-status report (the
  existing hard-fail pin), and that STK must hash to the address. A box that shows any other certificate, or an
  STK that doesn't match, fails before a byte is sent.
- **`pq-session`**: the responder's pinned hybrid key (box) or the initiator's bound key (device) has an Ed25519
  half; it must hash to the address the caller dialed (box) or the address the box knows the device by.
- **Box to box**: WebPKI against the sibling's own name, as today, plus the STK the caller pinned for it.

Discovery answers (§5) are never believed on their own: a record from `.com` or anyone else that pairs an address
with a key is re-derived by the reader, and the key must be one the reader already trusts.

## 4. The transport layer

### 4.1 One interface

Every place that dials a peer asks one question: **"reach this peer (overlay address or name); here are the paths
I know; pick the best working one."**

    PeerTransport.route(peer) -> ordered paths to try
    peer  = { name or overlay address, trust: own | co-manager | member | stranger }
    path  = { kind: relay | direct | lan, endpoint?, state: proven | unknown | failed }

Providers contribute paths; the picker (§4.2) orders them; the caller tries them in order, tells the transport
when one fails, and the next attempt skips it. Every provider carries the same bytes: the end-to-end TLS (or
`pq-session` records inside it) that ends on the box or the phone. A provider is a way to reach, never a source
of trust.

Milestone 1's providers are the paths that already existed:

| provider | where it comes from | box | Android | iOS |
|---|---|---|---|---|
| **relay** | the box's name through `.services` (SNI passthrough); with DNS failing, the relay addresses `.com` recommends | always | system DNS, then `RelayFallbackDns` | the default session, then `RelayRoute` |
| **direct** (public IPv6, or an IPv4 the owner forwards) | direct access (`docs/direct-access-and-domains.md`): the endpoints in a v2 hint, used only once the owner's order verifies | offered by an app-copy source that has direct access on (§4.4) | `LanDirectRegistry` (v2 hint) | `LanDirectRegistry` (v2 hint) |
| **lan** | LAN-direct (`docs/lan-direct.md`): the box's STK-signed hint | an app-copy source's `lan` | `LanDirectRegistry` | `LanDirectRegistry` |

Code: box `packages/server-daemon/src/transport/peerTransport.ts` (app copies are its first caller); Android
`core/overlay/PeerTransport.kt` (behind `LanDirectDns`, so every OkHttp call to a box goes through it); iOS
`FlagshipAPI/Client/PeerTransport.swift` (behind `LiveScreensClient.sendPreferringLan`). A provider is a small
interface (`PathProvider` / `PeerPathProvider`: "the paths you know to this peer, now, without waiting"), so
milestone 2's UDP provider plugs in beside the three.

### 4.2 The picker and the privacy rule

`pickPeerPaths` is pure and shared (TS `overlay.ts`, Swift and Kotlin `PeerPathPicker` beside `OverlayAddress`; vectors
`packages/protocol/test-vectors/overlay/paths.json`). Its rules, in order:

1. **Privacy first.** A `lan` or `direct` path shows each side the other's network address. It is allowed only
   for a peer that already trusts the caller and is trusted back: `own` (the account's own devices and
   servers), `co-manager`, `member` (people the owner invited to an app). A `stranger` (an anonymous caller, a
   voi.ci visitor, anyone not approved) gets such a path only if the owner opted in, with the warning that the
   other side sees the network address. Otherwise the path is refused (`stranger-ip-hidden`) and never dialed.
2. **A failed path is skipped** until its provider says it is worth another try (LAN-direct: the next network
   change or 5 minutes; the relay: never skipped).
3. **Proven paths first**: `lan`, then `direct`, each in the provider's order (a proven LAN path beats a proven
   public one, as LAN-direct always did).
4. **Unproven paths**: a phone never makes a request wait for a probe, so an `unknown` path goes to the probe
   list and the request takes the next path (LAN-direct's rule). A box dialing a sibling may try an unknown path
   inline (`tryUnproven`), because the connection itself is the proof (WebPKI against the sibling's name) and
   the first failure moves the copy to the relay (app copies' rule).
5. **The relay is always last and always there.** It shows neither side the other's address (the relay sees
   both, as today), works for every peer, and is never skipped as failed: if it fails, the request fails as it
   always did.

Calls follow the same rule. Today every call is relay-only on all surfaces (`iceTransportPolicy: relay` in the
webapp, iOS and Android), which the rule allows for anyone; milestone 2 is where a call between trusted parties
may go direct, and only through this picker.

### 4.3 Why stage 1 changes nothing

On the phones, the only peers the transport routes are the boxes the device holds a hint for, which are its own
account's or its shares' (`own` / `co-manager`): the privacy rule never refuses one of their paths, and the order
is the one LAN-direct already used. The tests in §8 pin that: the existing LAN-direct, direct-access and relay
tests run unchanged against the code behind the new interface.

### 4.4 Box to box

An app copy's target asks the transport for the source (`own`: the owner's signed copy order names both).
The source's `meta` answer may carry `lan` (as before) and, when the source has direct access on, `direct`
(its public endpoints from its verified address update; new, see below). The picker tries the LAN endpoint, then
the direct one, then the relay, falling to the next at the first failure; the copy records `route`
(`lan` | `direct` | `relay`). While the box is strict, every copy goes through the relay at once (the source
takes the owner's order only over `pq-session`, which runs through the relay), as before.

The `direct` offer is the one new behaviour in milestone 1, and it is inert until a source has direct access on.
It reaches only the box the owner's order names as target, over the relayed TLS that ends on the source, and the
addresses are ones the owner already chose to publish.

## 5. Discovery through `.com`

`.com` helps peers find each other's **current endpoints**. It never decides who owns an address (the key does)
and it never vouches for a key (the reader's own pin does).

    GET /api/users/<u>/overlay      (account read token, as /pods)
    { prefix: "fd21:4e7e:dae4::/48",
      nodes: [ { role: "box-stk", serverDomain, publicKeyHex, address,
                 paths: [ { kind: "relay", host: serverDomain },
                          { kind: "direct", address, port } ... ] } ] }

- **Who may read it**: the holders of the account's read token, which are the account's own devices and its own
  servers (`docs/account-read-token.md`). That is the trusted set for `own` peers, so the answer may show their
  direct addresses.
- **Co-managers** read nothing here: `.com` must not learn who shares what (`docs/share-a-server.md`). A shared
  box serves its paths to co-managers itself, over the share session: the LAN hint (already a view-level share
  route) and the relay name; the key comes from the share acceptance.
- **What it contains**: for each live server, its STK (already on `/pods`), the address derived from it
  (convenience; readers re-derive), the relay path, and the direct endpoints only when the owner turned direct
  access on (the box's newest accepted address update, else the order's exact addresses): addresses the owner
  already published in public DNS. Never a LAN address (those stay between the box and its devices, as
  LAN-direct always promised), never a device's endpoints (§9: a phone's endpoints change by the minute and are
  exchanged in-band, never stored).
- **What `.com` learns**: nothing new. It already holds every STK, the servers' relay names and the owner's
  published direct addresses; the address is a hash of what it holds; the reader is a read-token holder that can
  already read `/pods`. No query names a peer, so the read doesn't say whom a device is about to reach.

Code: `packages/control-plane/src/overlayDiscovery.ts`, route in `apps/com/src/controlPlaneRoutes.ts`.

## 6. Security stays end to end

The overlay adds no trust and moves none. TLS still ends on the box with its own certificate for its own name
(pinned through the STK), or on the phone for the phone route; `pq-session` still runs inside it with hybrid keys
pinned through bindings; every order is still signed by the account. A path, any path, carries ciphertext between
the two ends. What a path can do is deny service or (relay, any direct path) see that two addresses talk, and
when. A hostile provider gets what a hostile network on the path gets today.

When a later milestone adds a transport with its own encryption (QUIC, or WireGuard in stage 2), that layer is
for the path, not for trust: QUIC's handshake is bound to the overlay key (§9.3) and anything WireGuard-like gets a
post-quantum pre-shared key from `pq-session`'s X-Wing exchange (the Rosenpass idea), so no layer drops below what
calls and server access already guarantee.

## 7. The relay mesh is the fallback, and stays core

The relay path is today's `.services`: SNI passthrough, TLS ending on the box. With the mesh
(`docs/architecture-v2/relay-mesh.md`) it is any relay of the CA-signed directory, the same machines that serve
the public HTTPS gateway for people without the app. In the overlay it is the path every other path falls back
to, and the only one strangers get by default. Milestone 2 adds a UDP relay to the same machines (§9.4) rather
than a second relay fleet.

## 8. Tests (milestone 1)

- Vectors: `test-vectors/overlay/addresses.json` (derivations for both roles, RFC 5952 forms, the checks'
  refusals) and `paths.json` (the picker: trusted versus stranger, the opt-in, failed paths fall back, the relay
  always works, unproven paths probe on a phone and try inline on a box). TS `packages/protocol/tests/overlay.test.ts`,
  Swift `FlagshipSharedTests/OverlayVectorTests.swift`, Kotlin `core/overlay/OverlayVectorsTest.kt`.
- Box: `packages/server-daemon/tests/peerTransport.test.ts`; the app-copy suites (`appCopy.test.ts`,
  `appCopyLanFetch.test.ts`) unchanged and green behind the transport.
- `.com`: `packages/control-plane/tests/overlayDiscovery.test.ts` (revoked servers left out, direct addresses
  only when on, the box's newest update for the order in force, no LAN addresses) and the read-token gate in
  `apps/com/test/accountReadTokenRoutes.test.ts`.
- Phones: the existing `LanDirectTest`, `LanHintTest`, `DirectAccessRegistryTest`, `RelayFallbackTest`
  (Android) and `LanDirectFallbackTests`, `DirectAccessRegistryTests`, `RelayFallbackTests` (iOS shared)
  unchanged and green, plus a transport test on each (`core/overlay/PeerTransportTest.kt`,
  `FlagshipSharedTests/PeerTransportTests.swift`): the route for a hinted box is what LAN-direct gave, nothing
  proven means the relay, and a stranger is never probed or given an address path.
- Not run yet: any of it on a real box, phone or network; the `direct` offer in an app copy between two boxes
  with direct access on.

## 9. Milestone 2: QUIC over UDP with hole punching (built 2026-11-29)

Goal (stage 1's second half, `networking-vision.md`): the apps' own traffic (the app browser, calls, server
access) reaches overlay addresses over UDP, directly when the two ends can punch through their NATs, through a
relay when they can't. No VPN permission.

### 9.1 A fourth provider: `udp-direct`

A path kind with the same privacy class as `lan` and `direct` (it shows the address), so the picker's rules apply
unchanged: trusted peers only, strangers by owner opt-in. It ranks after a proven `lan` path and before `direct`
(TCP to a public address) once proven; an unproven one is punched in the background on a phone and tried inline box
to box (vectors in `paths.json`). On the phones the path's id is the box's overlay address: Android's
`LanDirectDns` hands OkHttp that address and `LanAwareSocketFactory` turns it into the loopback bridge; iOS's
`PeerTransport.directSession` returns the punched session.

### 9.2 Candidates and signaling

- **Reflexive addresses**: each relay answers STUN Binding requests (RFC 8489, Binding only, XOR-MAPPED-ADDRESS) on
  UDP 3478 and 3479 (`RELAY_UDP_ECHO_PORTS`; on Fly bound to `fly-global-services`, IPv4 only), rate limited to 40
  answers per source per 10 s, nothing kept. Rust relay `flagship-relay/src/udp_echo.rs` (codec
  `flagship-protocol/src/stun.rs`), TS rollback `apps/web/src/lib/udpEcho.ts`, both in `fly.toml`,
  `fly.mesh.toml`, `fly.relay.mesh.toml`. `.com` names the endpoints in `/api/services/endpoints` `udpEcho`
  (every directory relay's IPv4 × the ports in `RELAY_UDP_ECHO_PORTS`). A node asks two endpoints from the socket
  it will punch from; the same mapping toward both is `independent`, two mappings `dependent` (a symmetric NAT:
  reflexive candidates are then not used), fewer than two answers `unknown` (UDP blocked, or no echo).
- **Host candidates**: the node's LAN (RFC 1918, ULA) and public interface addresses on its UDP port. Loopback,
  link-local, CGNAT, multicast, documentation, IPv4-mapped and overlay addresses are never candidates
  (`candidateProblem`); a reflexive candidate must be public.
- **Exchange**: only over a channel already authenticated end to end. Phone to box:
  `POST /api/screens/overlay/punch {offer}` behind the paired-session gate (the screens surface, inside `pq-session`
  when strict; companion sessions refused), answered with the box's candidates, its mapping and the outer key
  binding, or `{refused}` (`not-available`, `stranger-ip-hidden`, `no-candidates`, `symmetric-nat`). Box to box: the
  app copy's signed request (`part: "punch"`, over the relayed TLS that ends on the source); the target's STK
  signature covers the offer (the fetch envelope ends with the SHA-256 of `flagship/overlay-punch-offer/v1|<nonce>|
  <mapping>|<kind>/<address>/<port>,...`), so a changed nonce, mapping or candidate is refused. `.com` is never in the
  exchange and stores no candidate. The caller's trust comes from the route the offer arrived on, never the offer:
  the box answers `stranger-ip-hidden` with no candidate unless the owner's opt-in (§10) is on.
- **Punching**: the answering box sends paced punch datagrams (`00 "FSPUNCH"` + the offer's nonce; QUIC's fixed bit
  clear, so QUIC stacks drop them) from its QUIC socket toward the caller's candidates for 3 s, and lets QUIC
  connections in only from addresses the offer named (10 minutes); the caller dials every planned candidate at once
  (`planPunch`: private hosts, then reflexive, then public hosts, in families it has) and the first handshake wins.
  Requests never wait: the phones punch in the background (after each LAN-hint refresh) and take the relay meanwhile;
  an app copy punches once (bounded by the window) and then takes the best path.

### 9.3 QUIC and what it is bound to

- **Outer key**: each side's QUIC certificate is an ephemeral P-256 key made at start (Network.framework's identities
  can't be Ed25519 and Android's JCA stacks prefer P-256, so raw Ed25519 keys were ruled out). The node's own key
  vouches for it: `flagship/overlay-quic-key/v1|<role>|<nodeKeyHex>|<spkiSha256>|<issuedAt>|<expiresAt>` signed by
  the box's STK through keyd (a new box purpose), at most a day. The dialer checks, before any stream: the binding
  names the key it already trusts for the peer, that key derives the overlay address it dialed, the signature, the
  lifetime, and that the certificate the handshake showed hashes to the binding's SPKI (`checkOverlayQuicPeer`,
  vectors in `punch.json`). The Rust client (the box's and Android's) and iOS's verify block refuse any other
  certificate inside the handshake; Android also checks the certificate again before it opens a stream. ALPN
  `flagship-overlay/1`.
- **Inner layer, unchanged**: each bidirectional stream carries one TCP connection's bytes into the box's loopback
  forwarder (`startLanListener` on 127.0.0.1, `ingress: "public"`, only the box's zone at the TLS gate, CONNECT or a
  bare ClientHello), which feeds the TLS server the tunnel feeds. The box's own TLS and `pq-session` still end on the
  box. The outer QUIC protects the path; the inner TLS is the security boundary.
- **Stacks (decided)**:
  - box: **quinn 0.11.12 in Rust** (`rust/crates/flagship-overlay`, binary `flagship-overlay`, pinned in the release's
    `installer/rust/PINS.json` like the other Rust binaries and run by the daemon as a child,
    `transport/overlayUdp.ts`). Node has no stable QUIC (`node:quic` is experimental and absent from the official
    builds), and quinn takes the socket we hand it, so one socket carries STUN, punch datagrams and QUIC (STUN
    answers are taken out before quinn, `socket.rs`). No binary, an unpinned or mismatched one, or
    `FLAGSHIP_OVERLAY_UDP=0`: not available, nothing else changes. Dependencies new to the tree: quinn, quinn-proto,
    quinn-udp, lru-slab, rand_pcg, tinyvec, web-time (cargo-deny: advisories, bans, licenses, sources ok);
  - iOS: **Network.framework** (`NWProtocolQUIC` in an `NWConnectionGroup` with `NWMultiplexGroup`, one
    `NWConnection(from:)` per stream; the group needs a `newConnectionHandler` before it starts). STUN runs first on a
    UDP `NWConnection` from a local port that the QUIC parameters then require (`allowLocalEndpointReuse`), so the
    punched mapping is the one used. URLSession reaches the box through a loopback forwarder used as its CONNECT proxy
    (`QuicBridge`); the box's forwarder takes the CONNECT. Network.framework opens one more, empty stream alongside
    the first (the box drops it);
  - Android: **the box's quinn through JNI** (owner, 2026-11-30), §9.7.

### 9.4 Relay fallback over UDP

When punching fails, the path is the relay: today's TCP relay stays the fallback (it works everywhere, including
networks that block UDP). A UDP relay (TURN-like allocations on the mesh machines) is not built; it waits for
measurements that show calls need it.

### 9.5 Calls

`callIceCandidateTypes(policy)` gives the candidate types the picker allows (host and server-reflexive only where it
would show an address) and `checkCallCandidate` / `checkCallSdpCandidates` check a line or an SDP against them, on all
three ports with vectors. A loopback host candidate passes under any policy: the callee phone gathers only that one,
behind its own TURN responder, and it shows nobody an address. Today every call is with someone the phone treats as a
stranger (a voi.ci caller), the caller is relay-only and the callee gathers loopback only, so nothing changes; a call
between trusted parties that may go direct uses these checks when it is built.

### 9.6 What milestone 2 tests

- Rust (`flagship-overlay/src/natsim.rs`, a user-space NAT whose mappings are real loopback sockets): two
  port-restricted cone NATs punch through (and fail without the box's punch datagrams); full cones connect; a symmetric
  NAT reads as `dependent` and does not get through a restricted one; UDP blocked finds nothing and gives up within
  the window; a key the binding doesn't name and a caller no offer named fail before the inner TLS (the backend sees
  no connection); a network change mid-request follows the connection through a cone (QUIC migration) and stalls
  behind a restricted NAT, where the caller resends over the relay (LAN-direct's rule; Android's interceptor and iOS's
  funnel charge the failure to the UDP path). Relay echo: Rust and TS.
- Box (`server-daemon/tests/overlayUdp.test.ts`): an owner device gets candidates and an STK-vouched key the phone's
  check accepts; a stranger gets a refusal, no candidate and no punch; host candidates are LAN and public only; the
  route refuses companions; the real binary speaks the line protocol, refuses an unnamed caller and a wrong key, and
  carries the box's TLS end to end into the zone gate. Opt-in: `strangerDirect.test.ts`.
- Phones: vectors on Kotlin and Swift; Android `UdpDirectTest` (no offer to a stranger, nothing dialed without the
  STK's binding, the binding's SPKI passed as the pin, the certificate check before any stream, the bridge OkHttp
  connects to) and `QuinnPunchTest` (the real library built for the host, through its JNI surface, against the box's
  binary: refused before an offer, refused for another key, a stream end to end from the port first used for STUN);
  `flagship-overlay-ffi`'s Rust tests (pinned dial and stream, wrong key, bad arguments, a dual-stack socket); iOS
  `OverlayPunchTests` on macOS against the box's binary (refused before an offer, refused for the wrong key, a stream
  end to end from the port first used for STUN).
- Not run: two real NATs (gym or lab), any real phone, box or relay; the box's UDP port through a real home router;
  the Fly UDP services (never deployed).

### 9.7 Android's QUIC stack: quinn through the NDK (decided 2026-11-30)

The owner chose the box's own QUIC for Android: **quinn 0.11.12** (MIT/Apache), the code the box runs, over JNI. kwik
(LGPL-3.0) and quiche were ruled out; kwik is gone from the tree.

- **Library**: `rust/crates/flagship-overlay-ffi`, `libflagship_overlay_ffi.so`. Its dial is `flagship-overlay`'s own
  `Overlay::dial` (every target at once, first handshake wins, at most 8 targets, window at most 10 s) with the
  `PinnedSpki` verifier, so a key other than the one the binding names fails the handshake. It takes a duplicate of
  the descriptor of the `DatagramSocket` the provider used for STUN (the punched mapping), and the endpoint owns the
  duplicate; the phone's copy is closed. One tokio runtime (two workers) is owned by the library; handles are registry
  numbers, never pointers, so a stale one is refused. JNI: `QuinnQuic` (dial, certificate, is-open, open stream,
  read, write, finish, close stream, close; negative codes for refusals).
- **Kotlin**: `QuinnQuicDialer` (`core/overlay/QuinnQuic.kt`; the descriptor from
  `ParcelFileDescriptor.fromDatagramSocket`) is the registry's dialer whenever the library loads; a build without it
  keeps `UnavailableQuicDialer` and offers no path. The provider checks the STK's binding against the overlay address
  before it dials and passes the binding's SPKI hash as the pin.
- **Build and ship**: exactly as `libflagship_turn_ffi.so`. `.github/workflows/libwebrtc.yml` (`turn-android`) builds
  both libraries per ABI the app ships (arm64-v8a, armeabi-v7a, x86_64; NDK API 29, 16 KB pages, the workspace's
  release profile) into the same `flagship-turn-android.zip`, which the app takes only by its checksum in
  `tools/libwebrtc/artifacts.sha256` (`use-artifacts.sh --record`, then `pin-release.sh`); the media lane checks the
  APK carries it. Until a run is pinned, a release build gets the old zip and udp-direct stays not available.
- **Size**: stripped, per ABI: arm64-v8a 1.98 MB (about 1.0 MB compressed), armeabi-v7a 1.28 MB (0.78), x86_64
  2.30 MB (1.08). A phone installing from Play gets its own ABI only: about +2 MB installed, +1 MB download.
- **Dependencies**: nothing new to the workspace beyond the crate itself (quinn, rustls with ring, tokio, jni-sys
  0.3.0, all already pinned); cargo-deny licenses, bans and sources ok for it.

## 10. Open

- Whether devices other than phones (Studios) join as `device` peers in stage 1 or wait for stage 2.
- The owner's opt-in for strangers exists (2026-11-29): a per-server sensitive order
  `flagship/overlay-stranger-direct/v1|<serverDomain>|<on|off>|<issuedAt>` (admin root; the IRK only where none is
  pinned), signed behind a fresh biometric after the address warning on the server page of all three apps ("Direct
  paths for strangers"), checked and kept by the box (`transport/strangerDirect.ts`,
  `GET|POST /api/screens/overlay/stranger-direct`, `overlay.strangerDirect` in server-detail), off by default and off
  on a damaged file. The box's punch answer reads it. No stranger reaches the punch route today (it is behind the
  paired-session gate), so it changes nothing until a stranger-facing UDP feature uses it.
- Android's udp-direct on a real phone and through two real NATs; the 32-bit (armeabi-v7a) and x86_64 libraries are
  built but run only on the host and in CI's compile checks (§9.7).
- An address book for overlay addresses typed by people (a box's address shown on its page) is UI work for when
  an address is something a person uses.
