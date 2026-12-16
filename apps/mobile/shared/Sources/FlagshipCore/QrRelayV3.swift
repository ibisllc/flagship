import Foundation
import FlagshipAPI

/// The relay leg of QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1, §34.3): `/qr-pipe/<sid>?role=…&v=3` on the
/// control apex, a two-way pipe for one session (apps/com/src/buildRelay.ts "v3"). The displayer connects as
/// `browser`, the scanner as `phone`. The relay sees only the key-agreement frames and AES-GCM boxes; every check is
/// `QrPipeV3`'s. Relay notices (`{ kind }`) are kept apart from pipe frames (`{ t }`); any end of the session (the
/// peer left, expired, a bad frame, the socket closed) fails the next read with `session-closed` or `expired`.
/// One attempt per session: nothing reconnects (orchestrator decision 2026-12-05, re-review R-6).
/// Port of the webapp's `lib/qrRelayV3.js`.
public protocol QrRelayV3Pipe: AnyObject, Sendable {
    /// Sends one frame (a JSON object; sent as its canonical text).
    func send(_ frame: JSONValue) async throws
    /// The next pipe frame, as the text the relay forwarded (QrPipeV3 parses it strictly).
    func next() async throws -> JSONValue
    /// Displayer only: resolves once the scanner joined the session.
    func peerJoined() async throws
    /// Sends `{ "t": "abort" }` (best effort) and closes: the session ends for both sides.
    func abort() async
    /// Closes the socket (the session ends for the other side too).
    func close() async
}

public enum QrRelayV3Role: String, Sendable { case displayer, scanner }

/// Opens the relay for one session; tests pass an in-memory pair.
public typealias QrRelayV3Opener = @Sendable (_ sid: [UInt8], _ role: QrRelayV3Role) async throws -> QrRelayV3Pipe

/// Collects frames, notices and waiters; shared by the live socket and the in-memory pair.
actor QrRelayV3Inbox {
    private var frames: [JSONValue] = []
    private var waiters: [CheckedContinuation<JSONValue, Error>] = []
    private var joined = false
    private var joinWaiters: [CheckedContinuation<Void, Error>] = []
    private(set) var ended: String?

    func push(_ frame: JSONValue) {
        if ended != nil { return }
        if !waiters.isEmpty { waiters.removeFirst().resume(returning: frame) } else { frames.append(frame) }
    }

    func markJoined() {
        joined = true
        for w in joinWaiters { w.resume() }
        joinWaiters.removeAll()
    }

    func fail(_ code: String) {
        if ended != nil { return }
        ended = code
        for w in waiters { w.resume(throwing: QrPipeError(code)) }
        for w in joinWaiters { w.resume(throwing: QrPipeError(code)) }
        waiters.removeAll()
        joinWaiters.removeAll()
    }

    func next() async throws -> JSONValue {
        if !frames.isEmpty { return frames.removeFirst() }
        if let e = ended { throw QrPipeError(e) }
        return try await withCheckedThrowingContinuation { waiters.append($0) }
    }

    func peerJoined() async throws {
        if joined { return }
        if let e = ended { throw QrPipeError(e) }
        try await withCheckedThrowingContinuation { joinWaiters.append($0) }
    }
}

/// The live relay over a `URLSessionWebSocketTask`.
public final class LiveQrRelayV3: QrRelayV3Pipe, @unchecked Sendable {
    private let task: URLSessionWebSocketTask
    private let inbox = QrRelayV3Inbox()

    /// `wss://<controlHost>/qr-pipe/<sid>?role=browser|phone&v=3`; resolves once the relay accepted the socket.
    public static func open(sid: [UInt8], role: QrRelayV3Role, controlHost: String, secure: Bool = true,
                            session: URLSession = .shared) async throws -> LiveQrRelayV3 {
        guard sid.count == QrPipeV3.sidLen else { throw QrPipeError("bad-encoding") }
        let r = role == .displayer ? "browser" : "phone"
        guard let url = URL(string: "\(secure ? "wss" : "ws")://\(controlHost)/qr-pipe/\(QrPipeV3.b64u(sid))?role=\(r)&v=3") else {
            throw QrPipeError("bad-encoding")
        }
        let pipe = LiveQrRelayV3(task: try session.gatedWebSocketTask(with: url))
        try await pipe.start()
        return pipe
    }

    private init(task: URLSessionWebSocketTask) {
        self.task = task
        task.maximumMessageSize = QrPipeV3.frameMax + 1024
    }

    private func start() async throws {
        task.resume()
        let accepted = AsyncThrowingStream<Void, Error> { cont in
            Task { await self.readLoop(onAccepted: { cont.yield(()); cont.finish() }, onEnd: { cont.finish(throwing: QrPipeError($0)) }) }
        }
        for try await _ in accepted { return }
        throw QrPipeError("session-closed")
    }

    private func readLoop(onAccepted: @escaping () -> Void, onEnd: @escaping (String) -> Void) async {
        var acceptedOnce = false
        while true {
            let msg: URLSessionWebSocketTask.Message
            do { msg = try await task.receive() } catch {
                await inbox.fail("session-closed")
                if !acceptedOnce { onEnd("session-closed") }
                return
            }
            guard case .string(let text) = msg, let v = QrPipeV3.parseStrict(text), let o = v.object else {
                await inbox.fail("session-closed")
                if !acceptedOnce { onEnd("session-closed") }
                task.cancel(with: .normalClosure, reason: nil)
                return
            }
            if let kind = o["kind"]?.string {
                switch kind {
                case "accepted":
                    if !acceptedOnce { acceptedOnce = true; onAccepted() }
                case "peer-joined":
                    await inbox.markJoined()
                default:
                    let code = kind == "expired" ? "expired" : "session-closed"
                    await inbox.fail(code)
                    if !acceptedOnce { onEnd(code) }
                    task.cancel(with: .normalClosure, reason: nil)
                    return
                }
                continue
            }
            await inbox.push(.string(text))
        }
    }

    public func send(_ frame: JSONValue) async throws {
        if let e = await inbox.ended { throw QrPipeError(e) }
        let text = try CanonicalJson.canonicalJson(frame)
        do { try await task.send(.string(text)) } catch {
            await inbox.fail("session-closed")
            throw QrPipeError("session-closed")
        }
    }

    public func next() async throws -> JSONValue { try await inbox.next() }
    public func peerJoined() async throws { try await inbox.peerJoined() }

    public func abort() async {
        if await inbox.ended == nil, let text = try? CanonicalJson.canonicalJson(QrPipeV3.abortFrame) {
            try? await task.send(.string(text))
        }
        await close()
    }

    public func close() async {
        await inbox.fail("session-closed")
        task.cancel(with: .normalClosure, reason: nil)
    }
}

/// Two ends of an in-memory relay with the v3 relay's behaviour (frames forwarded as text, `peer-joined` to the
/// displayer, an abort or close ends it for both). Tests and the mock gym.
public final class MemoryQrRelayV3: QrRelayV3Pipe, @unchecked Sendable {
    private let inbox = QrRelayV3Inbox()
    private weak var peer: MemoryQrRelayV3?

    /// (displayer, scanner); the displayer sees `peer-joined` at once.
    public static func pair() async -> (displayer: MemoryQrRelayV3, scanner: MemoryQrRelayV3) {
        let d = MemoryQrRelayV3(), s = MemoryQrRelayV3()
        d.peer = s
        s.peer = d
        await d.inbox.markJoined()
        return (d, s)
    }

    public func send(_ frame: JSONValue) async throws {
        if let e = await inbox.ended { throw QrPipeError(e) }
        let text = try CanonicalJson.canonicalJson(frame)
        if QrPipeV3.isAbort(frame) {
            await peer?.inbox.fail("session-closed")
            await inbox.fail("session-closed")
            return
        }
        await peer?.inbox.push(.string(text))
    }

    public func next() async throws -> JSONValue { try await inbox.next() }
    public func peerJoined() async throws { try await inbox.peerJoined() }

    public func abort() async {
        await peer?.inbox.fail("session-closed")
        await inbox.fail("session-closed")
    }

    public func close() async {
        await peer?.inbox.fail("session-closed")
        await inbox.fail("session-closed")
    }
}
