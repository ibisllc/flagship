import Foundation
import JavaScriptCore

/// Verifies a recipe's chain to the pinned offline root (pq-suites.md §31.9) by running the same
/// verifier the command line and Windows Studio do (`packages/flagship-builder/engine/recipe-verify.js`, a verbatim
/// copy shipped as a resource) in JavaScriptCore. Hybrid signatures take some seconds, so callers stay off the main
/// thread.
public enum RecipeChain {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var context: JSContext?
    /// One recipe is loaded several times on its way to a disk; a chain that held is not checked again for a while.
    nonisolated(unsafe) private static var held: (key: String, at: Int64)?
    private static let heldForMs: Int64 = 10 * 60_000

    /// nil when the chain holds; otherwise the refusal code, for the log. `trustPins` is for tests (a JSON object);
    /// the app verifies against the roots baked into the verifier.
    public static func verify(recipeJSON: String, nowMs: Int64, trustPins: String? = nil) -> String? {
        lock.lock(); defer { lock.unlock() }
        let key = (trustPins ?? "") + "\n" + recipeJSON
        if let h = held, h.key == key, nowMs >= h.at, nowMs - h.at < heldForMs { return nil }
        do {
            let ctx = try context ?? makeContext()
            context = ctx
            guard let api = ctx.objectForKeyedSubscript("FlagshipRecipeTrust"), !api.isUndefined,
                  let fn = api.objectForKeyedSubscript("verifyRecipeChain"), !fn.isUndefined
            else { return "verifier-missing" }
            var pins: Any = NSNull()
            if let trustPins, let v = ctx.evaluateScript("(" + trustPins + ")") { pins = v }
            ctx.exception = nil
            let out = fn.call(withArguments: [recipeJSON, Double(nowMs), NSNull(), pins])
            if let exc = ctx.exception { return exc.toString() ?? "refused" }
            guard let text = out?.toString(), let data = text.data(using: .utf8),
                  let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { return "refused" }
            if (o["ok"] as? Bool) != true { return (o["reason"] as? String) ?? "refused" }
            held = (key, nowMs)
            return nil
        } catch {
            return "\(error)"
        }
    }

    private static func makeContext() throws -> JSContext {
        let url = Bundle.main.url(forResource: "recipe-verify", withExtension: "js")
            ?? Bundle.module.url(forResource: "recipe-verify", withExtension: "js")
        guard let url, let ctx = JSContext() else { throw PreseedEngine.EngineError.bundleMissing }
        var failure: String?
        ctx.exceptionHandler = { _, e in failure = e?.toString() }
        ctx.evaluateScript(try String(contentsOf: url, encoding: .utf8))
        if let failure { throw PreseedEngine.EngineError.evaluationFailed(failure) }
        return ctx
    }
}
