using System;
using System.IO;
using System.Text.Json;
using Jint;

namespace Flagship.Builder;

/// <summary>
/// Verifies a browser-made recipe's chain to the pinned offline root (pq-suites.md §31.9) by running the same verifier
/// the command line does (packages/flagship-builder engine/recipe-verify.js). Hybrid signatures take some seconds here,
/// so callers stay off the UI thread.
/// </summary>
public static class RecipeChain
{
    private static readonly object Gate = new();
    private static Engine? _engine;

    /// <summary>null when the chain holds; otherwise the refusal code, for the log.</summary>
    public static string? Verify(string recipeJson, long nowMs, string? trustPins = null)
    {
        try
        {
            lock (Gate)
            {
                var engine = _engine ??= Create();
                var api = engine.GetValue("FlagshipRecipeTrust").AsObject();
                var call = engine.Invoke(api.Get("verifyRecipeChain"), recipeJson, nowMs, null,
                    trustPins is null ? null : engine.Evaluate("(" + trustPins + ")")).AsString();
                using var result = JsonDocument.Parse(call);
                return result.RootElement.GetProperty("ok").GetBoolean()
                    ? null
                    : result.RootElement.GetProperty("reason").GetString() ?? "refused";
            }
        }
        catch (Exception e) { return e.Message; }
    }

    private static Engine Create()
    {
        using var stream = typeof(RecipeChain).Assembly.GetManifestResourceStream("Flagship.Builder.Resources.recipe-verify.js")
            ?? throw new InvalidDataException("recipe verifier is not embedded");
        using var reader = new StreamReader(stream);
        var engine = new Engine(o => o.Strict());
        engine.Execute(reader.ReadToEnd());
        return engine;
    }
}
