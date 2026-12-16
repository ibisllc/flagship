using System.Text;
using System.Text.Json;
using Xunit;

namespace Flagship.Builder.Tests;

// fixtures/recipe-chain.json: a browser-made recipe under test roots
// (packages/flagship-builder/tests/loadBlobChain.test.ts writes it).
public class RecipeChainTests
{
    private static (string Json, string Pins, long Now) Fixture()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Resources", "recipe-chain.json")));
        var root = doc.RootElement;
        return (root.GetProperty("recipe").GetString()!, root.GetProperty("pins").GetRawText(), root.GetProperty("now").GetInt64());
    }

    [Fact]
    public void ABrowserRecipeLoadsThroughItsChainAndAsksForTheAccount()
    {
        var (json, pins, now) = Fixture();
        var recipe = RecipeLoader.Load(Encoding.UTF8.GetBytes(json), DateTimeOffset.FromUnixTimeMilliseconds(now), pins);
        Assert.True(recipe.NeedsAccountConfirmation);
        Assert.Equal("alice", recipe.Username);
    }

    [Fact]
    public void ItIsRefusedUnderTheAppsOwnRootsOrWhenAltered()
    {
        var (json, pins, now) = Fixture();
        Assert.NotNull(RecipeChain.Verify(json, now));
        Assert.NotNull(RecipeChain.Verify(json.Replace(new string('a', 40), new string('b', 40)), now, pins));
    }
}
