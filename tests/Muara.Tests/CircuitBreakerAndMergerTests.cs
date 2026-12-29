using System.Text.Json;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Proxy;
using Xunit;

namespace Muara.Tests;

public sealed class CircuitBreakerAndMergerTests
{
    [Fact]
    public void UpstreamCircuitBreaker_TransitionsCleanlyThroughDegradedOfflineHalfOpenAndPaused()
    {
        var clock = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);
        var opts = Options.Create(new MuaraOptions
        {
            Proxy = new ProxyOptions
            {
                CircuitBreakerFailureThreshold = 2,
                CircuitBreakerCooldownSeconds = 15
            }
        });

        var cb = new UpstreamCircuitBreaker(opts, () => clock);

        Assert.True(cb.CanAttempt("haspra"));

        cb.RecordFailure("haspra", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Degraded, cb.GetSnapshot("haspra").HealthState);
        Assert.True(cb.CanAttempt("haspra"));

        cb.RecordFailure("haspra", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Offline, cb.GetSnapshot("haspra").HealthState);
        Assert.False(cb.CanAttempt("haspra"));

        // Advance past cooldown -> half-open probe permitted.
        clock = clock.AddSeconds(16);
        Assert.True(cb.CanAttempt("haspra"));

        cb.RecordSuccess("haspra");
        Assert.Equal(MuaraConstants.HealthStates.Online, cb.GetSnapshot("haspra").HealthState);

        cb.SetPaused("haspra", paused: true);
        Assert.Equal(MuaraConstants.HealthStates.Paused, cb.GetSnapshot("haspra").HealthState);
        Assert.False(cb.CanAttempt("haspra"));

        cb.Remove("haspra");
        var removedSnapshot = cb.GetSnapshot("haspra");
        Assert.Equal(MuaraConstants.HealthStates.Unknown, removedSnapshot.HealthState);
        Assert.Equal(0, removedSnapshot.ConsecutiveFailures);
        Assert.Null(removedSnapshot.LastCheckedUtc);
        Assert.Null(removedSnapshot.LastError);
        Assert.True(cb.CanAttempt("haspra"));
    }

    [Fact]
    public void ToolCatalogMerger_ClonesExecutionAndIconsLosslessly()
    {
        var inputSchema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();
        var originalIconSizes = new List<string> { "48x48", "any" };

        var batch = new UpstreamToolBatch(
            "vaultra",
            MuaraConstants.ToolPrefixModes.None,
            [
                new Tool
                {
                    Name = "memory_store",
                    InputSchema = inputSchema,
#pragma warning disable MCPEXP001
                    Execution = new ToolExecution { TaskSupport = ToolTaskSupport.Optional },
#pragma warning restore MCPEXP001
                    Icons =
                    [
                        new Icon
                        {
                            Source = "https://example.com/icon.svg",
                            MimeType = "image/svg+xml",
                            Sizes = originalIconSizes,
                            Theme = "dark"
                        }
                    ]
                }
            ]);

        var merged = ToolCatalogMerger.Merge("default", [batch], [], []);
        var cloned = Assert.Single(merged.Tools);

#pragma warning disable MCPEXP001
        Assert.NotNull(cloned.Execution);
        Assert.Equal(ToolTaskSupport.Optional, cloned.Execution!.TaskSupport);
#pragma warning restore MCPEXP001
        Assert.NotNull(cloned.Icons);
        var clonedIcon = Assert.Single(cloned.Icons!);
        Assert.Equal("https://example.com/icon.svg", clonedIcon.Source);
        Assert.Equal("image/svg+xml", clonedIcon.MimeType);
        Assert.Equal(["48x48", "any"], clonedIcon.Sizes);
        Assert.Equal("dark", clonedIcon.Theme);

        // Mutating cloned Sizes list must not affect source list.
        clonedIcon.Sizes!.Add("128x128");
        Assert.Equal(2, originalIconSizes.Count);
    }

    [Fact]
    public void ToolCatalogAggregator_ComputeToolsFingerprint_ChangesOnMetadataMutations()
    {
        var schema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();

        Tool CreateBase() => new()
        {
            Name = "search",
            Title = "Search",
            Description = "Find items",
            InputSchema = schema,
            Annotations = new ToolAnnotations
            {
                Title = "Search Hint",
                ReadOnlyHint = true,
                DestructiveHint = false,
                IdempotentHint = true,
                OpenWorldHint = false
            },
#pragma warning disable MCPEXP001
            Execution = new ToolExecution { TaskSupport = ToolTaskSupport.Forbidden },
#pragma warning restore MCPEXP001
            Icons = [new Icon { Source = "https://example.com/a.svg", MimeType = "image/svg+xml", Sizes = ["any"], Theme = "dark" }],
            Meta = new System.Text.Json.Nodes.JsonObject { ["version"] = 1 }
        };

        var baseline = ToolCatalogAggregator.ComputeToolsFingerprint([CreateBase()]);

        var titleChanged = CreateBase();
        titleChanged.Title = "Search v2";
        Assert.NotEqual(baseline, ToolCatalogAggregator.ComputeToolsFingerprint([titleChanged]));

        var annotationsChanged = CreateBase();
        annotationsChanged.Annotations!.OpenWorldHint = true;
        Assert.NotEqual(baseline, ToolCatalogAggregator.ComputeToolsFingerprint([annotationsChanged]));

        var executionChanged = CreateBase();
#pragma warning disable MCPEXP001
        executionChanged.Execution!.TaskSupport = ToolTaskSupport.Required;
#pragma warning restore MCPEXP001
        Assert.NotEqual(baseline, ToolCatalogAggregator.ComputeToolsFingerprint([executionChanged]));

        var iconsChanged = CreateBase();
        iconsChanged.Icons![0].Theme = "light";
        Assert.NotEqual(baseline, ToolCatalogAggregator.ComputeToolsFingerprint([iconsChanged]));

        var metaChanged = CreateBase();
        metaChanged.Meta!["version"] = 2;
        Assert.NotEqual(baseline, ToolCatalogAggregator.ComputeToolsFingerprint([metaChanged]));
    }

    [Fact]
    public void ToolCatalogMerger_PreservesSchemasLosslessly_AndAutoPrefixesCollisionsOnly()
    {
        var inputSchema = JsonDocument.Parse("""
            {
              "type": "object",
              "properties": {
                "query": { "type": "string", "minLength": 1, "maxLength": 200 }
              },
              "required": ["query"]
            }
            """).RootElement.Clone();

        var outputSchema = JsonDocument.Parse("""
            {
              "type": "object",
              "properties": {
                "hits": { "type": "array", "items": { "type": "string" } }
              },
              "required": ["hits"]
            }
            """).RootElement.Clone();

        var vaultraBatch = new UpstreamToolBatch(
            "vaultra",
            MuaraConstants.ToolPrefixModes.Auto,
            [
                new Tool
                {
                    Name = "memory_search",
                    Title = "Search Memories",
                    Description = "Searches memory vault",
                    InputSchema = inputSchema,
                    OutputSchema = outputSchema,
                    Annotations = new ToolAnnotations { ReadOnlyHint = true, IdempotentHint = true }
                },
                new Tool
                {
                    Name = "search",
                    Description = "Generic search in Vaultra",
                    InputSchema = inputSchema
                }
            ]);

        var githubBatch = new UpstreamToolBatch(
            "github",
            MuaraConstants.ToolPrefixModes.Auto,
            [
                new Tool
                {
                    Name = "search",
                    Description = "Generic search in GitHub",
                    InputSchema = inputSchema
                }
            ]);

        var merged = ToolCatalogMerger.Merge("default", [vaultraBatch, githubBatch], [], []);

        // Non-colliding tool keeps bare name and preserves full InputSchema, OutputSchema, Annotations.
        Assert.True(merged.Routes.TryGetValue("memory_search", out var memRoute));
        Assert.Equal("vaultra", memRoute.UpstreamSlug);
        Assert.NotNull(memRoute.ToolDefinition.OutputSchema);
        Assert.Equal("array", memRoute.ToolDefinition.OutputSchema!.Value.GetProperty("properties").GetProperty("hits").GetProperty("type").GetString());
        Assert.True(memRoute.ToolDefinition.Annotations!.ReadOnlyHint);

        // Colliding tool "search" is automatically disambiguated across both upstreams.
        Assert.False(merged.Routes.ContainsKey("search"));
        Assert.True(merged.Routes.TryGetValue("github__search", out var ghRoute));
        Assert.Equal("search", ghRoute.UpstreamToolName);
        Assert.True(merged.Routes.TryGetValue("vaultra__search", out var vlRoute));
        Assert.Equal("search", vlRoute.UpstreamToolName);
    }
}
