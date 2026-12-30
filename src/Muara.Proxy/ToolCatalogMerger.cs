using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed record UpstreamToolBatch(
    string UpstreamSlug,
    string ToolPrefixMode,
    IReadOnlyList<Tool> Tools);

public static class ToolCatalogMerger
{
    public static AggregatedProfileCatalog Merge(
        string profileSlug,
        IReadOnlyList<UpstreamToolBatch> batches,
        IReadOnlyList<string> offlineUpstreams,
        IReadOnlyList<string> pausedUpstreams)
    {
        ArgumentNullException.ThrowIfNull(batches);

        // Count raw names across non-always-prefixed upstreams to detect collisions for "auto" mode.
        var rawNameCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var batch in batches)
        {
            if (string.Equals(batch.ToolPrefixMode, MuaraConstants.ToolPrefixModes.Prefix, StringComparison.Ordinal))
            {
                continue;
            }

            var seenInUpstream = new HashSet<string>(StringComparer.Ordinal);
            foreach (var tool in batch.Tools)
            {
                if (seenInUpstream.Add(tool.Name))
                {
                    rawNameCounts[tool.Name] = rawNameCounts.TryGetValue(tool.Name, out var c) ? c + 1 : 1;
                }
            }
        }

        var mergedTools = new List<Tool>();
        var routes = new Dictionary<string, ToolRouteEntry>(StringComparer.Ordinal);

        foreach (var batch in batches.OrderBy(b => b.UpstreamSlug, StringComparer.Ordinal))
        {
            foreach (var upstreamTool in batch.Tools)
            {
                var publicName = ResolvePublicName(batch.UpstreamSlug, batch.ToolPrefixMode, upstreamTool.Name, rawNameCounts, routes);
                var cloned = CloneToolWithName(upstreamTool, publicName);

                var route = new ToolRouteEntry(
                    publicName,
                    batch.UpstreamSlug,
                    upstreamTool.Name,
                    cloned);

                routes[publicName] = route;
                mergedTools.Add(cloned);
            }
        }

        return new AggregatedProfileCatalog(
            profileSlug,
            mergedTools,
            routes,
            offlineUpstreams,
            pausedUpstreams);
    }

    private static string ResolvePublicName(
        string upstreamSlug,
        string prefixMode,
        string originalName,
        Dictionary<string, int> rawNameCounts,
        Dictionary<string, ToolRouteEntry> existingRoutes)
    {
        var prefixed = $"{upstreamSlug}__{originalName}";

        if (string.Equals(prefixMode, MuaraConstants.ToolPrefixModes.Prefix, StringComparison.Ordinal))
        {
            return EnsureUnique(prefixed, upstreamSlug, existingRoutes);
        }

        if (string.Equals(prefixMode, MuaraConstants.ToolPrefixModes.Auto, StringComparison.Ordinal))
        {
            var hasCollision = rawNameCounts.TryGetValue(originalName, out var count) && count > 1;
            var candidate = hasCollision ? prefixed : originalName;
            return EnsureUnique(candidate, upstreamSlug, existingRoutes);
        }

        // ToolPrefixModes.None: preserve raw name unless already occupied, then fall back safely to prefixed.
        return existingRoutes.ContainsKey(originalName)
            ? EnsureUnique(prefixed, upstreamSlug, existingRoutes)
            : originalName;
    }

    private static string EnsureUnique(
        string candidate,
        string upstreamSlug,
        Dictionary<string, ToolRouteEntry> existingRoutes)
    {
        if (!existingRoutes.ContainsKey(candidate))
        {
            return candidate;
        }

        var prefixed = candidate.StartsWith($"{upstreamSlug}__", StringComparison.Ordinal)
            ? candidate
            : $"{upstreamSlug}__{candidate}";

        if (!existingRoutes.ContainsKey(prefixed))
        {
            return prefixed;
        }

        var suffix = 2;
        while (existingRoutes.ContainsKey($"{prefixed}_{suffix}"))
        {
            suffix++;
        }

        return $"{prefixed}_{suffix}";
    }

    private static Tool CloneToolWithName(Tool source, string publicName)
    {
        var cloned = new Tool
        {
            Name = publicName,
            Title = source.Title,
            Description = source.Description,
            InputSchema = source.InputSchema.Clone(),
            OutputSchema = source.OutputSchema?.Clone(),
            Annotations = source.Annotations is null
                ? null
                : new ToolAnnotations
                {
                    Title = source.Annotations.Title,
                    ReadOnlyHint = source.Annotations.ReadOnlyHint,
                    DestructiveHint = source.Annotations.DestructiveHint,
                    IdempotentHint = source.Annotations.IdempotentHint,
                    OpenWorldHint = source.Annotations.OpenWorldHint
                },
            Icons = source.Icons is null
                ? null
                : source.Icons.Select(icon => new Icon
                {
                    Source = icon.Source,
                    MimeType = icon.MimeType,
                    Sizes = icon.Sizes is null ? null : [.. icon.Sizes],
                    Theme = icon.Theme
                }).ToList(),
            Meta = source.Meta is null ? null : (JsonObject?)source.Meta.DeepClone()
        };

#pragma warning disable MCPEXP001
        if (source.Execution is not null)
        {
            cloned.Execution = new ToolExecution
            {
                TaskSupport = source.Execution.TaskSupport
            };
        }
#pragma warning restore MCPEXP001

        return cloned;
    }
}
