using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;

namespace Muara.Server.Endpoints;

public static class HealthEndpoints
{
    public static IEndpointRouteBuilder MapHealthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/healthz", async (
            IDbContextFactory<MuaraDbContext> dbContextFactory,
            IUpstreamCircuitBreaker circuitBreaker,
            CancellationToken ct) =>
        {
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var profilesCount = await db.Profiles.AsNoTracking().CountAsync(ct).ConfigureAwait(false);
            var upstreams = await db.Upstreams
                .AsNoTracking()
                .Select(u => new { u.Slug, u.Enabled, u.HealthState })
                .ToListAsync(ct)
                .ConfigureAwait(false);

            var upstreamsOnline = 0;
            foreach (var upstream in upstreams)
            {
                if (!upstream.Enabled)
                {
                    continue;
                }

                var snap = circuitBreaker.GetSnapshot(upstream.Slug);
                var effectiveState = !string.Equals(snap.HealthState, MuaraConstants.HealthStates.Unknown, StringComparison.Ordinal)
                    ? snap.HealthState
                    : upstream.HealthState;

                if (string.Equals(effectiveState, MuaraConstants.HealthStates.Online, StringComparison.Ordinal))
                {
                    upstreamsOnline++;
                }
            }

            return Results.Ok(new
            {
                status = "ok",
                version = MuaraVersion.Current,
                profilesCount,
                upstreamsOnline,
                upstreamsTotal = upstreams.Count
            });
        });

        return endpoints;
    }
}
