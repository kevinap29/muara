using System.Globalization;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Muara.Core.Data;

namespace Muara.Server.Security;

public sealed record AdminSessionContext(string SessionHash, string CsrfNonce, DateTimeOffset ExpiresUtc);

/// <summary>
/// Authenticates <c>/admin/api/*</c> requests (except <c>POST /admin/api/auth/login</c>) via the
/// <c>muara_admin_session</c> HttpOnly cookie and enforces <c>X-Muara-CSRF</c> on mutating requests.
/// </summary>
public sealed class AdminSessionAuthMiddleware(
    RequestDelegate next,
    IDbContextFactory<MuaraDbContext> dbContextFactory)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "/";

        if (!path.StartsWith("/admin/api/", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(path, "/admin/api", StringComparison.OrdinalIgnoreCase))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (HttpMethods.IsPost(context.Request.Method) &&
            string.Equals(path, "/admin/api/auth/login", StringComparison.OrdinalIgnoreCase))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!context.Request.Cookies.TryGetValue(ServerConstants.AdminSessionCookieName, out var rawToken) ||
            string.IsNullOrWhiteSpace(rawToken))
        {
            await WriteErrorAsync(
                context,
                StatusCodes.Status401Unauthorized,
                ServerConstants.ErrorCodes.Unauthorized,
                "Authentication required.").ConfigureAwait(false);
            return;
        }

        var sessionHash = TokenCrypto.ComputeSha256Hex(rawToken);
        await using var db = await dbContextFactory.CreateDbContextAsync(context.RequestAborted).ConfigureAwait(false);
        var session = await db.AdminSessions
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.SessionHash == sessionHash, context.RequestAborted)
            .ConfigureAwait(false);

        if (session is null ||
            session.RevokedUtc is not null ||
            !DateTimeOffset.TryParse(session.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expiresUtc) ||
            expiresUtc <= DateTimeOffset.UtcNow)
        {
            await WriteErrorAsync(
                context,
                StatusCodes.Status401Unauthorized,
                ServerConstants.ErrorCodes.Unauthorized,
                "Session is invalid or expired.").ConfigureAwait(false);
            return;
        }

        if (DualPortIsolationMiddleware.IsMutatingMethod(context.Request.Method))
        {
            var csrfValues = context.Request.Headers[ServerConstants.CsrfHeaderName];
            if (csrfValues.Count != 1 ||
                string.IsNullOrEmpty(csrfValues[0]) ||
                !TokenCrypto.FixedTimeEquals(csrfValues[0], session.CsrfNonce))
            {
                await WriteErrorAsync(
                    context,
                    StatusCodes.Status403Forbidden,
                    ServerConstants.ErrorCodes.CsrfInvalid,
                    "Missing or invalid CSRF token.").ConfigureAwait(false);
                return;
            }
        }

        context.Items[ServerConstants.AdminSessionItemKey] = new AdminSessionContext(
            session.SessionHash,
            session.CsrfNonce,
            expiresUtc);

        await next(context).ConfigureAwait(false);
    }

    private static Task WriteErrorAsync(HttpContext context, int statusCode, string errorCode, string message)
    {
        context.Response.StatusCode = statusCode;
        return context.Response.WriteAsJsonAsync(
            new { errorCode, message },
            context.RequestAborted);
    }
}
