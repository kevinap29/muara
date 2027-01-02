using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Mediator;
using Muara.Server.Cli;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server.Features.Auth;

public sealed record AdminSessionDto(
    bool Authenticated,
    string CsrfNonce,
    DateTimeOffset ExpiresUtc);

public sealed record AdminLoginResult(
    string SessionToken,
    AdminSessionDto Session);

public sealed record AdminLoginCommand(string Passphrase) : IRequest<Result<AdminLoginResult>>;

public sealed record AdminLogoutCommand(string SessionHash) : IRequest<Result>;

public sealed record GetCurrentAdminSessionQuery(string SessionHash) : IRequest<Result<AdminSessionDto>>;

public sealed class AdminLoginHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IOptions<MuaraOptions> options,
    IGatewaySettingsProvider? settingsProvider = null) : IRequestHandler<AdminLoginCommand, Result<AdminLoginResult>>
{
    public async Task<Result<AdminLoginResult>> HandleAsync(AdminLoginCommand request, CancellationToken ct = default)
    {
        // Always return the same generic failure so callers cannot probe whether a hash is missing vs wrong.
        if (!PassphraseHasher.Verify(request.Passphrase, options.Value.Security.OwnerPassphraseHash))
        {
            return Result<AdminLoginResult>.Failure(
                ServerConstants.ErrorCodes.Unauthorized,
                "Invalid credentials.");
        }

        var now = DateTimeOffset.UtcNow;
        var ttlHours = Math.Max(1, settingsProvider?.Current.AdminSessionTtlHours ?? options.Value.Auth.AdminSessionTtlHours);
        var expiresUtc = now.AddHours(ttlHours);
        var sessionToken = TokenCrypto.GenerateAdminSessionToken();
        var csrfNonce = TokenCrypto.GenerateNonce();

        var entity = new AdminSessionEntity
        {
            SessionHash = TokenCrypto.ComputeSha256Hex(sessionToken),
            CsrfNonce = csrfNonce,
            ExpiresUtc = expiresUtc.ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null,
            CreatedUtc = now.ToString("O", CultureInfo.InvariantCulture)
        };

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        db.AdminSessions.Add(entity);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        return Result<AdminLoginResult>.Success(
            new AdminLoginResult(sessionToken, new AdminSessionDto(true, csrfNonce, expiresUtc)));
    }
}

public sealed class AdminLogoutHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    AdminEventBroadcaster eventBroadcaster) : IRequestHandler<AdminLogoutCommand, Result>
{
    public async Task<Result> HandleAsync(AdminLogoutCommand request, CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(request.SessionHash))
        {
            var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            await db.AdminSessions
                .Where(s => s.SessionHash == request.SessionHash && s.RevokedUtc == null)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(s => s.RevokedUtc, now),
                    ct)
                .ConfigureAwait(false);

            eventBroadcaster.DisconnectSession(request.SessionHash);
        }

        return Result.Success();
    }
}

public sealed class GetCurrentAdminSessionHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<GetCurrentAdminSessionQuery, Result<AdminSessionDto>>
{
    public async Task<Result<AdminSessionDto>> HandleAsync(
        GetCurrentAdminSessionQuery request,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.SessionHash))
        {
            return Result<AdminSessionDto>.Failure(
                ServerConstants.ErrorCodes.Unauthorized,
                "Authentication required.");
        }

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var session = await db.AdminSessions
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.SessionHash == request.SessionHash, ct)
            .ConfigureAwait(false);

        if (session is null ||
            session.RevokedUtc is not null ||
            !DateTimeOffset.TryParse(session.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expiresUtc) ||
            expiresUtc <= DateTimeOffset.UtcNow)
        {
            return Result<AdminSessionDto>.Failure(
                ServerConstants.ErrorCodes.Unauthorized,
                "Session is invalid or expired.");
        }

        return Result<AdminSessionDto>.Success(
            new AdminSessionDto(true, session.CsrfNonce, expiresUtc.ToUniversalTime()));
    }
}
