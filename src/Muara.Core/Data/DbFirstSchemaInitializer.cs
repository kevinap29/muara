using System.Data;
using System.Data.Common;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;

namespace Muara.Core.Data;

public interface IDbFirstSchemaInitializer
{
    Task InitializeAsync(CancellationToken ct = default);
}

public sealed class DbFirstSchemaInitializer(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IOptions<MuaraOptions> options,
    ILogger<DbFirstSchemaInitializer> logger) : IDbFirstSchemaInitializer
{
    private static readonly (int Version, string ResourceName)[] Migrations =
    [
        (1, "Muara.Core.Sql.001_init.sql"),
        (2, "Muara.Core.Sql.002_v020_dcr_and_stdio.sql"),
        (3, "Muara.Core.Sql.003_v030_settings_and_audit_clients.sql")
    ];

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var dataDir = MuaraOptions.ResolveDataDirectory(options.Value.DataDirectory);
        Directory.CreateDirectory(dataDir);

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var connection = db.Database.GetDbConnection();
        if (connection.State != ConnectionState.Open)
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
        }

        await using (var walCmd = connection.CreateCommand())
        {
            walCmd.CommandText = "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
            await walCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        var maxVersion = Migrations[^1].Version;
        var currentVersion = await ReadUserVersionAsync(connection, ct).ConfigureAwait(false);
        if (currentVersion > maxVersion)
        {
            throw new InvalidOperationException(
                $"Database schema version {currentVersion} is newer than supported schema version {maxVersion}.");
        }

        var appliedCount = 0;
        foreach (var (version, resourceName) in Migrations)
        {
            if (version <= currentVersion)
            {
                continue;
            }

            var sql = LoadEmbeddedSql(resourceName);
            await using var tx = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
            await using (var cmd = connection.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = sql;
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
            appliedCount++;
        }

        var finalVersion = await ReadUserVersionAsync(connection, ct).ConfigureAwait(false);
        if (finalVersion != maxVersion)
        {
            throw new InvalidOperationException(
                $"Database schema version verification failed: expected {maxVersion}, got {finalVersion}.");
        }

        logger.LogInformation(
            "Muara SQLite DB-First schema initialized in {DataDirectory} (version={SchemaVersion}, applied={AppliedCount}).",
            dataDir,
            finalVersion,
            appliedCount);
    }

    private static async Task<int> ReadUserVersionAsync(DbConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        var raw = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return raw is null or DBNull ? 0 : Convert.ToInt32(raw, CultureInfo.InvariantCulture);
    }

    private static string LoadEmbeddedSql(string resourceName)
    {
        using var stream = typeof(DbFirstSchemaInitializer).Assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Embedded DB-First SQL script '{resourceName}' was not found.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
