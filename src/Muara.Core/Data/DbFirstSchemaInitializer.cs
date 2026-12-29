using System.Data;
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
    private const string InitSqlResourceName = "Muara.Core.Sql.001_init.sql";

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

        var sql = LoadEmbeddedSql(InitSqlResourceName);
        await using (var tx = await connection.BeginTransactionAsync(ct).ConfigureAwait(false))
        {
            await using var cmd = connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = sql;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        logger.LogInformation("Muara SQLite DB-First schema initialized in {DataDirectory}.", dataDir);
    }

    private static string LoadEmbeddedSql(string resourceName)
    {
        using var stream = typeof(DbFirstSchemaInitializer).Assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Embedded DB-First SQL script '{resourceName}' was not found.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
