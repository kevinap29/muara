using System.Data;
using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Data;
using Xunit;

namespace Muara.Tests;

public sealed class DbMigrationV020Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-mig-tests-" + Guid.NewGuid().ToString("N")[..10]);

    public DbMigrationV020Tests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup on Windows SQLite handle release.
        }
    }

    [Fact]
    public async Task FreshDatabase_RunsMigrationsToV2_IsIdempotent_AndCreatesAllColumnsAndIndex()
    {
        await using var sp = BuildServiceProvider();
        var initializer = sp.GetRequiredService<IDbFirstSchemaInitializer>();

        await initializer.InitializeAsync();
        await initializer.InitializeAsync();

        var dbFactory = sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        var conn = db.Database.GetDbConnection();
        await conn.OpenAsync();

        Assert.Equal(3, await ReadUserVersionAsync(conn));

        var upstreamCols = await ReadColumnNamesAsync(conn, "upstreams");
        foreach (var col in new[]
                 {
                     "transport_type",
                     "stdio_command",
                     "stdio_args_json",
                     "stdio_working_dir",
                     "stdio_env_json",
                     "encrypted_env_secret",
                     "env_secret_nonce",
                     "env_secret_tag"
                 })
        {
            Assert.Contains(col, upstreamCols);
        }

        var oauthCols = await ReadColumnNamesAsync(conn, "oauth_clients");
        foreach (var col in new[]
                 {
                     "is_dynamic",
                     "token_endpoint_auth_method",
                     "expires_utc",
                     "client_ip_hash",
                     "grant_types_json"
                 })
        {
            Assert.Contains(col, oauthCols);
        }

        var auditCols = await ReadColumnNamesAsync(conn, "audit_logs");
        Assert.Contains("transport_type", auditCols);
        Assert.Contains("client_id", auditCols);
        Assert.Contains("actor_name", auditCols);

        var settingsCols = await ReadColumnNamesAsync(conn, "settings");
        Assert.Contains("key", settingsCols);
        Assert.Contains("value_json", settingsCols);
        Assert.Contains("updated_utc", settingsCols);

        await using var idxCmd = conn.CreateCommand();
        idxCmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN ('ix_oauth_clients_dynamic_exp', 'ix_audit_logs_client_ts') ORDER BY name;";
        var indexes = new List<string>();
        await using (var reader = await idxCmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                indexes.Add(reader.GetString(0));
            }
        }
        Assert.Equal(["ix_audit_logs_client_ts", "ix_oauth_clients_dynamic_exp"], indexes);
    }

    [Fact]
    public async Task UpgradeV1ToV2_PreservesExistingRows_AndAppliesExpectedDefaults()
    {
        var dbPath = Path.Combine(_tempDir, MuaraConstants.DefaultDatabaseFileName);
        var connStr = new SqliteConnectionStringBuilder { DataSource = dbPath }.ConnectionString;

        await using (var rawConn = new SqliteConnection(connStr))
        {
            await rawConn.OpenAsync();
            var sql001 = LoadEmbeddedSql("Muara.Core.Sql.001_init.sql");
            await using (var cmd = rawConn.CreateCommand())
            {
                cmd.CommandText = sql001;
                await cmd.ExecuteNonQueryAsync();
            }

            Assert.Equal(1, await ReadUserVersionAsync(rawConn));

            await using var seed = rawConn.CreateCommand();
            seed.CommandText = """
                INSERT INTO upstreams (id, slug, display_name, url, enabled, auth_type, tool_prefix_mode, discovery_timeout_sec, call_timeout_sec, health_state, created_utc, updated_utc)
                VALUES ('ups_v1', 'alpha', 'Alpha HTTP', 'https://alpha.example/mcp', 1, 'none', 'auto', 5, 60, 'online', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');

                INSERT INTO profiles (id, slug, display_name, is_default, description, created_utc, updated_utc)
                VALUES ('prof_ide', 'ide', 'IDE Profile', 0, 'Legacy v1 profile', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');

                INSERT INTO profile_upstreams (profile_id, upstream_id, enabled)
                VALUES ('prof_ide', 'ups_v1', 1);

                INSERT INTO oauth_clients (client_id, client_name, client_secret_hash, redirect_uris_json, allowed_profile_slug, created_utc, revoked_utc)
                VALUES
                  ('mur_client_pub', 'Public Client', NULL, '["http://127.0.0.1:4000/cb"]', NULL, '2026-01-01T00:00:00Z', NULL),
                  ('mur_client_conf', 'Confidential Client', 'sha256:legacyhash', '["https://app.example/cb"]', 'ide', '2026-01-01T00:00:00Z', NULL);

                INSERT INTO audit_logs (id, timestamp_utc, request_id, actor_type, profile_slug, upstream_slug, tool_name, decision, error_code, duration_ms, summary)
                VALUES ('aud_v1', '2026-01-01T00:00:00Z', 'req_v1', 'pat', 'ide', 'alpha', 'echo', 'allow', NULL, 12, 'Legacy call');
                """;
            await seed.ExecuteNonQueryAsync();
        }

        await using var sp = BuildServiceProvider();
        var initializer = sp.GetRequiredService<IDbFirstSchemaInitializer>();
        await initializer.InitializeAsync();
        await initializer.InitializeAsync();

        var dbFactory = sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();

        var upstream = await db.Upstreams.AsNoTracking().SingleAsync(u => u.Slug == "alpha");
        Assert.Equal(MuaraConstants.TransportTypes.StreamableHttp, upstream.TransportType);
        Assert.Equal("https://alpha.example/mcp", upstream.Url);
        Assert.Null(upstream.StdioCommand);
        Assert.Null(upstream.EncryptedEnvSecret);

        var profile = await db.Profiles.AsNoTracking().Include(p => p.ProfileUpstreams).SingleAsync(p => p.Slug == "ide");
        Assert.Single(profile.ProfileUpstreams);

        var pubClient = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == "mur_client_pub");
        Assert.False(pubClient.IsDynamic);
        Assert.Equal("none", pubClient.TokenEndpointAuthMethod);
        Assert.Null(pubClient.ClientSecretHash);
        Assert.Equal("[\"authorization_code\",\"refresh_token\"]", pubClient.GrantTypesJson);
        Assert.Null(pubClient.ExpiresUtc);
        Assert.Null(pubClient.ClientIpHash);

        var confClient = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == "mur_client_conf");
        Assert.False(confClient.IsDynamic);
        Assert.Equal("none", confClient.TokenEndpointAuthMethod);
        Assert.Equal("[\"authorization_code\",\"refresh_token\"]", confClient.GrantTypesJson);
        Assert.Equal("sha256:legacyhash", confClient.ClientSecretHash);
        Assert.Equal("ide", confClient.AllowedProfileSlug);

        var audit = await db.AuditLogs.AsNoTracking().SingleAsync(a => a.Id == "aud_v1");
        Assert.Null(audit.TransportType);
        Assert.Null(audit.ClientId);
        Assert.Null(audit.ActorName);
        Assert.Equal("Legacy call", audit.Summary);

        var conn = db.Database.GetDbConnection();
        if (conn.State != ConnectionState.Open)
        {
            await conn.OpenAsync();
        }

        Assert.Equal(3, await ReadUserVersionAsync(conn));
    }

    [Fact]
    public async Task FutureSchemaVersion_ThrowsInvalidOperationException()
    {
        var dbPath = Path.Combine(_tempDir, MuaraConstants.DefaultDatabaseFileName);
        var connStr = new SqliteConnectionStringBuilder { DataSource = dbPath }.ConnectionString;

        await using (var rawConn = new SqliteConnection(connStr))
        {
            await rawConn.OpenAsync();
            await using var cmd = rawConn.CreateCommand();
            cmd.CommandText = "PRAGMA user_version = 99;";
            await cmd.ExecuteNonQueryAsync();
        }

        await using var sp = BuildServiceProvider();
        var initializer = sp.GetRequiredService<IDbFirstSchemaInitializer>();
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => initializer.InitializeAsync());
        Assert.Contains("99", ex.Message, StringComparison.Ordinal);
    }

    private ServiceProvider BuildServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
        {
            opts.DataDirectory = _tempDir;
        });
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static async Task<int> ReadUserVersionAsync(DbConnection connection)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        var raw = await cmd.ExecuteScalarAsync();
        return raw is null or DBNull ? 0 : Convert.ToInt32(raw, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<HashSet<string>> ReadColumnNamesAsync(DbConnection connection, string tableName)
    {
        var cols = new HashSet<string>(StringComparer.Ordinal);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({tableName});";
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            cols.Add(reader.GetString(1));
        }

        return cols;
    }

    private static string LoadEmbeddedSql(string resourceName)
    {
        using var stream = typeof(DbFirstSchemaInitializer).Assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Missing embedded SQL '{resourceName}'.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
