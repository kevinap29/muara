using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Features.Audit;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

public sealed class DcrAndCapabilitiesTests
{
    private const string OwnerPassphrase = "muara-dcr-test-passphrase";
    private const string LoopbackCallback = "http://127.0.0.1:44123/cb";

    [Fact]
    public async Task TC01_DcrEnabled_RegistersAllAuthMethods_AdvertisesMetadata_AndCompletesPkceFlow()
    {
        await using var harness = await TestGatewayHarness.StartAsync(opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.DcrRateLimitPerMinute = 10;
            opts.Auth.MaxDynamicOAuthClients = 10;
            opts.Auth.DynamicClientTtlDays = 14;
            opts.Security.AllowStdioUpstreams = true;
            opts.Security.AllowedStdioCommands = ["dotnet"];
        });

        // RFC 8414 metadata advertises registration_endpoint when enabled.
        var metadata = await harness.PublicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
        Assert.Equal(
            $"{harness.PublicBaseUrl}/oauth/register",
            metadata.GetProperty("registration_endpoint").GetString());

        // 1. Public PKCE client ("none").
        var noneResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "DCR Public Client",
            redirect_uris = new[] { LoopbackCallback, LoopbackCallback }, // deduplicated
            token_endpoint_auth_method = "none",
            grant_types = new[] { "authorization_code", "refresh_token" },
            response_types = new[] { "code" },
            scope = "mcp:tools"
        });
        Assert.Equal(HttpStatusCode.Created, noneResp.StatusCode);
        Assert.Contains("no-store", noneResp.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.Contains("no-cache", noneResp.Headers.Pragma.ToString(), StringComparison.Ordinal);
        var noneJson = await noneResp.Content.ReadFromJsonAsync<JsonElement>();
        var noneClientId = noneJson.GetProperty("client_id").GetString()!;
        Assert.StartsWith("mur_client_", noneClientId, StringComparison.Ordinal);
        Assert.False(noneJson.TryGetProperty("client_secret", out _));
        Assert.False(noneJson.TryGetProperty("client_secret_expires_at", out _));
        Assert.Equal(1, noneJson.GetProperty("redirect_uris").GetArrayLength());
        Assert.Equal("none", noneJson.GetProperty("token_endpoint_auth_method").GetString());
        Assert.True(noneJson.GetProperty("client_id_issued_at").GetInt64() > 0);

        var noneVerifier = "pkce_none_" + new string('a', 40);
        var noneCode = await harness.CompleteConsentAndGetCodeAsync(
            noneClientId,
            LoopbackCallback,
            TokenCrypto.ComputePkceS256Challenge(noneVerifier));
        var noneTokenResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = noneCode,
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = noneClientId,
            ["code_verifier"] = noneVerifier
        });
        Assert.Equal(HttpStatusCode.OK, noneTokenResp.StatusCode);
        var noneTokens = await noneTokenResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.StartsWith("mur_at_", noneTokens.GetProperty("access_token").GetString(), StringComparison.Ordinal);

        // 2. Confidential client_secret_post.
        var postResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "DCR Post Client",
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "client_secret_post"
        });
        Assert.Equal(HttpStatusCode.Created, postResp.StatusCode);
        var postJson = await postResp.Content.ReadFromJsonAsync<JsonElement>();
        var postClientId = postJson.GetProperty("client_id").GetString()!;
        var postSecret = postJson.GetProperty("client_secret").GetString()!;
        Assert.StartsWith("mur_sec_", postSecret, StringComparison.Ordinal);
        Assert.True(postJson.GetProperty("client_secret_expires_at").GetInt64() > postJson.GetProperty("client_id_issued_at").GetInt64());

        var postVerifier = "pkce_post_" + new string('b', 40);
        var postCode = await harness.CompleteConsentAndGetCodeAsync(
            postClientId,
            LoopbackCallback,
            TokenCrypto.ComputePkceS256Challenge(postVerifier));
        var postTokenResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = postCode,
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = postClientId,
            ["client_secret"] = postSecret,
            ["code_verifier"] = postVerifier
        });
        Assert.Equal(HttpStatusCode.OK, postTokenResp.StatusCode);

        // 3. Confidential client_secret_basic.
        var basicResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "DCR Basic Client",
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "client_secret_basic"
        });
        Assert.Equal(HttpStatusCode.Created, basicResp.StatusCode);
        var basicJson = await basicResp.Content.ReadFromJsonAsync<JsonElement>();
        var basicClientId = basicJson.GetProperty("client_id").GetString()!;
        var basicSecret = basicJson.GetProperty("client_secret").GetString()!;
        Assert.StartsWith("mur_sec_", basicSecret, StringComparison.Ordinal);

        var basicVerifier = "pkce_basic_" + new string('c', 40);
        var basicCode = await harness.CompleteConsentAndGetCodeAsync(
            basicClientId,
            LoopbackCallback,
            TokenCrypto.ComputePkceS256Challenge(basicVerifier));
        using var basicTokenReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = basicCode,
                ["redirect_uri"] = LoopbackCallback,
                ["code_verifier"] = basicVerifier
            })
        };
        basicTokenReq.Headers.Authorization = BuildBasicAuth(basicClientId, basicSecret);
        var basicTokenResp = await harness.PublicClient.SendAsync(basicTokenReq);
        Assert.Equal(HttpStatusCode.OK, basicTokenResp.StatusCode);

        // Verify persisted DB metadata (is_dynamic = 1, salted IP hash without raw IP, hashed secret).
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        var noneRow = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == noneClientId);
        var postRow = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == postClientId);
        var basicRow = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == basicClientId);

        Assert.True(noneRow.IsDynamic);
        Assert.Null(noneRow.ClientSecretHash);
        Assert.NotNull(noneRow.ClientIpHash);
        Assert.Contains(":", noneRow.ClientIpHash, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", noneRow.ClientIpHash, StringComparison.Ordinal);
        Assert.NotEqual(noneRow.ClientIpHash, postRow.ClientIpHash); // random per-record salt
        Assert.Equal(TokenCrypto.ComputeSha256Hex(postSecret), postRow.ClientSecretHash);
        Assert.Equal("client_secret_post", postRow.TokenEndpointAuthMethod);
        Assert.Equal("client_secret_basic", basicRow.TokenEndpointAuthMethod);

        // Verify capabilities endpoint when enabled.
        var unauthCap = await harness.AdminClient.GetAsync("/admin/api/capabilities");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthCap.StatusCode);

        var capResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/capabilities");
        Assert.Equal(HttpStatusCode.OK, capResp.StatusCode);
        var capRaw = await capResp.Content.ReadAsStringAsync();
        var capJson = JsonDocument.Parse(capRaw).RootElement;
        Assert.Equal(MuaraVersion.Current, capJson.GetProperty("version").GetString());
        Assert.True(capJson.GetProperty("allowStdioUpstreams").GetBoolean());
        Assert.Equal("dotnet", capJson.GetProperty("allowedStdioCommands")[0].GetString());
        Assert.True(capJson.GetProperty("enableDynamicClientRegistration").GetBoolean());
        Assert.Equal(10, capJson.GetProperty("maxDynamicOAuthClients").GetInt32());
        Assert.Equal(14, capJson.GetProperty("dynamicClientTtlDays").GetInt32());
        Assert.Equal(10, capJson.GetProperty("dcrRateLimitPerMinute").GetInt32());
        Assert.Equal($"{harness.PublicBaseUrl}/oauth/register", capJson.GetProperty("registrationEndpoint").GetString());
        Assert.DoesNotContain(OwnerPassphrase, capRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(postSecret, capRaw, StringComparison.Ordinal);
        Assert.DoesNotContain("masterKey", capRaw, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TC04_DcrValidation_RejectsInvalidRedirectUrisAndMetadata_WithoutPersisting()
    {
        await using var harness = await TestGatewayHarness.StartAsync(opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.DcrRateLimitPerMinute = 50;
            opts.Auth.MaxDynamicOAuthClients = 10;
        });

        string[] invalidRedirectUris =
        [
            "https://evil.example/cb",
            "http://127.0.0.1/*",
            "https://user:pass@oauth.google.com/cb",
            "http://127.0.0.1:44123/cb#fragment"
        ];

        foreach (var badUri in invalidRedirectUris)
        {
            var resp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Bad URI Client",
                redirect_uris = new[] { badUri }
            });
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("invalid_redirect_uri", body.GetProperty("error").GetString());
        }

        // Empty redirect_uris array & > 10 entries -> invalid_redirect_uri.
        var emptyUrisResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Empty URIs",
            redirect_uris = Array.Empty<string>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, emptyUrisResp.StatusCode);
        Assert.Equal("invalid_redirect_uri", (await emptyUrisResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        var tooManyUris = Enumerable.Range(1, 11).Select(i => $"http://127.0.0.1:{44000 + i}/cb").ToArray();
        var tooManyResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Too Many URIs",
            redirect_uris = tooManyUris
        });
        Assert.Equal(HttpStatusCode.BadRequest, tooManyResp.StatusCode);
        Assert.Equal("invalid_redirect_uri", (await tooManyResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        object[] invalidMetadataPayloads =
        [
            new { client_name = "", redirect_uris = new[] { LoopbackCallback } },
            new { client_name = "bad\nname", redirect_uris = new[] { LoopbackCallback } },
            new { client_name = "Bad Method", redirect_uris = new[] { LoopbackCallback }, token_endpoint_auth_method = "private_key_jwt" },
            new { client_name = "Bad Grant", redirect_uris = new[] { LoopbackCallback }, grant_types = new[] { "client_credentials" } },
            new { client_name = "Missing Auth Code Grant", redirect_uris = new[] { LoopbackCallback }, grant_types = new[] { "refresh_token" } },
            new { client_name = "Bad Response Type", redirect_uris = new[] { LoopbackCallback }, response_types = new[] { "token" } },
            new { client_name = "Bad Scope", redirect_uris = new[] { LoopbackCallback }, scope = "mcp:tools admin" }
        ];

        foreach (var payload in invalidMetadataPayloads)
        {
            var resp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", payload);
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("invalid_client_metadata", body.GetProperty("error").GetString());
        }

        // Malformed JSON -> 400 invalid_client_metadata.
        using var badJsonContent = new StringContent("{not-json", Encoding.UTF8, "application/json");
        var badJsonResp = await harness.PublicClient.PostAsync("/oauth/register", badJsonContent);
        Assert.Equal(HttpStatusCode.BadRequest, badJsonResp.StatusCode);
        Assert.Equal("invalid_client_metadata", (await badJsonResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // Zero dynamic clients persisted.
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        Assert.Equal(0, await db.OAuthClients.AsNoTracking().CountAsync(c => c.IsDynamic));
    }

    [Fact]
    public async Task TC09_DcrDisabledByDefault_OmitsMetadata_BlocksAdminPort_AndCapabilitiesNullEndpoint()
    {
        await using var harness = await TestGatewayHarness.StartAsync();

        // Public POST /oauth/register -> 403 DCR_DISABLED without writing audit_logs rows.
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        int auditCountBefore;
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            auditCountBefore = await db.AuditLogs.AsNoTracking().CountAsync();
        }

        var regResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Blocked Client",
            redirect_uris = new[] { LoopbackCallback }
        });
        Assert.Equal(HttpStatusCode.Forbidden, regResp.StatusCode);
        var regJson = await regResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(MuaraConstants.ErrorCodes.DcrDisabled, regJson.GetProperty("error").GetString());

        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            Assert.Equal(auditCountBefore, await db.AuditLogs.AsNoTracking().CountAsync());
        }

        // Metadata omits registration_endpoint completely.
        var metadata = await harness.PublicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
        Assert.False(metadata.TryGetProperty("registration_endpoint", out _));

        // Admin port returns hard 404 on /oauth/register.
        var adminPostResp = await harness.AdminClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Admin Port Probe",
            redirect_uris = new[] { LoopbackCallback }
        });
        Assert.Equal(HttpStatusCode.NotFound, adminPostResp.StatusCode);

        // Capabilities returns registrationEndpoint: null.
        var capResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/capabilities");
        Assert.Equal(HttpStatusCode.OK, capResp.StatusCode);
        var capJson = await capResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(capJson.GetProperty("enableDynamicClientRegistration").GetBoolean());
        Assert.Equal(JsonValueKind.Null, capJson.GetProperty("registrationEndpoint").ValueKind);
        Assert.Equal(MuaraVersion.Current, capJson.GetProperty("version").GetString());
    }

    [Fact]
    public async Task TC09_DcrRateLimitCounts201Successes_AndGlobalCapRejectsOverflow()
    {
        // 1. Rate limit test (DcrRateLimitPerMinute = 2, MaxDynamicOAuthClients = 10).
        await using (var rateHarness = await TestGatewayHarness.StartAsync(opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.DcrRateLimitPerMinute = 2;
            opts.Auth.MaxDynamicOAuthClients = 10;
            opts.Auth.ConsentMaxFailures = 20;
        }))
        {
            var r1 = await rateHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Rate Client 1",
                redirect_uris = new[] { LoopbackCallback }
            });
            var r2 = await rateHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Rate Client 2",
                redirect_uris = new[] { LoopbackCallback }
            });
            var rateDbFactory = rateHarness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            int auditBeforeRateLimit;
            await using (var db = await rateDbFactory.CreateDbContextAsync())
            {
                auditBeforeRateLimit = await db.AuditLogs.AsNoTracking().CountAsync();
            }

            var r3 = await rateHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Rate Client 3",
                redirect_uris = new[] { LoopbackCallback }
            });

            Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
            Assert.Equal(HttpStatusCode.Created, r2.StatusCode);
            Assert.Equal(HttpStatusCode.TooManyRequests, r3.StatusCode);
            Assert.True(r3.Headers.RetryAfter is not null);
            var err3 = await r3.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(MuaraConstants.ErrorCodes.DcrQuotaExceeded, err3.GetProperty("error").GetString());

            await using (var db = await rateDbFactory.CreateDbContextAsync())
            {
                Assert.Equal(auditBeforeRateLimit, await db.AuditLogs.AsNoTracking().CountAsync());
            }

            // AuthRateLimiter (login/consent) remains completely independent.
            var authLimiter = rateHarness.App.Services.GetRequiredService<AuthRateLimiter>();
            Assert.False(authLimiter.IsRateLimited("127.0.0.1", out _));
        }

        // 2. Global cap test (DcrRateLimitPerMinute = 10, MaxDynamicOAuthClients = 2).
        await using (var capHarness = await TestGatewayHarness.StartAsync(opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.DcrRateLimitPerMinute = 10;
            opts.Auth.MaxDynamicOAuthClients = 2;
        }))
        {
            Assert.Equal(HttpStatusCode.Created, (await capHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Cap Client 1",
                redirect_uris = new[] { LoopbackCallback }
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Created, (await capHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Cap Client 2",
                redirect_uris = new[] { LoopbackCallback }
            })).StatusCode);

            var overflow = await capHarness.PublicClient.PostAsJsonAsync("/oauth/register", new
            {
                client_name = "Cap Client 3",
                redirect_uris = new[] { LoopbackCallback }
            });
            Assert.Equal(HttpStatusCode.TooManyRequests, overflow.StatusCode);
            var overflowJson = await overflow.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(MuaraConstants.ErrorCodes.DcrQuotaExceeded, overflowJson.GetProperty("error").GetString());

            var dbFactory = capHarness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            await using var db = await dbFactory.CreateDbContextAsync();
            Assert.Equal(2, await db.OAuthClients.AsNoTracking().CountAsync(c => c.IsDynamic));
        }
    }

    [Fact]
    public async Task TC09_AuthMethodMismatch_Expiry_MigratedV1Confidential_AndHourlyPruning()
    {
        await using var harness = await TestGatewayHarness.StartAsync(opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.DcrRateLimitPerMinute = 20;
            opts.Auth.MaxDynamicOAuthClients = 10;
        });

        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();

        // Register dynamic clients for each auth method.
        var noneId = (await (await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Public None",
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "none"
        })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("client_id").GetString()!;

        var postJson = await (await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Post Only",
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "client_secret_post"
        })).Content.ReadFromJsonAsync<JsonElement>();
        var postId = postJson.GetProperty("client_id").GetString()!;
        var postSecret = postJson.GetProperty("client_secret").GetString()!;

        var basicJson = await (await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Basic Only",
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "client_secret_basic"
        })).Content.ReadFromJsonAsync<JsonElement>();
        var basicId = basicJson.GetProperty("client_id").GetString()!;
        var basicSecret = basicJson.GetProperty("client_secret").GetString()!;

        // Mismatch 1: client_secret_post using Basic auth -> 401.
        using var postWithBasicReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = "mur_code_dummy",
                ["redirect_uri"] = LoopbackCallback,
                ["code_verifier"] = new string('x', 43)
            })
        };
        postWithBasicReq.Headers.Authorization = BuildBasicAuth(postId, postSecret);
        Assert.Equal(HttpStatusCode.Unauthorized, (await harness.PublicClient.SendAsync(postWithBasicReq)).StatusCode);

        // Mismatch 2: client_secret_basic using form secret -> 401.
        var basicWithPostResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = "mur_code_dummy",
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = basicId,
            ["client_secret"] = basicSecret,
            ["code_verifier"] = new string('x', 43)
        });
        Assert.Equal(HttpStatusCode.Unauthorized, basicWithPostResp.StatusCode);

        // Mismatch 3: public "none" sending empty client_secret form param -> 401.
        var noneWithSecretResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = "mur_code_dummy",
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = noneId,
            ["client_secret"] = "",
            ["code_verifier"] = new string('x', 43)
        });
        Assert.Equal(HttpStatusCode.Unauthorized, noneWithSecretResp.StatusCode);

        // Migrated v1 confidential client: IsDynamic = false, ClientSecretHash != null, TokenEndpointAuthMethod = "none".
        var migratedClientId = "mur_client_migratedv1";
        var migratedSecret = "mur_" + "sec_" + "migrated_v1_synthetic_value";
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.OAuthClients.Add(new OAuthClientEntity
            {
                ClientId = migratedClientId,
                ClientName = "Migrated V1 Confidential",
                ClientSecretHash = TokenCrypto.ComputeSha256Hex(migratedSecret),
                RedirectUrisJson = JsonSerializer.Serialize(new[] { LoopbackCallback }),
                AllowedProfileSlug = null,
                IsDynamic = false,
                TokenEndpointAuthMethod = "none",
                ExpiresUtc = null,
                ClientIpHash = null,
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
                RevokedUtc = null
            });
            await db.SaveChangesAsync();
        }

        var migratedVerifier = "pkce_mig_" + new string('m', 40);
        var migratedCode = await harness.CompleteConsentAndGetCodeAsync(
            migratedClientId,
            LoopbackCallback,
            TokenCrypto.ComputePkceS256Challenge(migratedVerifier));

        // Without secret -> STILL rejected with 401!
        var migNoSecret = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = migratedCode,
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = migratedClientId,
            ["code_verifier"] = migratedVerifier
        });
        Assert.Equal(HttpStatusCode.Unauthorized, migNoSecret.StatusCode);

        // With valid secret -> succeeds with 200!
        var migWithSecret = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = migratedCode,
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = migratedClientId,
            ["client_secret"] = migratedSecret,
            ["code_verifier"] = migratedVerifier
        });
        Assert.Equal(HttpStatusCode.OK, migWithSecret.StatusCode);

        // Expire dynamic client "noneId" and verify /oauth/authorize, /oauth/token, and /oauth/revoke bearer check reject it.
        var expiredVerifier = "pkce_exp_" + new string('e', 40);
        var expiredCode = await harness.CompleteConsentAndGetCodeAsync(
            noneId,
            LoopbackCallback,
            TokenCrypto.ComputePkceS256Challenge(expiredVerifier));
        var validTokenResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = expiredCode,
            ["redirect_uri"] = LoopbackCallback,
            ["client_id"] = noneId,
            ["code_verifier"] = expiredVerifier
        });
        Assert.Equal(HttpStatusCode.OK, validTokenResp.StatusCode);
        var validAccessToken = (await validTokenResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;

        var pastIso = DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O");
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            await db.OAuthClients
                .Where(c => c.ClientId == noneId)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.ExpiresUtc, pastIso));
        }

        var expAuthUrl = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = noneId,
            ["redirect_uri"] = LoopbackCallback,
            ["code_challenge"] = TokenCrypto.ComputePkceS256Challenge(expiredVerifier),
            ["code_challenge_method"] = "S256"
        });
        Assert.Equal(HttpStatusCode.BadRequest, (await harness.PublicClient.GetAsync(expAuthUrl)).StatusCode);

        var expTokenResp = await PostFormAsync(harness.PublicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = "mur_rt_expired_check",
            ["client_id"] = noneId
        });
        Assert.Equal(HttpStatusCode.Unauthorized, expTokenResp.StatusCode);

        using var expRevokeReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/revoke")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = validAccessToken })
        };
        expRevokeReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validAccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await harness.PublicClient.SendAsync(expRevokeReq)).StatusCode);

        // Expired dynamic client's previously-issued Bearer access token is immediately rejected with 401 on /mcp.
        using var expMcpReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "initialize",
                @params = new
                {
                    protocolVersion = "2025-03-26",
                    capabilities = new { },
                    clientInfo = new { name = "expired-dcr-client", version = "1.0.0" }
                }
            })
        };
        expMcpReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validAccessToken);
        expMcpReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        expMcpReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await harness.PublicClient.SendAsync(expMcpReq)).StatusCode);

        // Overview excludes expired dynamic client (only postId, basicId, migratedClientId remain active).
        var overviewResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview");
        Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);
        var overviewJson = await overviewResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(3, overviewJson.GetProperty("activeOAuthClientsCount").GetInt32());

        // ValidateStartupOptions fails fast on invalid DCR bounds.
        var badDcrOptions = new MuaraOptions
        {
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(OwnerPassphrase) },
            Auth = new AuthOptions
            {
                MaxDynamicOAuthClients = -1,
                DynamicClientTtlDays = 0,
                DcrRateLimitPerMinute = 0
            }
        };
        var dcrValidationErrors = MuaraHostBuilder.ValidateStartupOptions(badDcrOptions, enableEphemeralTestPorts: false);
        Assert.Equal(3, dcrValidationErrors.Count);

        // Hourly pruning removes expired dynamic client while preserving active dynamic and migrated static clients.
        var probeService = new UpstreamHealthProbeService(
            harness.App.Services.GetRequiredService<IToolCatalogAggregator>(),
            dbFactory,
            harness.App.Services.GetRequiredService<AdminEventBroadcaster>(),
            harness.App.Services.GetRequiredService<McpSessionRegistry>(),
            harness.App.Services.GetRequiredService<IOptions<MuaraOptions>>(),
            NullLogger<UpstreamHealthProbeService>.Instance);

        await probeService.PruneExpiredRecordsAsync(DateTimeOffset.UtcNow, CancellationToken.None);

        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            Assert.False(await db.OAuthClients.AsNoTracking().AnyAsync(c => c.ClientId == noneId));
            Assert.True(await db.OAuthClients.AsNoTracking().AnyAsync(c => c.ClientId == postId));
            Assert.True(await db.OAuthClients.AsNoTracking().AnyAsync(c => c.ClientId == migratedClientId));
        }
    }

    [Fact]
    public async Task AuditLogDto_ExposesTransportType_AndStdioPolicyBlocksPythonPath()
    {
        var envResult = StdioUpstreamPolicy.ValidateEnvDictionary(
            new Dictionary<string, string> { ["PYTHONPATH"] = "/tmp/evil" },
            "StdioEnv");
        Assert.True(envResult.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, envResult.Error!.ErrorCode);
        Assert.Contains("reserved or dangerous environment variables", envResult.Error.Message, StringComparison.Ordinal);

        await using var harness = await TestGatewayHarness.StartAsync();
        var writer = harness.App.Services.GetRequiredService<IAuditLogWriter>();
        await writer.WriteAsync(new AuditLogEntry(
            "req-stdio-audit",
            ServerConstants.ActorTypes.StdioLocal,
            MuaraConstants.DefaultProfileSlug,
            "local-echo",
            "echo",
            ServerConstants.Decisions.Allow,
            ErrorCode: null,
            12,
            "Stdio tool executed.",
            MuaraConstants.TransportTypes.Stdio));

        var resp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var logs = await resp.Content.ReadFromJsonAsync<List<AuditLogDto>>();
        Assert.NotNull(logs);
        var match = logs.FirstOrDefault(l => l.RequestId == "req-stdio-audit");
        Assert.NotNull(match);
        Assert.Equal(MuaraConstants.TransportTypes.Stdio, match.TransportType);
    }

    private static AuthenticationHeaderValue BuildBasicAuth(string clientId, string clientSecret) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(clientSecret)}")));

    private static Task<HttpResponseMessage> PostFormAsync(HttpClient client, string path, Dictionary<string, string> fields) =>
        client.PostAsync(path, new FormUrlEncodedContent(fields));

    private sealed class TestGatewayHarness : IAsyncDisposable
    {
        private readonly string _tempDir;
        private readonly string _adminCookieHeader;
        private readonly string _adminCsrfNonce;

        public WebApplication App { get; }
        public HttpClient PublicClient { get; }
        public HttpClient AdminClient { get; }
        public string PublicBaseUrl { get; }

        private TestGatewayHarness(
            string tempDir,
            WebApplication app,
            HttpClient publicClient,
            HttpClient adminClient,
            string publicBaseUrl,
            string adminCookieHeader,
            string adminCsrfNonce)
        {
            _tempDir = tempDir;
            App = app;
            PublicClient = publicClient;
            AdminClient = adminClient;
            PublicBaseUrl = publicBaseUrl;
            _adminCookieHeader = adminCookieHeader;
            _adminCsrfNonce = adminCsrfNonce;
        }

        public static async Task<TestGatewayHarness> StartAsync(Action<MuaraOptions>? configure = null)
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "muara-dcr-tests-" + Guid.NewGuid().ToString("N")[..10]);
            Directory.CreateDirectory(tempDir);
            var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);

            var app = MuaraHostBuilder.Build(
                args: [],
                configureOverride: opts =>
                {
                    opts.DataDirectory = tempDir;
                    opts.Host.PublicBindAddress = "127.0.0.1";
                    opts.Host.PublicPort = 0;
                    opts.Host.AdminBindAddress = "127.0.0.1";
                    opts.Host.AdminPort = 0;
                    opts.Security.OwnerPassphraseHash = passphraseHash;
                    opts.Proxy.HealthProbeIntervalSeconds = 60;
                    configure?.Invoke(opts);
                },
                enableEphemeralTestPorts: true,
                suppressDefaultLogging: true);

            await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            await app.StartAsync();

            var boundPorts = app.Services.GetRequiredService<BoundPortsState>();
            var publicBaseUrl = $"http://127.0.0.1:{boundPorts.PublicPort}";
            var adminBaseUrl = $"http://127.0.0.1:{boundPorts.AdminPort}";

            var publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri(publicBaseUrl)
            };
            var adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri(adminBaseUrl)
            };

            var loginResp = await adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
            Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
            var cookieHeader = loginResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
            var loginJson = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
            var csrfNonce = loginJson.GetProperty("csrfNonce").GetString()!;

            return new TestGatewayHarness(tempDir, app, publicClient, adminClient, publicBaseUrl, cookieHeader, csrfNonce);
        }

        public async Task<HttpResponseMessage> SendAdminJsonAsync(HttpMethod method, string path, object? payload = null)
        {
            using var req = new HttpRequestMessage(method, path);
            req.Headers.Add("Cookie", _adminCookieHeader);
            if (DualPortIsolationMiddleware.IsMutatingMethod(method.Method))
            {
                req.Headers.Add(ServerConstants.CsrfHeaderName, _adminCsrfNonce);
            }

            if (payload is not null)
            {
                req.Content = JsonContent.Create(payload);
            }

            return await AdminClient.SendAsync(req);
        }

        public async Task<string> CompleteConsentAndGetCodeAsync(
            string clientId,
            string redirectUri,
            string codeChallenge)
        {
            var getUrl = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string, string?>
            {
                ["response_type"] = "code",
                ["client_id"] = clientId,
                ["redirect_uri"] = redirectUri,
                ["code_challenge"] = codeChallenge,
                ["code_challenge_method"] = "S256",
                ["resource"] = $"{PublicBaseUrl}/mcp",
                ["state"] = "dcr-state"
            });

            var getResp = await PublicClient.GetAsync(getUrl);
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            var csrfCookiePair = getResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
            var csrfValue = csrfCookiePair[(csrfCookiePair.IndexOf('=') + 1)..];

            using var postReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/authorize")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["csrf_token"] = csrfValue,
                    ["response_type"] = "code",
                    ["client_id"] = clientId,
                    ["redirect_uri"] = redirectUri,
                    ["code_challenge"] = codeChallenge,
                    ["code_challenge_method"] = "S256",
                    ["resource"] = $"{PublicBaseUrl}/mcp",
                    ["state"] = "dcr-state",
                    ["passphrase"] = OwnerPassphrase,
                    ["action"] = "approve"
                })
            };
            postReq.Headers.Add("Cookie", csrfCookiePair);

            var postResp = await PublicClient.SendAsync(postReq);
            var location = await ServerDualPortIntegrationTests.ParseRedirectTrampolineAsync(postResp);
            var query = QueryHelpers.ParseQuery(location.Query);
            Assert.Equal("dcr-state", query["state"].ToString());
            return query["code"].ToString();
        }

        public async ValueTask DisposeAsync()
        {
            PublicClient.Dispose();
            AdminClient.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();

            try
            {
                if (Directory.Exists(_tempDir))
                {
                    Directory.Delete(_tempDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }
        }
    }
}
