using Microsoft.EntityFrameworkCore;

namespace Muara.Core.Data;

public sealed class MuaraDbContext(DbContextOptions<MuaraDbContext> options) : DbContext(options)
{
    public DbSet<UpstreamEntity> Upstreams => Set<UpstreamEntity>();
    public DbSet<ProfileEntity> Profiles => Set<ProfileEntity>();
    public DbSet<ProfileUpstreamEntity> ProfileUpstreams => Set<ProfileUpstreamEntity>();
    public DbSet<PatEntity> Pats => Set<PatEntity>();
    public DbSet<OAuthClientEntity> OAuthClients => Set<OAuthClientEntity>();
    public DbSet<OAuthAuthCodeEntity> OAuthAuthCodes => Set<OAuthAuthCodeEntity>();
    public DbSet<OAuthTokenEntity> OAuthTokens => Set<OAuthTokenEntity>();
    public DbSet<AdminSessionEntity> AdminSessions => Set<AdminSessionEntity>();
    public DbSet<AuditLogEntity> AuditLogs => Set<AuditLogEntity>();
    public DbSet<SettingEntity> Settings => Set<SettingEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UpstreamEntity>(entity =>
        {
            entity.ToTable("upstreams");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Slug).HasColumnName("slug").IsRequired();
            entity.HasIndex(e => e.Slug).IsUnique();
            entity.Property(e => e.DisplayName).HasColumnName("display_name").IsRequired();
            entity.Property(e => e.Url).HasColumnName("url").IsRequired();
            entity.Property(e => e.TransportType).HasColumnName("transport_type").IsRequired();
            entity.Property(e => e.StdioCommand).HasColumnName("stdio_command");
            entity.Property(e => e.StdioArgsJson).HasColumnName("stdio_args_json");
            entity.Property(e => e.StdioWorkingDir).HasColumnName("stdio_working_dir");
            entity.Property(e => e.StdioEnvJson).HasColumnName("stdio_env_json");
            entity.Property(e => e.EncryptedEnvSecret).HasColumnName("encrypted_env_secret");
            entity.Property(e => e.EnvSecretNonce).HasColumnName("env_secret_nonce");
            entity.Property(e => e.EnvSecretTag).HasColumnName("env_secret_tag");
            entity.Property(e => e.Enabled).HasColumnName("enabled");
            entity.Property(e => e.AuthType).HasColumnName("auth_type").IsRequired();
            entity.Property(e => e.AuthHeaderName).HasColumnName("auth_header_name");
            entity.Property(e => e.EncryptedSecret).HasColumnName("encrypted_secret");
            entity.Property(e => e.SecretNonce).HasColumnName("secret_nonce");
            entity.Property(e => e.SecretTag).HasColumnName("secret_tag");
            entity.Property(e => e.ToolPrefixMode).HasColumnName("tool_prefix_mode").IsRequired();
            entity.Property(e => e.DiscoveryTimeoutSec).HasColumnName("discovery_timeout_sec");
            entity.Property(e => e.CallTimeoutSec).HasColumnName("call_timeout_sec");
            entity.Property(e => e.HealthState).HasColumnName("health_state").IsRequired();
            entity.Property(e => e.LastCheckedUtc).HasColumnName("last_checked_utc");
            entity.Property(e => e.LastError).HasColumnName("last_error");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
            entity.Property(e => e.UpdatedUtc).HasColumnName("updated_utc").IsRequired();
        });

        modelBuilder.Entity<ProfileEntity>(entity =>
        {
            entity.ToTable("profiles");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Slug).HasColumnName("slug").IsRequired();
            entity.HasIndex(e => e.Slug).IsUnique();
            entity.Property(e => e.DisplayName).HasColumnName("display_name").IsRequired();
            entity.Property(e => e.IsDefault).HasColumnName("is_default");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
            entity.Property(e => e.UpdatedUtc).HasColumnName("updated_utc").IsRequired();
        });

        modelBuilder.Entity<ProfileUpstreamEntity>(entity =>
        {
            entity.ToTable("profile_upstreams");
            entity.HasKey(e => new { e.ProfileId, e.UpstreamId });
            entity.Property(e => e.ProfileId).HasColumnName("profile_id");
            entity.Property(e => e.UpstreamId).HasColumnName("upstream_id");
            entity.Property(e => e.Enabled).HasColumnName("enabled");
            entity.HasOne(e => e.Profile)
                .WithMany(p => p.ProfileUpstreams)
                .HasForeignKey(e => e.ProfileId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Upstream)
                .WithMany(u => u.ProfileUpstreams)
                .HasForeignKey(e => e.UpstreamId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PatEntity>(entity =>
        {
            entity.ToTable("pats");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Name).HasColumnName("name").IsRequired();
            entity.Property(e => e.TokenPrefix).HasColumnName("token_prefix").IsRequired();
            entity.Property(e => e.TokenHash).HasColumnName("token_hash").IsRequired();
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.Property(e => e.ProfileSlug).HasColumnName("profile_slug");
            entity.Property(e => e.ExpiresUtc).HasColumnName("expires_utc");
            entity.Property(e => e.RevokedUtc).HasColumnName("revoked_utc");
            entity.HasIndex(e => new { e.RevokedUtc, e.ExpiresUtc }).HasDatabaseName("ix_pats_revoked");
            entity.Property(e => e.LastUsedUtc).HasColumnName("last_used_utc");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
        });

        modelBuilder.Entity<OAuthClientEntity>(entity =>
        {
            entity.ToTable("oauth_clients");
            entity.HasKey(e => e.ClientId);
            entity.Property(e => e.ClientId).HasColumnName("client_id");
            entity.Property(e => e.ClientName).HasColumnName("client_name").IsRequired();
            entity.Property(e => e.ClientSecretHash).HasColumnName("client_secret_hash");
            entity.Property(e => e.RedirectUrisJson).HasColumnName("redirect_uris_json").IsRequired();
            entity.Property(e => e.GrantTypesJson)
                .HasColumnName("grant_types_json")
                .IsRequired()
                .HasDefaultValue("[\"authorization_code\",\"refresh_token\"]");
            entity.Property(e => e.AllowedProfileSlug).HasColumnName("allowed_profile_slug");
            entity.Property(e => e.IsDynamic).HasColumnName("is_dynamic");
            entity.Property(e => e.TokenEndpointAuthMethod).HasColumnName("token_endpoint_auth_method").IsRequired();
            entity.Property(e => e.ExpiresUtc).HasColumnName("expires_utc");
            entity.Property(e => e.ClientIpHash).HasColumnName("client_ip_hash");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
            entity.Property(e => e.RevokedUtc).HasColumnName("revoked_utc");
            entity.HasIndex(e => new { e.IsDynamic, e.ExpiresUtc, e.RevokedUtc }).HasDatabaseName("ix_oauth_clients_dynamic_exp");
        });

        modelBuilder.Entity<OAuthAuthCodeEntity>(entity =>
        {
            entity.ToTable("oauth_auth_codes");
            entity.HasKey(e => e.CodeHash);
            entity.Property(e => e.CodeHash).HasColumnName("code_hash");
            entity.Property(e => e.ClientId).HasColumnName("client_id").IsRequired();
            entity.Property(e => e.RedirectUri).HasColumnName("redirect_uri").IsRequired();
            entity.Property(e => e.CodeChallenge).HasColumnName("code_challenge").IsRequired();
            entity.Property(e => e.CodeChallengeMethod).HasColumnName("code_challenge_method").IsRequired();
            entity.Property(e => e.Scope).HasColumnName("scope").IsRequired();
            entity.Property(e => e.ProfileSlug).HasColumnName("profile_slug").IsRequired();
            entity.Property(e => e.ExpiresUtc).HasColumnName("expires_utc").IsRequired();
            entity.Property(e => e.ConsumedUtc).HasColumnName("consumed_utc");
            entity.HasOne<OAuthClientEntity>()
                .WithMany()
                .HasForeignKey(e => e.ClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<OAuthTokenEntity>(entity =>
        {
            entity.ToTable("oauth_tokens");
            entity.HasKey(e => e.TokenHash);
            entity.Property(e => e.TokenHash).HasColumnName("token_hash");
            entity.Property(e => e.TokenType).HasColumnName("token_type").IsRequired();
            entity.Property(e => e.ClientId).HasColumnName("client_id").IsRequired();
            entity.Property(e => e.Scope).HasColumnName("scope").IsRequired();
            entity.Property(e => e.ProfileSlug).HasColumnName("profile_slug").IsRequired();
            entity.Property(e => e.FamilyId).HasColumnName("family_id").IsRequired();
            entity.HasIndex(e => e.FamilyId).HasDatabaseName("ix_oauth_tokens_family");
            entity.Property(e => e.ExpiresUtc).HasColumnName("expires_utc").IsRequired();
            entity.Property(e => e.RevokedUtc).HasColumnName("revoked_utc");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
            entity.HasOne<OAuthClientEntity>()
                .WithMany()
                .HasForeignKey(e => e.ClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AdminSessionEntity>(entity =>
        {
            entity.ToTable("admin_sessions");
            entity.HasKey(e => e.SessionHash);
            entity.Property(e => e.SessionHash).HasColumnName("session_hash");
            entity.Property(e => e.CsrfNonce).HasColumnName("csrf_nonce").IsRequired();
            entity.Property(e => e.ExpiresUtc).HasColumnName("expires_utc").IsRequired();
            entity.Property(e => e.RevokedUtc).HasColumnName("revoked_utc");
            entity.Property(e => e.CreatedUtc).HasColumnName("created_utc").IsRequired();
        });

        modelBuilder.Entity<AuditLogEntity>(entity =>
        {
            entity.ToTable("audit_logs");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.TimestampUtc).HasColumnName("timestamp_utc").IsRequired();
            entity.Property(e => e.RequestId).HasColumnName("request_id").IsRequired();
            entity.Property(e => e.ActorType).HasColumnName("actor_type").IsRequired();
            entity.Property(e => e.ClientId).HasColumnName("client_id");
            entity.Property(e => e.ActorName).HasColumnName("actor_name");
            entity.Property(e => e.ProfileSlug).HasColumnName("profile_slug");
            entity.Property(e => e.UpstreamSlug).HasColumnName("upstream_slug");
            entity.Property(e => e.TransportType).HasColumnName("transport_type");
            entity.Property(e => e.ToolName).HasColumnName("tool_name");
            entity.Property(e => e.Decision).HasColumnName("decision").IsRequired();
            entity.Property(e => e.ErrorCode).HasColumnName("error_code");
            entity.Property(e => e.DurationMs).HasColumnName("duration_ms");
            entity.Property(e => e.Summary).HasColumnName("summary").IsRequired();
            entity.HasIndex(e => e.TimestampUtc).IsDescending().HasDatabaseName("ix_audit_logs_ts");
            entity.HasIndex(e => new { e.UpstreamSlug, e.TimestampUtc }).IsDescending(false, true).HasDatabaseName("ix_audit_logs_upstream");
            entity.HasIndex(e => new { e.ClientId, e.TimestampUtc })
                .IsDescending(false, true)
                .HasDatabaseName("ix_audit_logs_client_ts")
                .HasFilter("client_id IS NOT NULL");
        });

        modelBuilder.Entity<SettingEntity>(entity =>
        {
            entity.ToTable("settings");
            entity.HasKey(e => e.Key);
            entity.Property(e => e.Key).HasColumnName("key");
            entity.Property(e => e.ValueJson).HasColumnName("value_json").IsRequired();
            entity.Property(e => e.UpdatedUtc).HasColumnName("updated_utc").IsRequired();
        });
    }
}
