using System.Diagnostics;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Health;
using SmbFileAuditMonitor.WebApp.Security;

namespace SmbFileAuditMonitor.WebApp.Hosting;

/// <summary>Konfiguration Abschnitt <c>RateLimiting</c> (Spec 9.5).</summary>
public sealed class RateLimitSettings
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "RateLimiting";

    /// <summary>Strenges Limit für den Login.</summary>
    public Limit Login { get; set; } = new() { PermitLimit = 10, WindowSeconds = 60 };

    /// <summary>Allgemeines Limit je Client-IP für alle Endpunkte außer Health.</summary>
    public Limit Api { get; set; } = new() { PermitLimit = 600, WindowSeconds = 60 };

    /// <summary>Festes Zeitfenster.</summary>
    public sealed class Limit
    {
        /// <summary>Anfragen je Fenster.</summary>
        public int PermitLimit { get; set; }

        /// <summary>Fensterlänge in Sekunden.</summary>
        public int WindowSeconds { get; set; }
    }
}

/// <summary>Registrierung von Sicherheit, Fehlerbehandlung, Rate-Limiting und Health.</summary>
public static class WebAppServiceExtensions
{
    /// <summary>Name der Rate-Limit-Policy für den Login.</summary>
    public const string LoginPolicy = "login";

    /// <summary>Authentifizierung (Negotiate optional, JWT), Rollen-Transformation, Policies und Secret-Store.</summary>
    public static IServiceCollection AddWebAppSecurity(this IServiceCollection services, IConfiguration configuration, bool negotiateEnabled)
    {
        services.AddOptions<AuthOptions>().Bind(configuration.GetSection(AuthOptions.SectionName));
        services.AddSingleton(TimeProvider.System);

        services.AddSingleton<ISecretStore>(sp =>
        {
            var config = sp.GetRequiredService<IConfiguration>();
            var directory = config["Secrets:Directory"];
            return OperatingSystem.IsWindows() && !string.IsNullOrWhiteSpace(directory)
                ? new FileSecretStore(directory, new DpapiBlobProtector())
                : new ConfigurationSecretStore(config);
        });
        services.AddSingleton<JwtKeyProvider>();
        services.AddSingleton<IJwtRevocationStore>(sp =>
        {
            // Ohne Datenbank (nur Workstation/Tests) bleibt die Sperrliste im Speicher
            var connection = sp.GetRequiredService<IConfiguration>().GetConnectionString("FileAudit");
            return string.IsNullOrWhiteSpace(connection) ? new InMemoryJwtRevocationStore() : new SqlJwtRevocationStore(connection);
        });
        services.AddSingleton<IJwtRevocationList, JwtRevocationList>();
        services.AddHostedService<JwtRevocationWarmup>();
        services.AddSingleton<ITokenService, JwtTokenService>();
        services.AddSingleton<IRoleGroupDirectory, LdapRoleGroupDirectory>();
        services.AddSingleton<ILdapAuthenticator, LdapsAuthenticator>();
        services.AddSingleton<LoginThrottle>();
        services.AddTransient<IClaimsTransformation, RoleClaimsTransformation>();

        const string Smart = "Smart";
        var auth = services.AddAuthentication(Smart)
            .AddPolicyScheme(Smart, Smart, o => o.ForwardDefaultSelector = ctx =>
                ctx.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) || !negotiateEnabled
                    ? JwtBearerDefaults.AuthenticationScheme
                    : "Negotiate")
            .AddJwtBearer();
        if (negotiateEnabled)
        {
            auth.AddNegotiate();
        }

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<JwtKeyProvider, IOptions<AuthOptions>>((o, keys, authOptions) =>
            {
                var jwt = authOptions.Value.Jwt;
                o.MapInboundClaims = false;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = jwt.Issuer,
                    ValidateAudience = true,
                    ValidAudience = jwt.Audience,
                    ValidateLifetime = true,
                    RequireExpirationTime = true,
                    RequireSignedTokens = true,
                    ValidateIssuerSigningKey = true,
                    ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                    IssuerSigningKeyResolver = (_, _, _, _) => keys.ValidationKeys(),
                    ClockSkew = TimeSpan.FromMinutes(1),
                    NameClaimType = "sub",
                    RoleClaimType = "role",
                };
                o.Events = new JwtBearerEvents
                {
                    OnTokenValidated = async ctx =>
                    {
                        var revoked = ctx.HttpContext.RequestServices.GetRequiredService<IJwtRevocationList>();
                        var principal = ctx.Principal;
                        DateTimeOffset? issuedOn = long.TryParse(principal?.FindFirstValue("iat"), System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture, out var iat)
                            ? DateTimeOffset.FromUnixTimeSeconds(iat)
                            : null;
                        if (await revoked.IsRevokedAsync(principal?.FindFirstValue("jti"), principal?.FindFirstValue("sub"), issuedOn,
                                ctx.HttpContext.RequestAborted).ConfigureAwait(false))
                        {
                            ctx.Fail("Token gesperrt.");
                        }
                    },
                };
            });

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthPolicies.AdminOnly, p => p.RequireRole(AuthRoles.Admin))
            .AddPolicy(AuthPolicies.Auditor, p => p.RequireRole(AuthRoles.Admin, AuthRoles.Auditor));
        return services;
    }

    /// <summary>ProblemDetails (RFC 7807, mit <c>traceId</c>) und Rate-Limiting.</summary>
    public static IServiceCollection AddWebAppProblemDetailsAndRateLimiting(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddProblemDetails(o => o.CustomizeProblemDetails = ctx =>
            ctx.ProblemDetails.Extensions["traceId"] = Activity.Current?.Id ?? ctx.HttpContext.TraceIdentifier);

        services.AddOptions<RateLimitSettings>().Bind(configuration.GetSection(RateLimitSettings.SectionName));
        services.AddRateLimiter(_ => { });
        services.AddOptions<RateLimiterOptions>().Configure<IOptions<RateLimitSettings>>((o, settings) =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.OnRejected = async (context, cancellationToken) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retry))
                {
                    context.HttpContext.Response.Headers.RetryAfter = ((int)retry.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }

                context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                await context.HttpContext.RequestServices.GetRequiredService<IProblemDetailsService>().WriteAsync(new ProblemDetailsContext
                {
                    HttpContext = context.HttpContext,
                    ProblemDetails = { Status = StatusCodes.Status429TooManyRequests, Title = "Zu viele Anfragen" },
                }).ConfigureAwait(false);
                _ = cancellationToken;
            };

            o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
                ctx.Request.Path.StartsWithSegments("/health", StringComparison.OrdinalIgnoreCase)
                    ? RateLimitPartition.GetNoLimiter("health")
                    : RateLimitPartition.GetFixedWindowLimiter("api:" + ClientKey(ctx), _ => Window(settings.Value.Api)));
            o.AddPolicy(LoginPolicy, ctx =>
                RateLimitPartition.GetFixedWindowLimiter("login:" + ClientKey(ctx), _ => Window(settings.Value.Login)));
        });
        return services;
    }

    /// <summary>Health-Checks: <c>live</c> ohne Abhängigkeiten, <c>ready</c> mit SQL-Erreichbarkeit.</summary>
    public static IServiceCollection AddWebAppHealth(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddDbContext<FileAuditReadDbContext>(o => o.UseSqlServer(configuration.GetConnectionString("FileAudit") ?? ""));
        services.AddScoped<ISqlReadinessProbe, DbContextSqlReadinessProbe>();
        services.AddHealthChecks().AddCheck<SqlReadinessHealthCheck>("sql", tags: ["ready"])
            .AddCheck<SigningKeyHealthCheck>("signing-key", tags: ["ready"]);
        return services;
    }

    /// <summary>Bildet <c>/health/live</c> und <c>/health/ready</c> (anonym, ohne Rate-Limit).</summary>
    public static IEndpointRouteBuilder MapWebAppHealth(this IEndpointRouteBuilder app)
    {
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false }).AllowAnonymous().DisableRateLimiting();
        app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = r => r.Tags.Contains("ready") }).AllowAnonymous().DisableRateLimiting();
        return app;
    }

    private static string ClientKey(HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static FixedWindowRateLimiterOptions Window(RateLimitSettings.Limit limit) => new()
    {
        PermitLimit = limit.PermitLimit,
        Window = TimeSpan.FromSeconds(limit.WindowSeconds),
        QueueLimit = 0,
        AutoReplenishment = true,
    };
}
