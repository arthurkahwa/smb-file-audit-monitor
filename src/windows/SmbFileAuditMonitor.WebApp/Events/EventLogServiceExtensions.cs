using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>Registrierung von Ereignisprotokoll, Hub und Live-Feed (Issue #26); bewusst getrennt von <c>Program.cs</c>.</summary>
public static class EventLogServiceExtensions
{
    /// <summary>Pfad des Hubs.</summary>
    public const string HubPath = "/hubs/audit";

    private const string SmartScheme = "Smart";
    private const int MaxQueryTokenLength = 8192;

    /// <summary>Abfragen, SignalR, Query-Token für den Hub und den Tail-Dienst.</summary>
    public static IServiceCollection AddEventLog(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<EventFeedOptions>().Bind(configuration.GetSection(EventFeedOptions.SectionName));
        services.AddOptions<MlOptions>().Bind(configuration.GetSection(MlOptions.SectionName));

        services.AddScoped<EfEventLogQuery>();
        services.AddScoped<IEventLogQuery>(sp => sp.GetRequiredService<EfEventLogQuery>());
        services.AddScoped<ILedgerTail>(sp => sp.GetRequiredService<EfEventLogQuery>());
        services.AddHostedService<LedgerTailService>();
        services.AddTransient<IStartupFilter, HubOriginStartupFilter>(); // Origin-Prüfung vor der Authentifizierung

        services.AddSignalR(o =>
        {
            o.MaximumReceiveMessageSize = 8 * 1024; // Client → Server sind nur kleine Aufrufe
            o.EnableDetailedErrors = false;
        });

        // Das Token im Query-String landet leicht in Zugriffsprotokollen: Request-Logging des Hostings nur ab Warnung
        services.AddLogging(b => b.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning));

        // Browser-WebSockets und SSE können keine Header setzen: Token ausschließlich am Hub aus dem Query lesen
        services.PostConfigure<PolicySchemeOptions>(SmartScheme, o =>
        {
            var inner = o.ForwardDefaultSelector;
            o.ForwardDefaultSelector = ctx => HasHubQueryToken(ctx.Request) ? JwtBearerDefaults.AuthenticationScheme : inner?.Invoke(ctx);
        });
        services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
        {
            o.Events ??= new JwtBearerEvents();
            var inner = o.Events.OnMessageReceived;
            o.Events.OnMessageReceived = async context =>
            {
                if (inner is not null)
                {
                    await inner(context).ConfigureAwait(false);
                }

                if (string.IsNullOrEmpty(context.Token) && HasHubQueryToken(context.Request))
                {
                    context.Token = context.Request.Query["access_token"].ToString();
                }
            };
        });
        return services;
    }

    /// <summary>Bildet den Hub unter <see cref="HubPath"/> (Auditor/Admin über das Attribut am Hub).</summary>
    public static IEndpointRouteBuilder MapEventLog(this IEndpointRouteBuilder app)
    {
        app.MapEventsEndpoints();
        app.MapHub<AuditHub>(HubPath, o =>
        {
            o.CloseOnAuthenticationExpiration = true; // abgelaufene Tokens beenden auch laufende Verbindungen
            o.Transports = HttpTransportType.WebSockets | HttpTransportType.ServerSentEvents | HttpTransportType.LongPolling;
        });
        return app;
    }

    /// <summary>Nur Hub-Pfad, nur ohne Authorization-Header, nur ein einzelner, begrenzt langer Wert.</summary>
    private static bool HasHubQueryToken(HttpRequest request)
    {
        if (!request.Path.StartsWithSegments(HubPath, StringComparison.OrdinalIgnoreCase)
            || request.Headers.ContainsKey("Authorization"))
        {
            return false;
        }

        var values = request.Query["access_token"];
        return values.Count == 1 && !string.IsNullOrEmpty(values[0]) && values[0]!.Length <= MaxQueryTokenLength;
    }
}
