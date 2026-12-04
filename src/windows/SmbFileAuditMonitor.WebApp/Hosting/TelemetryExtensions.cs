using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Hosting;

/// <summary>
/// OpenTelemetry für die Web-App (Spec Component 8.2/8.3, Issue #30): Metriken des Meters <see cref="AuditMetrics.MeterName"/>
/// sowie ASP.NET Core (API-Latenz/-Fehlerquote über <c>http.server.request.duration</c>), Kestrel und SignalR-Verbindungen;
/// Export im Prometheus-Format unter <c>/metrics</c>. Traces der Quelle <see cref="AuditTelemetry.SourceName"/> und von
/// ASP.NET Core gehen per OTLP an <c>Telemetry:OtlpEndpoint</c>, sofern gesetzt. Tags enthalten keine Identitäten.
/// </summary>
public static class TelemetryExtensions
{
    /// <summary>Registriert <see cref="AuditMetrics"/> und die OpenTelemetry-Pipelines.</summary>
    public static IServiceCollection AddWebAppTelemetry(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton(sp => new AuditMetrics(sp.GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>()));
        var otlp = configuration["Telemetry:OtlpEndpoint"];

        services.AddOpenTelemetry()
            .WithMetrics(m => m
                .AddMeter(AuditMetrics.MeterName, "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Server.Kestrel",
                    "Microsoft.AspNetCore.Http.Connections")
                .AddPrometheusExporter())
            .WithTracing(t =>
            {
                t.AddSource(AuditTelemetry.SourceName).AddAspNetCoreInstrumentation();
                if (Uri.TryCreate(otlp, UriKind.Absolute, out var endpoint))
                {
                    t.AddOtlpExporter(o => o.Endpoint = endpoint);
                }
            });
        return services;
    }

    /// <summary>
    /// Prometheus-Scraping: standardmäßig nur für Auditor/Admin (Bearer-Token); anonym nur mit
    /// <c>Telemetry:AllowAnonymousMetrics=true</c> (z. B. wenn der Port nur im Verwaltungsnetz erreichbar ist).
    /// </summary>
    public static IEndpointRouteBuilder MapWebAppTelemetry(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var anonymous = app.ServiceProvider.GetRequiredService<IConfiguration>().GetValue("Telemetry:AllowAnonymousMetrics", false);
        var endpoint = app.MapPrometheusScrapingEndpoint("/metrics").DisableRateLimiting();
        _ = anonymous ? endpoint.AllowAnonymous() : endpoint.RequireAuthorization(AuthPolicies.Auditor);
        return app;
    }
}
