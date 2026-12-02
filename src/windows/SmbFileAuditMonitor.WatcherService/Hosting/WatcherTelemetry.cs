using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.WatcherService.Hosting;

/// <summary>
/// OpenTelemetry für den Watcher (Spec Component 8.2/8.3, #54). Der Dienst hat keinen HTTP-Endpunkt, daher kein
/// Prometheus-Scraping wie in der Web-App, sondern Push per OTLP an <c>Telemetry:OtlpEndpoint</c> (z. B. ein
/// OpenTelemetry-Collector, der seinerseits Prometheus bedient): Metriken des Meters <see cref="AuditMetrics.MeterName"/>
/// und Traces der Quelle <see cref="AuditTelemetry.SourceName"/>. Ohne gültigen Endpunkt ist der Export aus; die Metriken
/// entstehen dann zwar, verlassen den Prozess aber nicht. Tags enthalten keine Identitäten.
/// </summary>
public static class WatcherTelemetry
{
    /// <summary>Konfigurationsschlüssel des OTLP-Endpunkts (wie in der Web-App).</summary>
    public const string OtlpEndpointKey = "Telemetry:OtlpEndpoint";

    /// <summary>Registriert den OTLP-Export, sofern <see cref="OtlpEndpointKey"/> eine absolute URI ist.</summary>
    /// <returns><c>true</c>, wenn der Export aktiv ist.</returns>
    public static bool AddWatcherTelemetry(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        if (!Uri.TryCreate(configuration[OtlpEndpointKey], UriKind.Absolute, out var endpoint))
            return false;

        services.AddOpenTelemetry()
            .WithMetrics(m => m
                .AddMeter(AuditMetrics.MeterName)
                .AddOtlpExporter(o => o.Endpoint = endpoint))
            .WithTracing(t => t
                .AddSource(AuditTelemetry.SourceName)
                .AddOtlpExporter(o => o.Endpoint = endpoint));
        return true;
    }
}
