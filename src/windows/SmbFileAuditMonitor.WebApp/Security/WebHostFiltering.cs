using Microsoft.AspNetCore.HostFiltering;

namespace SmbFileAuditMonitor.WebApp.Security;

/// <summary>
/// Host-Filter ohne festen Hostnamen (Umgebungsparität, Spec 0.3): Die erlaubten Hosts werden aus dem vorhandenen
/// Umgebungsschlüssel <c>WatcherSettings:WebAppNotifyUrl</c> abgeleitet (vollqualifizierter Name und erster Namensteil
/// für Aufrufe per Kurzname), dazu <c>localhost</c> für Prüfungen auf dem Server selbst. Ein ausdrücklich gesetztes
/// <c>AllowedHosts</c> (z. B. als Umgebungsvariable <c>AllowedHosts</c> eines Hosts) hat Vorrang. Damit braucht
/// keine Umgebung einen zusätzlichen Schlüssel.
/// </summary>
public static class WebHostFiltering
{
    /// <summary>Schlüssel mit der Adresse, unter der die Web-App erreichbar ist (umgebungsspezifisch).</summary>
    public const string WebAppUrlKey = "WatcherSettings:WebAppNotifyUrl";

    private static readonly string[] LocalHosts = ["localhost", "127.0.0.1", "[::1]"];

    /// <summary>Ermittelt die erlaubten Hosts aus der Konfiguration.</summary>
    public static IReadOnlyList<string> ResolveAllowedHosts(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var explicitHosts = (configuration["AllowedHosts"] ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (explicitHosts.Length > 0)
        {
            return explicitHosts;
        }

        var hosts = new List<string>(LocalHosts);
        if (Uri.TryCreate(configuration[WebAppUrlKey], UriKind.Absolute, out var url) && !string.IsNullOrEmpty(url.Host))
        {
            var host = url.IdnHost.ToLowerInvariant();
            hosts.Add(host);
            var dot = host.IndexOf('.', StringComparison.Ordinal);
            if (dot > 0 && url.HostNameType == UriHostNameType.Dns)
            {
                hosts.Add(host[..dot]);
            }
        }

        return hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Setzt die abgeleiteten Hosts für die Host-Filter-Middleware des Frameworks.</summary>
    public static IServiceCollection AddDerivedHostFiltering(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        // Das Framework füllt AllowedHosts nur, wenn die Liste leer ist (PostConfigure); diese Werte bleiben also bestehen
        services.Configure<HostFilteringOptions>(o => o.AllowedHosts = [.. ResolveAllowedHosts(configuration)]);
        return services;
    }
}
