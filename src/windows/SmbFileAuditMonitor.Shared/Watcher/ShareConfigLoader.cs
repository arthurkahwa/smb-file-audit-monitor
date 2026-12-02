using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Shares;

namespace SmbFileAuditMonitor.Shared.Watcher;

/// <summary>Freigabe mit aufgelöstem lokalem Pfad; nicht aufgelöste Freigaben werden nicht überwacht (Spec 3b.1).</summary>
public sealed record MonitoredShareConfig(
    int ShareId,
    string UncPath,
    string? LocalPath,
    string DisplayName,
    bool IsEnabled,
    bool Unresolved,
    string? ResolutionError,
    bool IncludeSubdirectories,
    string? FileFilter,
    string? ExcludePatterns,
    bool EnableReadAuditing)
{
    /// <summary>Wird überwacht: aktiviert und lokal aufgelöst.</summary>
    public bool IsMonitored => IsEnabled && !Unresolved && LocalPath is not null;
}

/// <summary>Konfiguration aller Freigaben dieses Servers.</summary>
public sealed class ShareConfiguration
{
    internal ShareConfiguration(IReadOnlyList<MonitoredShareConfig> shares)
    {
        Shares = shares;
        Monitored = shares.Where(s => s.IsMonitored).ToList();
        ShareMap = Monitored.ToDictionary(s => s.UncPath.TrimEnd('\\'), s => s.LocalPath!, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Alle Freigaben des Servers, auch deaktivierte und nicht aufgelöste.</summary>
    public IReadOnlyList<MonitoredShareConfig> Shares { get; }

    /// <summary>Nur die tatsächlich zu überwachenden Freigaben.</summary>
    public IReadOnlyList<MonitoredShareConfig> Monitored { get; }

    /// <summary>UNC-Wurzel → lokale Wurzel für <see cref="PathNormalizer"/>.</summary>
    public IReadOnlyDictionary<string, string> ShareMap { get; }

    /// <summary>Lokale Wurzel → Herkunft für <c>ShareOriginResolver</c>.</summary>
    public IEnumerable<KeyValuePair<string, EventOrigin>> OriginRoots(string machineName, int monitoredServerId) =>
        Monitored.Select(s => KeyValuePair.Create(s.LocalPath!, new EventOrigin(machineName, monitoredServerId, s.ShareId)));
}

/// <summary>
/// Lädt die Freigaben des Servers aus der DB, löst die lokalen Pfade über <see cref="IShareResolver"/> auf und
/// schreibt Änderungen (inklusive <c>Unresolved</c>) über die Registry zurück.
/// </summary>
public sealed class ShareConfigLoader(IWatcherRegistry registry, IShareResolver resolver)
{
    /// <summary>Lädt und löst auf; nicht auflösbare Freigaben werden markiert statt still falsch überwacht.</summary>
    public async Task<ShareConfiguration> LoadAsync(Guid instanceId, CancellationToken ct)
    {
        var rows = await registry.LoadSharesAsync(instanceId, ct).ConfigureAwait(false);
        var result = new List<MonitoredShareConfig>(rows.Count);

        foreach (var row in rows)
        {
            if (!row.IsEnabled)
            {
                result.Add(ToConfig(row, row.LocalPath, row.Unresolved, null));
                continue;
            }

            var resolution = Resolve(row.UncPath);
            var local = resolution.LocalPath;
            var unresolved = !resolution.IsResolved;

            var changed = unresolved != row.Unresolved
                          || !string.Equals(local, row.LocalPath, StringComparison.OrdinalIgnoreCase);
            if (changed)
                await registry.SetShareLocalPathAsync(instanceId, row.Id, local, ct).ConfigureAwait(false);

            result.Add(ToConfig(row, local, unresolved, resolution.Error));
        }

        return new ShareConfiguration(result);
    }

    private ShareResolution Resolve(string uncPath) =>
        UncPath.TryParse(uncPath, out _, out var share)
            ? resolver.Resolve(share)
            : ShareResolution.Unresolved($"„{uncPath}“ ist kein gültiger UNC-Freigabepfad.");

    private static MonitoredShareConfig ToConfig(MonitoredShareRow row, string? local, bool unresolved, string? error) =>
        new(row.Id, row.UncPath, local, row.DisplayName, row.IsEnabled, unresolved, error,
            row.IncludeSubdirectories, row.FileFilter, row.ExcludePatterns, row.EnableReadAuditing);
}
