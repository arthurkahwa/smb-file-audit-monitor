using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Ledger;

namespace SmbFileAuditMonitor.WebApp.Settings;

/// <summary>Registrierung der Einstellungsseite (Issue #31) und der Laufzeitübernahme (Issue #43); bewusst getrennt von <c>Program.cs</c>.</summary>
public static class SettingsServiceExtensions
{
    /// <summary>Konfigurationsschlüssel des Abfrageintervalls (Sekunden, statisch, nicht über die Oberfläche änderbar).</summary>
    public const string RefreshIntervalKey = "StoredSettings:RefreshIntervalSeconds";

    /// <summary>
    /// SQL-Ablage der Einstellungen über die Verbindung <c>FileAudit</c>, periodisches Lesen und Überlagerung der Optionen von
    /// Ledger-Jobs, ML-Schwellwert und Live-Feed. Vor den übrigen Hintergrunddiensten registrieren, damit der erste Stand beim
    /// Start bereits gilt.
    /// </summary>
    public static IServiceCollection AddSettings(this IServiceCollection services, IConfiguration configuration)
    {
        var connection = configuration.GetConnectionString("FileAudit") ?? "";
        services.AddSingleton<ISettingsStore>(new SqlSettingsStore(connection));

        var seconds = Math.Clamp(configuration.GetValue(RefreshIntervalKey, 30), 5, 3600);
        services.AddStoredSettings(
            sp => new SettingsStoreReader(sp.GetRequiredService<ISettingsStore>()),
            sp => LedgerLogging.CreateSerilogBridge(sp.GetRequiredService<ILoggerFactory>().CreateLogger("SmbFileAuditMonitor.WebApp.Settings")),
            TimeSpan.FromSeconds(seconds));
        services.AddStoredSettingsOverlay<LedgerOptions>(LedgerOptions.SectionName);
        services.AddStoredSettingsOverlay<EventFeedOptions>(EventFeedOptions.SectionName);
        services.AddStoredSettingsOverlay<MlOptions>(MlOptions.SectionName);
        return services;
    }

    /// <summary>Liest die gespeicherten Werte über die Ablage der Einstellungsseite.</summary>
    private sealed class SettingsStoreReader(ISettingsStore store) : IStoredSettingsReader
    {
        public async Task<IReadOnlyDictionary<string, string>> ReadAsync(CancellationToken cancellationToken)
        {
            var rows = await store.GetAllAsync(cancellationToken).ConfigureAwait(false);
            return rows.ToDictionary(r => r.Key, r => r.Value.Value, StringComparer.Ordinal);
        }
    }
}
