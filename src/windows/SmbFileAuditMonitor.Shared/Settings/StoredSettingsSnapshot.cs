using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace SmbFileAuditMonitor.Shared.Settings;

/// <summary>
/// Liest die über die Einstellungsseite gespeicherten Abweichungen (<c>dbo.AppSettings</c>): Schlüssel → Rohwert.
/// Die Werte sind ungeprüft; geprüft wird erst im <see cref="StoredSettingsRefresher"/>.
/// </summary>
public interface IStoredSettingsReader
{
    /// <summary>Alle gespeicherten Zeilen.</summary>
    Task<IReadOnlyDictionary<string, string>> ReadAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Zuletzt gelesener, gegen den <see cref="SettingsCatalog"/> geprüfter Stand der gespeicherten Einstellungen
/// (Issue #43). Enthält ausschließlich Katalogschlüssel – nie umgebungsspezifische Schlüssel oder Geheimnisse – und
/// meldet jede Änderung über <see cref="GetChangeToken"/>. Threadsicher.
/// </summary>
public sealed class StoredSettingsSnapshot : IDisposable
{
    private readonly object _lock = new();
    private Dictionary<string, string> _values = new Dictionary<string, string>(StringComparer.Ordinal);
    private IConfiguration _configuration = Build(new Dictionary<string, string>(StringComparer.Ordinal));
    private CancellationTokenSource _changed = new();

    /// <summary>Wirksame gespeicherte Werte (invariant normalisiert).</summary>
    public IReadOnlyDictionary<string, string> Values
    {
        get
        {
            lock (_lock)
                return _values;
        }
    }

    /// <summary>Dieselben Werte als Konfiguration, zum Binden auf Optionsklassen.</summary>
    public IConfiguration Configuration
    {
        get
        {
            lock (_lock)
                return _configuration;
        }
    }

    /// <summary>Signal, das beim nächsten geänderten Stand ausgelöst wird.</summary>
    public IChangeToken GetChangeToken()
    {
        lock (_lock)
            return new CancellationChangeToken(_changed.Token);
    }

    /// <summary>
    /// Ersetzt den Stand; liefert <c>true</c> und löst das Signal aus, wenn er sich unterscheidet. Schlüssel außerhalb des
    /// Katalogs werden zusätzlich zur Prüfung im <see cref="StoredSettingsRefresher"/> verworfen.
    /// </summary>
    /// <param name="values">Bereits geprüfte Werte.</param>
    public bool Replace(IReadOnlyDictionary<string, string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        values = values.Where(v => SettingsCatalog.TryGet(v.Key, out _)).ToDictionary(v => v.Key, v => v.Value, StringComparer.Ordinal);
        CancellationTokenSource previous;
        lock (_lock)
        {
            if (values.Count == _values.Count && values.All(v => _values.TryGetValue(v.Key, out var old) && old == v.Value))
                return false;
            var copy = new Dictionary<string, string>(values, StringComparer.Ordinal);
            _values = copy;
            _configuration = Build(copy);
            previous = _changed;
            _changed = new CancellationTokenSource();
        }

        // Außerhalb der Sperre auslösen: Empfänger lesen Values/Configuration erneut
        previous.Cancel();
        previous.Dispose();
        return true;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_lock)
            _changed.Dispose();
    }

    private static IConfiguration Build(Dictionary<string, string> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.Select(v => KeyValuePair.Create(v.Key, (string?)v.Value))).Build();
}
