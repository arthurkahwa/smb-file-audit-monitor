using SmbFileAuditMonitor.Shared.Data;
using Serilog;

namespace SmbFileAuditMonitor.Shared.Settings;

/// <summary>
/// Übernimmt die gespeicherten Einstellungen in den <see cref="StoredSettingsSnapshot"/> (Issue #43). Jeder Wert wird beim
/// Lesen erneut gegen den <see cref="SettingsCatalog"/> geprüft: unbekannte Schlüssel (darunter alle umgebungsspezifischen
/// Schlüssel und Geheimnisse) und ungültige Werte werden verworfen, dort gilt der Standardwert aus der Konfiguration.
/// Ist die Datenbank nicht erreichbar, bleibt der letzte bekannte Stand wirksam. Warnungen nennen nur den Schlüssel, nie
/// den Wert, und erscheinen je Befund nur einmal.
/// </summary>
public sealed class StoredSettingsRefresher : IDisposable
{
    private readonly IStoredSettingsReader _reader;
    private readonly StoredSettingsSnapshot _snapshot;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private HashSet<string> _rejected = new(StringComparer.Ordinal);
    private bool _failing;

    /// <summary>Erzeugt den Leser.</summary>
    public StoredSettingsRefresher(IStoredSettingsReader reader, StoredSettingsSnapshot snapshot, ILogger log)
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(log);
        _reader = reader;
        _snapshot = snapshot;
        _log = log;
    }

    /// <summary>Liest, prüft und übernimmt; liefert <c>true</c>, wenn sich der wirksame Stand geändert hat.</summary>
    /// <exception cref="OperationCanceledException">Abbruch über <paramref name="cancellationToken"/>.</exception>
    public async Task<bool> RefreshAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            IReadOnlyDictionary<string, string> rows;
            try
            {
                rows = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Nur Typ und SQL-Fehlerangaben: Ausnahmetexte können Verbindungsdetails oder Identitäten enthalten
                if (!_failing)
                    _log.Warning("Gespeicherte Einstellungen konnten nicht gelesen werden ({Error}); der letzte bekannte Stand bleibt wirksam.",
                        SqlErrorDescription.Describe(ex));
                _failing = true;
                return false;
            }

            if (_failing)
                _log.Information("Gespeicherte Einstellungen sind wieder lesbar.");
            _failing = false;

            var accepted = new Dictionary<string, string>(StringComparer.Ordinal);
            var rejected = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (key, raw) in rows)
            {
                if (SettingsCatalog.TryGet(key, out var definition) && definition.TryNormalize(raw, out var value, out _))
                    accepted[key] = value;
                else
                    rejected.Add(Shorten(key));
            }

            foreach (var key in rejected.Where(k => !_rejected.Contains(k)).Order(StringComparer.Ordinal))
                _log.Warning("Gespeicherte Einstellung {SettingKey} ist unbekannt, nicht änderbar oder ungültig und wird ignoriert; es gilt der Standardwert.",
                    key);
            _rejected = rejected;

            return _snapshot.Replace(accepted);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => _gate.Dispose();

    private static string Shorten(string key) =>
        key.Length <= SettingsCatalog.MaxKeyLength ? key : key[..SettingsCatalog.MaxKeyLength];
}
