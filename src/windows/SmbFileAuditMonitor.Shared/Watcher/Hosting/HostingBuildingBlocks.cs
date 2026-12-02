using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Lokal persistierte <c>InstanceId</c> des Watchers (Spec Component 3, <c>ServerIdentity</c>): wird beim ersten Start
/// erzeugt und danach nur gelesen. Eine beschädigte Datei wird nie still ersetzt, weil sonst ein zweiter Server-Eintrag entstünde.
/// </summary>
public static class InstanceIdFile
{
    /// <summary>Liest die InstanceId oder legt sie (atomar) an.</summary>
    /// <exception cref="InvalidDataException">Datei vorhanden, aber keine gültige, nicht leere GUID.</exception>
    public static Guid LoadOrCreate(string path, Func<Guid> newGuid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(newGuid);
        if (File.Exists(path))
        {
            var text = File.ReadAllText(path).Trim();
            if (!Guid.TryParse(text, out var existing) || existing == Guid.Empty)
                throw new InvalidDataException("Die InstanceId-Datei ist beschädigt; bitte manuell prüfen (kein automatisches Ersetzen).");
            return existing;
        }

        var id = newGuid();
        if (id == Guid.Empty)
            throw new InvalidOperationException("Die erzeugte InstanceId ist leer.");
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        var temp = path + ".tmp";
        File.WriteAllText(temp, id.ToString("D"));
        File.Move(temp, path, overwrite: false);
        return id;
    }
}

/// <summary>
/// Baut die SQL-Verbindungszeichenfolge des Watchers. Die Konfiguration enthält nie ein Passwort; ein SQL-Login-Passwort
/// (nur Lab mit SQL-Logins) kommt ausschließlich aus dem Secret-Store (DPAPI), in Produktion gilt Integrated Security.
/// </summary>
public static class WatcherConnectionString
{
    /// <summary>Name des Geheimnisses mit dem SQL-Passwort.</summary>
    public static readonly string PasswordSecretName = "Sql.Password";

    /// <summary>Ergänzt das Passwort aus dem Secret-Store, falls vorhanden.</summary>
    /// <exception cref="InvalidOperationException">Leere Konfiguration oder Passwort in der Konfiguration.</exception>
    public static string Build(string? configured, ISecretStore secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        if (string.IsNullOrWhiteSpace(configured))
            throw new InvalidOperationException("Keine Verbindungszeichenfolge konfiguriert (ConnectionStrings:FileAudit).");
        var builder = new SqlConnectionStringBuilder(configured);
        if (!string.IsNullOrEmpty(builder.Password))
            throw new InvalidOperationException("Die Konfiguration darf kein Passwort enthalten; es gehört in den Secret-Store.");
        if (secrets.Get(PasswordSecretName) is { Length: > 0 } password)
            builder.Password = Encoding.UTF8.GetString(password);
        return builder.ConnectionString;
    }
}

/// <summary>
/// Merkt beim Nachspielen die RecordIds der gelesenen Dateiereignisse, getrennt nach überwachten Freigaben (einschließlich
/// Löschungen ohne Pfad, 4660) und positiv fremden Pfaden. Nicht gelesene Einträge (Parserfehler) erscheinen in keiner
/// Menge; der Journal-Erzeuger lässt sie über den Abgleich mit dem Dateiereignis-Zähler offen (#42, fail-closed).
/// </summary>
/// <param name="isInScope">Liegt der (rohe) Objektpfad unter einer überwachten Freigabe?</param>
public sealed class RecordingBackfillSource(ISecurityLogBackfillSource inner, Func<string, bool> isInScope) : ISecurityLogBackfillSource
{
    private readonly HashSet<long> _inScope = [];
    private readonly HashSet<long> _outOfScope = [];
    private readonly Lock _lock = new();

    /// <summary>Bisher gesehene RecordIds, die nicht als Rauschen gelten dürfen.</summary>
    public IReadOnlySet<long> InScopeRecords()
    {
        lock (_lock)
            return new HashSet<long>(_inScope);
    }

    /// <summary>Bisher gesehene RecordIds von Dateiereignissen außerhalb überwachter Freigaben (positiv als Rauschen bestimmt).</summary>
    public IReadOnlySet<long> OutOfScopeRecords()
    {
        lock (_lock)
            return new HashSet<long>(_outOfScope);
    }

    /// <inheritdoc />
    public Task<SecurityLogExtent?> GetExtentAsync(CancellationToken ct) => inner.GetExtentAsync(ct);

    /// <inheritdoc />
    public async IAsyncEnumerable<FileAccessParsed> ReadBackwardsAsync(long afterRecordId, long upToRecordId,
        [EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var parsed in inner.ReadBackwardsAsync(afterRecordId, upToRecordId, ct).ConfigureAwait(false))
        {
            var inScope = string.IsNullOrEmpty(parsed.Event.ObjectName) || isInScope(parsed.Event.ObjectName);
            lock (_lock)
                (inScope ? _inScope : _outOfScope).Add(parsed.RecordId);
            yield return parsed;
        }
    }
}
