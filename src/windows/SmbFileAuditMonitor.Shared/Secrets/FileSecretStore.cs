using System.Text;

namespace SmbFileAuditMonitor.Shared.Secrets;

/// <summary>
/// Secret-Store mit einer geschützten Datei je Geheimnis (<c>&lt;name&gt;.secret</c>). Der Schutz kommt vom
/// <see cref="IBlobProtector"/> (unter Windows DPAPI, maschinengebunden). Die Entropie bindet jeden Blob an
/// seinen Namen, sodass vertauschte Dateien beim Lesen auffallen.
/// </summary>
/// <remarks>Die Zugriffsrechte auf das Verzeichnis (nur Dienstkonto und Administratoren) setzt der Installer.</remarks>
public sealed class FileSecretStore : ISecretStore
{
    private const string Extension = ".secret";
    private const int MaxNameLength = 64;
    private const string EntropyPrefix = "SmbFileAuditMonitor.Secret:";

    private readonly string _directory;
    private readonly IBlobProtector _protector;
    private readonly ISecretDirectoryGuard? _guard;
    private readonly SecretScope _scope;

    /// <summary>Erzeugt den Store; das Verzeichnis wird bei jedem Zugriff über den Wächter angelegt bzw. geprüft.</summary>
    /// <param name="directory">Secret-Verzeichnis.</param>
    /// <param name="protector">Blob-Schutz (unter Windows DPAPI).</param>
    /// <param name="guard">Optional; unter Windows erzwingt er die geschützte DACL und prüft die Pfadkette. Ohne Wächter (Tests, Mac) gelten die Standardrechte.</param>
    /// <param name="scope">Geforderter Schutzbereich; Blobs mit anderem Bereichskennzeichen werden abgelehnt.</param>
    public FileSecretStore(string directory, IBlobProtector protector, ISecretDirectoryGuard? guard = null, SecretScope scope = SecretScope.CurrentUser)
    {
        _guard = guard;
        _scope = scope;
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        _directory = directory;
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
    }

    /// <inheritdoc />
    public byte[]? Get(string name)
    {
        var key = NormalizeName(name);
        _guard?.EnsureSecure(_directory);
        var file = FileFor(key);
        RejectLink(file);

        byte[] blob;
        try
        {
            // Exklusiv öffnen; danach erneut auf Links prüfen (Austausch zwischen Prüfung und Öffnen)
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None);
            RejectLink(file);
            blob = new byte[stream.Length];
            stream.ReadExactly(blob);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        return SecretBlobHeader.Unwrap(_protector.Unprotect(blob, EntropyFor(key)), _scope);
    }

    /// <inheritdoc />
    public void Set(string name, byte[] value)
    {
        var key = NormalizeName(name);
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0)
            throw new ArgumentException("Leere Geheimnisse werden nicht gespeichert.", nameof(value));

        _guard?.EnsureSecure(_directory);
        Directory.CreateDirectory(_directory);
        var blob = _protector.Protect(SecretBlobHeader.Wrap(value, _scope), EntropyFor(key));
        var file = FileFor(key);
        RejectLink(file);
        var temp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            // CreateNew + FileShare.None: nie eine vorhandene (ggf. untergeschobene) Datei oder einen Link öffnen
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(blob);
                stream.Flush(flushToDisk: true);
            }
            _guard?.EnsureSecure(_directory);
            RejectLink(file);
            File.Move(temp, file, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp))
                File.Delete(temp);
        }
    }

    /// <inheritdoc />
    public bool Remove(string name)
    {
        var key = NormalizeName(name);
        _guard?.EnsureSecure(_directory);
        var file = FileFor(key);
        RejectLink(file);
        if (!File.Exists(file))
            return false;
        File.Delete(file);
        return true;
    }

    /// <summary>Prüft den Namen und bildet ihn auf die Kleinschreibung ab (Dateisystem-unabhängig).</summary>
    /// <exception cref="ArgumentException">Name leer, zu lang oder mit unzulässigen Zeichen.</exception>
    public static string NormalizeName(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name.Length > MaxNameLength)
            throw new ArgumentException($"Secret-Name länger als {MaxNameLength} Zeichen.", nameof(name));
        if (name[0] == '.' || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            throw new ArgumentException("Secret-Name enthält unzulässige Zeichen (erlaubt: A–Z, a–z, 0–9, . _ -).", nameof(name));
        return name.ToLowerInvariant();
    }

    // Secret-Dateien sind nie Links: ein Link könnte Lesen/Überschreiben auf fremde Dateien umlenken.
    private static void RejectLink(string file)
    {
        var info = new FileInfo(file);
        var attributes = info.Attributes;
        var isLink = info.LinkTarget is not null || (attributes != (FileAttributes)(-1) && attributes.HasFlag(FileAttributes.ReparsePoint));
        if (isLink)
            throw new IOException($"Secret-Datei „{file}“ ist ein Link/Reparse-Point und wird nicht verwendet.");
    }

    private string FileFor(string key) => Path.Combine(_directory, key + Extension);

    private static byte[] EntropyFor(string key) => Encoding.UTF8.GetBytes(EntropyPrefix + key);
}
