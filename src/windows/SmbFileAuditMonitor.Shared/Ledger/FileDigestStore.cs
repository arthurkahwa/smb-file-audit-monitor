using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>
/// Digest-Ablage auf einem Verzeichnis, normalerweise dem WORM-Share (Spec 0.6.3). Es wird ausschließlich neu angelegt
/// (<see cref="FileMode.CreateNew"/>), nie überschrieben oder gelöscht. Dateinamen sind nach Zeit sortierbar.
/// Das Verzeichnis wird bewusst nicht angelegt: ein fehlender Share ist ein Konfigurations- oder Betriebsfehler.
/// </summary>
public sealed class FileDigestStore(string directory) : IDigestStore
{
    private const string Prefix = "digest-";
    private const string Extension = ".json";
    private const int MaxNameAttempts = 1000;

    /// <inheritdoc />
    public string Location => directory;

    /// <inheritdoc />
    public async Task<string> WriteAsync(DateTime generatedOn, string digestJson, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(digestJson);
        RequireObject(digestJson, out var error);
        if (error is not null)
        {
            throw new ArgumentException("Der Digest ist kein gültiges JSON-Objekt.", nameof(digestJson));
        }

        RequireDirectory();
        var stamp = generatedOn.ToUniversalTime().ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);
        var bytes = new UTF8Encoding(false).GetBytes(digestJson);
        for (var attempt = 0; attempt < MaxNameAttempts; attempt++)
        {
            var name = attempt == 0 ? $"{Prefix}{stamp}{Extension}" : $"{Prefix}{stamp}_{attempt}{Extension}";
            var path = Path.Combine(directory, name);
            try
            {
                await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough | FileOptions.Asynchronous);
                await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
                return path;
            }
            catch (IOException) when (File.Exists(path))
            {
                // Name belegt: nie überschreiben, nächsten Namen versuchen
            }
        }

        throw new IOException("Kein freier Dateiname für den Digest gefunden.");
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> ReadAllAsync(CancellationToken ct)
    {
        RequireDirectory();
        var files = Directory.EnumerateFiles(directory, Prefix + "*" + Extension)
            .OrderBy(Path.GetFileName, StringComparer.Ordinal)
            .ToList();
        var result = new List<string>(files.Count);
        foreach (var file in files)
        {
            var text = (await File.ReadAllTextAsync(file, ct).ConfigureAwait(false)).Trim();
            RequireObject(text, out var error);
            if (error is not null)
            {
                throw new InvalidDataException($"Digest-Datei {Path.GetFileName(file)} ist kein gültiges JSON-Objekt.");
            }

            result.Add(text);
        }

        return result;
    }

    private void RequireDirectory()
    {
        if (!Directory.Exists(directory))
        {
            throw new DirectoryNotFoundException("Das Digest-Verzeichnis (WORM-Share) ist nicht erreichbar.");
        }
    }

    private static void RequireObject(string json, out string? error)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            error = doc.RootElement.ValueKind == JsonValueKind.Object ? null : "kein Objekt";
        }
        catch (JsonException)
        {
            error = "ungültiges JSON";
        }
    }
}
