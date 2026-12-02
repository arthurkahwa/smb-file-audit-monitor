using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Security.Principal;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Wartung des LOKALEN Security-Logs unter Windows (#25). Operationen: neuesten RecordId lesen, Log nach Datei
/// exportieren (<c>wevtutil epl Security &lt;Datei&gt;</c>, ohne Leeren), Archivdatei auf ihre höchste RecordId prüfen und
/// „leeren mit Sicherung“ (<c>wevtutil cl Security /bu:&lt;Datei&gt;</c>). Feste Argumente über
/// <see cref="ProcessStartInfo.ArgumentList"/>, keine Shell, keine Fernziele (<c>/r</c> wird nie gesetzt), absoluter Pfad
/// von <c>wevtutil.exe</c> aus dem Systemverzeichnis. Das Archiv enthält Klaridentitäten des Security-Logs: die GESAMTE
/// Pfadkette von der Vertrauenswurzel (Standard <c>%ProgramData%</c>) bis zum Archivverzeichnis wird mit
/// <see cref="ChainValidatingSecretDirectoryGuard"/> geprüft (Reparse-Points, Besitzer, Schreibrechte fremder SIDs;
/// Verzeichnisse außerhalb der Wurzel werden abgelehnt) und unmittelbar vor jedem wevtutil-Aufruf erneut; danach wird
/// die entstandene Datei bestätigt (vorhanden, nicht leer, kein Reparse-Point, im geprüften Verzeichnis). Aufrufe
/// benötigen <c>SeSecurityPrivilege</c>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WevtutilEventLogMaintenance : IEventLogMaintenance
{
    private const string LogName = "Security";
    private static readonly TimeSpan ProcessTimeout = TimeSpan.FromMinutes(5);

    private readonly ChainValidatingSecretDirectoryGuard _guard;

    /// <summary>Erzeugt den Adapter.</summary>
    /// <param name="trustRoot">Vertrauenswurzel der Pfadkette (aus der Konfiguration); Standard <c>%ProgramData%</c>.</param>
    /// <param name="serviceAccountSid">Dienstkonto; Standard der aktuelle Prozess-Benutzer.</param>
    public WevtutilEventLogMaintenance(string? trustRoot = null, string? serviceAccountSid = null)
    {
        var policy = new SecretDirectoryPolicy(serviceAccountSid ?? WindowsIdentity.GetCurrent().User!.Value);
        _guard = new ChainValidatingSecretDirectoryGuard(
            trustRoot ?? DpapiSecretStore.DefaultTrustRoot, policy, new WindowsSecretPathInspector(policy));
    }

    /// <inheritdoc />
    public Task<long?> GetNewestRecordIdAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(ReadNewest(LogName, PathType.LogName));
    }

    /// <inheritdoc />
    public Task<long?> ReadArchiveMaxRecordIdAsync(string archiveFilePath, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            var directory = ValidateArchivePath(archiveFilePath);
            ConfirmArchiveFile(archiveFilePath, directory);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
        {
            return Task.FromResult<long?>(null);
        }

        return Task.FromResult(ReadNewest(archiveFilePath, PathType.FilePath));
    }

    /// <inheritdoc />
    public Task ExportAsync(string archiveFilePath, CancellationToken ct) =>
        RunAsync(archiveFilePath, ["epl", LogName, archiveFilePath], ct);

    /// <inheritdoc />
    public Task ClearWithBackupAsync(string backupFilePath, CancellationToken ct) =>
        RunAsync(backupFilePath, ["cl", LogName, "/bu:" + backupFilePath], ct);

    /// <inheritdoc />
    public Task DeleteExportAsync(string exportFilePath, CancellationToken ct)
    {
        var directory = ValidateArchivePath(exportFilePath);
        if (!ArchivePathPolicy.IsScrubberFileName(Path.GetFileName(exportFilePath), allowRest: false))
            throw new ArgumentException("Nur Exportdateien des Scrubbers dürfen gelöscht werden.", nameof(exportFilePath));
        _guard.EnsureSecure(directory);
        DeleteVerified(new FileInfo(exportFilePath), directory);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<int> DeleteArchivesOlderThanAsync(string directory, DateTime cutoffUtc, CancellationToken ct)
    {
        if (!ArchivePathPolicy.IsValidDirectory(directory))
            throw new ArgumentException("Archivverzeichnis entspricht nicht der Richtlinie.", nameof(directory));
        _guard.EnsureSecure(directory);
        var files = new DirectoryInfo(directory).EnumerateFiles("Security-*.evtx", SearchOption.TopDirectoryOnly)
            .Select(f => (f.Name, f.LastWriteTimeUtc));
        var deleted = 0;
        foreach (var name in ArchivePathPolicy.SelectExpired(files, cutoffUtc))
        {
            ct.ThrowIfCancellationRequested();
            if (DeleteVerified(new FileInfo(Path.Combine(directory, name)), directory))
                deleted++;
        }

        return Task.FromResult(deleted);
    }

    /// <summary>Löscht die Datei, sofern sie direkt im geprüften Verzeichnis liegt und kein Reparse-Point ist; prüft, dass sie weg ist.</summary>
    private static bool DeleteVerified(FileInfo file, string directory)
    {
        if (!file.Exists)
            return false;
        if (file.Attributes.HasFlag(FileAttributes.ReparsePoint) || file.LinkTarget is not null)
            throw new IOException("Datei ist ein Reparse-Point und wird nicht gelöscht.");
        var expected = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        if (!string.Equals(expected, Path.TrimEndingDirectorySeparator(file.DirectoryName ?? string.Empty), StringComparison.OrdinalIgnoreCase))
            throw new IOException("Datei liegt nicht im geprüften Verzeichnis.");
        file.Delete();
        file.Refresh();
        if (file.Exists)
            throw new IOException("Datei konnte nicht gelöscht werden.");
        return true;
    }

    private static long? ReadNewest(string path, PathType type)
    {
        try
        {
            var query = new EventLogQuery(path, type, "*") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            using var record = reader.ReadEvent();
            return record?.RecordId ?? 0;
        }
        catch (EventLogException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private async Task RunAsync(string archiveFilePath, string[] arguments, CancellationToken ct)
    {
        var directory = ValidateArchivePath(archiveFilePath);
        _guard.EnsureSecure(directory);
        if (File.Exists(archiveFilePath))
            throw new IOException("Archivdatei existiert bereits; es wird nichts überschrieben.");

        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wevtutil.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        // Unmittelbar vor dem Start erneut prüfen (verengt das Zeitfenster für Austausch von Verzeichnissen)
        _guard.EnsureSecure(directory);
        using var process = Process.Start(start) ?? throw new IOException("wevtutil konnte nicht gestartet werden.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(ProcessTimeout);
        try
        {
            // Ausgaben nicht auswerten oder protokollieren (können Pfade enthalten); nur leeren, damit der Prozess nicht blockiert
            var drain = Task.WhenAll(process.StandardOutput.ReadToEndAsync(timeout.Token), process.StandardError.ReadToEndAsync(timeout.Token));
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            await drain.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw;
        }

        if (process.ExitCode != 0)
            throw new IOException($"wevtutil endete mit Code {process.ExitCode}.");
        _guard.EnsureSecure(directory);
        ConfirmArchiveFile(archiveFilePath, directory);
    }

    /// <summary>Bestätigt die Datei: vorhanden, nicht leer, kein Reparse-Point, direkt im geprüften Verzeichnis.</summary>
    private static void ConfirmArchiveFile(string archiveFilePath, string directory)
    {
        var info = new FileInfo(archiveFilePath);
        if (!info.Exists || info.Length == 0)
            throw new IOException("Archivdatei fehlt oder ist leer.");
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null)
            throw new IOException("Archivdatei ist ein Reparse-Point.");
        var expected = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        var actual = Path.TrimEndingDirectorySeparator(info.DirectoryName ?? string.Empty);
        if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Archivdatei liegt nicht im geprüften Verzeichnis.");
    }

    private static string ValidateArchivePath(string archiveFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archiveFilePath);
        var directory = Path.GetDirectoryName(archiveFilePath);
        if (!ArchivePathPolicy.IsValidDirectory(directory) || !ArchivePathPolicy.IsScrubberFileName(Path.GetFileName(archiveFilePath)))
            throw new ArgumentException("Archivpfad entspricht nicht der Richtlinie.", nameof(archiveFilePath));
        return directory!;
    }
}
