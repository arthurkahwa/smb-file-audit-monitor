using System.Collections.Concurrent;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>
/// Führt das Baseline-Manifest mit den dauerhaft gespoolten Ereignissen fort (#63), damit der Abgleich nach einem
/// Neustart bereits Erfasstes nicht erneut meldet. <see cref="OnSpooled"/> merkt nur Pfade samt Ereigniszeitpunkt vor;
/// <see cref="FlushAsync"/> liest deren aktuellen Stand und schreibt ihn ins Manifest — aber nur, wenn der Eintrag nicht
/// jünger ist als das Ereignis. Spätere, noch nicht erfasste Änderungen bleiben so für den Abgleich sichtbar. Pfade
/// außerhalb der Freigabe werden nie angefasst. Nach einem Absturz fehlen höchstens die seit dem letzten Flush
/// vorgemerkten Pfade; sie werden dann erneut gemeldet (at-least-once), nie verschluckt.
/// </summary>
/// <param name="rootOf">Lokale Wurzel der Freigabe; <c>null</c>, wenn unbekannt (dann wird nichts geschrieben).</param>
public sealed class BaselineUpdater(
    IBaselineStore store, IPathNormalizer normalizer, IDirectoryScanner scanner, Func<int, string?> rootOf)
    : ISpoolObserver
{
    private static readonly TimeSpan Tolerance = TimeSpan.FromSeconds(2);

    private readonly ConcurrentDictionary<(int ShareId, string Path), Pending> _pending = new();

    private readonly record struct Pending(bool WithContent, DateTime EventOn);

    /// <inheritdoc />
    public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled)
    {
        ArgumentNullException.ThrowIfNull(e);
        ArgumentNullException.ThrowIfNull(spooled);
        if (e.Action == FileAction.Read)
            return;
        // WithContent: der Ordner kam samt Inhalt an diesen Pfad
        var moved = e.Action is FileAction.Rename or FileAction.Move;
        Merge((spooled.MonitoredShareId, e.DisplayPath), new Pending(moved, e.Timestamp));
        if (e.OldPath is not null)
            Merge((spooled.MonitoredShareId, e.OldPath), new Pending(false, e.Timestamp));
    }

    private void Merge((int, string) key, Pending next) =>
        _pending.AddOrUpdate(key, next, (_, old) => new Pending(old.WithContent || next.WithContent,
            old.EventOn >= next.EventOn ? old.EventOn : next.EventOn));

    /// <inheritdoc />
    public void OnOutOfScope(CorrelatedEvent e)
    {
    }

    /// <summary>
    /// Schreibt die vorgemerkten Pfade ins Manifest. Ein nicht lesbarer Pfad lässt den Manifeststand unverändert (der
    /// Abgleich meldet ihn dann erneut) und beeinträchtigt die übrigen nicht; scheitert der Speicher, bleiben alle
    /// Pfade vorgemerkt.
    /// </summary>
    public async Task FlushAsync(CancellationToken ct)
    {
        foreach (var share in _pending.ToArray().GroupBy(p => p.Key.ShareId))
        {
            var root = rootOf(share.Key);
            var upserts = new Dictionary<string, BaselineEntry>(StringComparer.Ordinal);
            var removed = new List<string>();
            foreach (var ((_, path), pending) in share)
            {
                ct.ThrowIfCancellationRequested();
                if (root is null || !IsUnder(root, path))
                    continue;
                try
                {
                    Collect(root, path, pending, upserts, removed, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Nicht lesbar: Manifeststand behalten; der Abgleich meldet die Änderung dann erneut
                }
            }

            await store.ApplyAsync(share.Key, upserts.Values.ToList(), removed, ct).ConfigureAwait(false);
            foreach (var done in share)
                _pending.TryRemove(done);
        }
    }

    private void Collect(string root, string path, Pending pending, Dictionary<string, BaselineEntry> upserts,
        List<string> removed, CancellationToken ct)
    {
        var info = Stat(path);
        if (info is null)
        {
            removed.Add(normalizer.Canonical(path));
        }
        else
        {
            AddIfCaptured(upserts, info, pending.EventOn);
            if (pending.WithContent && info.IsDirectory && !info.IsReparsePoint)
                foreach (var child in scanner.Scan(path, ct).Entries)
                    AddIfCaptured(upserts, child, pending.EventOn);
        }
        // Der Elternordner ändert dabei seinen Schreibzeitpunkt, aber nie über die Freigabe hinaus
        if (Path.GetDirectoryName(path) is { Length: > 0 } parent && IsUnder(root, parent) && Stat(parent) is { } up)
            AddIfCaptured(upserts, up, pending.EventOn);
    }

    private static bool IsUnder(string root, string path)
    {
        var r = Path.TrimEndingDirectorySeparator(root);
        var p = Path.TrimEndingDirectorySeparator(path);
        return p.Equals(r, StringComparison.OrdinalIgnoreCase)
            || (p.StartsWith(r, StringComparison.OrdinalIgnoreCase) && p.Length > r.Length
                && (p[r.Length] == Path.DirectorySeparatorChar || p[r.Length] == Path.AltDirectorySeparatorChar));
    }

    private void AddIfCaptured(Dictionary<string, BaselineEntry> upserts, ScannedEntry e, DateTime eventOn)
    {
        // Jünger als das Ereignis: Die Änderung ist noch nicht erfasst und muss für den Abgleich sichtbar bleiben
        if (e.LastWriteUtc > eventOn + Tolerance)
            return;
        Add(upserts, e);
    }

    private void Add(Dictionary<string, BaselineEntry> upserts, ScannedEntry e)
    {
        var key = normalizer.Canonical(e.Path);
        upserts[key] = new BaselineEntry(key, e.Path, e.IsDirectory, e.Length, e.LastWriteUtc, null);
    }

    private static ScannedEntry? Stat(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            var isDirectory = attributes.HasFlag(FileAttributes.Directory);
            FileSystemInfo info = isDirectory ? new DirectoryInfo(path) : new FileInfo(path);
            return new ScannedEntry(info.FullName, info.LastWriteTimeUtc, info is FileInfo file ? file.Length : 0,
                isDirectory, attributes.HasFlag(FileAttributes.ReparsePoint));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}
