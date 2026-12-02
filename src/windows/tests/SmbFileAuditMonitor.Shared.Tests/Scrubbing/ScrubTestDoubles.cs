using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Tests.Scrubbing;

/// <summary>Journal im Speicher; Einträge aufsteigend nach RecordId.</summary>
internal sealed class FakeJournal : IScrubJournal
{
    public List<ScrubJournalEntry> Entries { get; } = [];

    public long Watermark { get; set; }

    public List<long> ReadCursors { get; } = [];

    public Task<long> GetWatermarkAsync(CancellationToken ct) => Task.FromResult(Watermark);

    public Task<IReadOnlyList<ScrubJournalEntry>> ReadAfterAsync(long afterRecordId, int max, CancellationToken ct)
    {
        ReadCursors.Add(afterRecordId);
        return Task.FromResult<IReadOnlyList<ScrubJournalEntry>>(
            Entries.Where(e => e.RecordId > afterRecordId).Take(max).ToList());
    }

    public Task AdvanceWatermarkAsync(long recordId, CancellationToken ct)
    {
        Watermark = Math.Max(Watermark, recordId);
        return Task.CompletedTask;
    }
}

/// <summary>Ledger-Fake: bestätigt nur die bekannten Schlüssel; liefert optional zusätzliche, nicht angefragte.</summary>
internal sealed class FakeConfirmer : ILedgerConfirmer
{
    public HashSet<string> Known { get; } = new(StringComparer.Ordinal);

    public HashSet<string> Extra { get; } = new(StringComparer.Ordinal);

    public List<int> BatchSizes { get; } = [];

    public List<string> Asked { get; } = [];

    public Exception? Throw { get; set; }

    public Task<IReadOnlySet<string>> ConfirmAsync(IReadOnlyCollection<string> keys, CancellationToken ct)
    {
        if (Throw is not null)
            throw Throw;
        BatchSizes.Add(keys.Count);
        Asked.AddRange(keys);
        IReadOnlySet<string> result = keys.Where(Known.Contains).Concat(Extra).ToHashSet(StringComparer.Ordinal);
        return Task.FromResult(result);
    }
}

internal sealed class FakeMaintenance : IEventLogMaintenance
{
    public long? Newest { get; set; }

    /// <summary>Wirft bei Export (Sicherung ohne Leeren).</summary>
    public Exception? Throw { get; set; }

    /// <summary>Höchste RecordId der Export-Datei; <c>null</c> = aktuelles <see cref="Newest"/> zum Exportzeitpunkt.</summary>
    public long? ExportMax { get; set; }

    /// <summary>Höchste RecordId der Datei, die beim Leeren entsteht; <c>null</c> = aktuelles <see cref="Newest"/>.</summary>
    public long? RestMax { get; set; }

    public bool ExportUnreadable { get; set; }

    public bool RestUnreadable { get; set; }

    public List<string> Exported { get; } = [];

    /// <summary>Dateien, die aktuell auf der Platte liegen (Export, Restdatei); Löschen entfernt sie.</summary>
    public HashSet<string> Existing { get; } = new(StringComparer.Ordinal);

    public Exception? DeleteThrow { get; set; }

    public List<(string Directory, DateTime Cutoff)> RetentionCalls { get; } = [];

    /// <summary>Pfade der Sicherungen, die beim Leeren entstanden (leer = es wurde nie geleert).</summary>
    public List<string> Cleared { get; } = [];

    public Action? OnExport { get; set; }

    public Action? OnClear { get; set; }

    private readonly Dictionary<string, long?> _max = [];

    public Task<long?> GetNewestRecordIdAsync(CancellationToken ct) => Task.FromResult(Newest);

    public Task ExportAsync(string archiveFilePath, CancellationToken ct)
    {
        Existing.Add(archiveFilePath); // auch ein fehlgeschlagener Export kann eine halbe Datei hinterlassen
        if (Throw is not null)
            throw Throw;
        OnExport?.Invoke();
        Exported.Add(archiveFilePath);
        _max[archiveFilePath] = ExportUnreadable ? null : ExportMax ?? Newest;
        return Task.CompletedTask;
    }

    public Task ClearWithBackupAsync(string backupFilePath, CancellationToken ct)
    {
        OnClear?.Invoke();
        Existing.Add(backupFilePath);
        Cleared.Add(backupFilePath);
        _max[backupFilePath] = RestUnreadable ? null : RestMax ?? Newest;
        return Task.CompletedTask;
    }

    public Task DeleteExportAsync(string exportFilePath, CancellationToken ct)
    {
        if (DeleteThrow is not null)
            throw DeleteThrow;
        Existing.Remove(exportFilePath);
        return Task.CompletedTask;
    }

    public Task<int> DeleteArchivesOlderThanAsync(string directory, DateTime cutoffUtc, CancellationToken ct)
    {
        RetentionCalls.Add((directory, cutoffUtc));
        return Task.FromResult(0);
    }

    public Task<long?> ReadArchiveMaxRecordIdAsync(string archiveFilePath, CancellationToken ct) =>
        Task.FromResult(_max.GetValueOrDefault(archiveFilePath));
}

internal sealed class FakeAlerts : IScrubAlertSink
{
    public List<(long From, long? To, string File)> Alerts { get; } = [];

    public List<string> Leftovers { get; } = [];

    public Task ExportNotDeletedAsync(string exportFilePath, CancellationToken ct)
    {
        Leftovers.Add(exportFilePath);
        return Task.CompletedTask;
    }

    public Task DataAtRiskAsync(long fromRecordId, long? toRecordId, string archiveFilePath, CancellationToken ct)
    {
        Alerts.Add((fromRecordId, toRecordId, archiveFilePath));
        return Task.CompletedTask;
    }
}

internal sealed class FakeRecorder : IScrubRecorder
{
    public List<ScrubRunRecord> Records { get; } = [];

    public Task RecordAsync(ScrubRunRecord record, CancellationToken ct)
    {
        Records.Add(record);
        return Task.CompletedTask;
    }
}

/// <summary>Minimaler Spool, von dem nur die Füllung zählt.</summary>
internal sealed class StubSpool(long depth) : IDurableSpool
{
    public long Depth { get; set; } = depth;

    public bool IsAboveHighWaterMark => false;

    public Task EnqueueAsync(PendingAuditEvent e, CancellationToken ct) => throw new NotSupportedException();

    public Task<IReadOnlyList<SpooledEvent>> DequeueBatchAsync(int max, CancellationToken ct) => throw new NotSupportedException();

    public Task CommitAsync(IEnumerable<long> ids, CancellationToken ct) => throw new NotSupportedException();
}
