using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>
/// Event-Log-Scrubber (#25). Hebt das Wasserzeichen „bestätigt bis RecordId“ nur über einen lückenlosen Präfix
/// des Journals: die RecordIds folgen lückenlos aufeinander (eine nie journalisierte RecordId blockiert dauerhaft), jeder Eintrag ist mindestens so alt wie der Sicherheitsabstand und entweder im Ledger des eigenen
/// Servers bestätigt oder Rauschen jenseits der Altersgrenze. Windows kann keine Einzeleinträge löschen; geleert
/// (nach Sicherung) wird nur, wenn zusätzlich das ganze Log höchstens bis zum Wasserzeichen reicht und der Spool leer
/// ist. Sonst bleibt es beim Bericht. Fail-closed: jede Unklarheit, jede Ausnahme der Ledger-Abfrage und jedes nicht
/// aufsteigende Journal verhindern das Leeren.
/// </summary>
public sealed class LogScrubber
{
    private readonly IScrubJournal _journal;
    private readonly ILedgerConfirmer _confirmer;
    private readonly IEventLogMaintenance _maintenance;
    private readonly IScrubRecorder _recorder;
    private readonly IScrubAlertSink _alerts;
    private readonly IDurableSpool _spool;
    private readonly ScrubOptions _options;
    private readonly TimeProvider _time;

    /// <summary>Erzeugt den Scrubber; wirft bei ungültiger Konfiguration.</summary>
    public LogScrubber(
        IScrubJournal journal, ILedgerConfirmer confirmer, IEventLogMaintenance maintenance, IScrubRecorder recorder,
        IScrubAlertSink alerts, IDurableSpool spool, ScrubOptions options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(confirmer);
        ArgumentNullException.ThrowIfNull(maintenance);
        ArgumentNullException.ThrowIfNull(recorder);
        ArgumentNullException.ThrowIfNull(alerts);
        ArgumentNullException.ThrowIfNull(spool);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        options.Validate();
        _journal = journal;
        _confirmer = confirmer;
        _maintenance = maintenance;
        _recorder = recorder;
        _alerts = alerts;
        _spool = spool;
        _options = options;
        _time = time;
    }

    /// <summary>Ein Lauf. Eine Ausnahme der Ledger-Abfrage bricht ab, ohne etwas zu verändern.</summary>
    public async Task<ScrubResult> RunAsync(ScrubTrigger trigger, CancellationToken ct)
    {
        if (!_options.Enabled)
            return new ScrubResult(ScrubOutcome.Disabled, ClearSkipReason.None, 0, 0, 0);

        await CleanupExpiredAsync(ct).ConfigureAwait(false);
        var started = _time.GetTimestamp();
        var now = _time.GetUtcNow().UtcDateTime;
        var stored = await _journal.GetWatermarkAsync(ct).ConfigureAwait(false);

        var (processed, eligible, watermark) = await EvaluateAsync(stored, now, ct).ConfigureAwait(false);
        if (watermark > stored)
            await _journal.AdvanceWatermarkAsync(watermark, ct).ConfigureAwait(false);

        var scrubbed = 0;
        var outcome = ScrubOutcome.ReportOnly;
        long? riskFrom = null;
        long? riskTo = null;
        string? riskFile = null;
        string? leftoverExport = null;
        var reason = await CheckClearPreconditionsAsync(watermark, ct).ConfigureAwait(false);
        if (reason == ClearSkipReason.None)
        {
            var cleared = false;
            string? backup = null;
            string? export = null;
            try
            {
                // 1. Export ohne Leeren, 2. Archiv prüfen, 3. erneut abgleichen, 4. Leeren mit Sicherung, 5. Sicherung prüfen
                export = ArchivePathPolicy.BuildFilePath(_options.ArchiveDirectory!, now, watermark);
                await _maintenance.ExportAsync(export, ct).ConfigureAwait(false);
                var exportMax = await _maintenance.ReadArchiveMaxRecordIdAsync(export, ct).ConfigureAwait(false);
                if (exportMax is null)
                {
                    outcome = ScrubOutcome.Failed;
                    reason = ClearSkipReason.ArchiveUnreadable;
                }
                else if (exportMax.Value > watermark)
                    reason = ClearSkipReason.ArchiveNewerThanWatermark;
                else
                {
                    reason = await RecheckAsync(watermark, ct).ConfigureAwait(false);
                    if (reason == ClearSkipReason.None)
                    {
                        backup = ArchivePathPolicy.BuildFilePath(_options.ArchiveDirectory!, now, watermark, rest: true);
                        cleared = true;
                        await _maintenance.ClearWithBackupAsync(backup, ct).ConfigureAwait(false);
                        var backupMax = await _maintenance.ReadArchiveMaxRecordIdAsync(backup, ct).ConfigureAwait(false);
                        if (backupMax is { } max && max <= watermark)
                        {
                            outcome = ScrubOutcome.Cleared;
                            scrubbed = eligible;
                        }
                        else
                        {
                            // Restrennen: Einträge oberhalb des Wasserzeichens sind aus dem Live-Log, aber nicht aufgenommen
                            outcome = ScrubOutcome.DataAtRisk;
                            reason = ClearSkipReason.DataAtRisk;
                            riskFrom = watermark + 1;
                            riskTo = backupMax;
                            riskFile = backup;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (cleared)
                {
                    // Ausgang nach dem Leeren unklar: als gefährdet behandeln, nie als sauber
                    outcome = ScrubOutcome.DataAtRisk;
                    reason = ClearSkipReason.DataAtRisk;
                    riskFrom = watermark + 1;
                    riskFile = backup;
                }
                else
                {
                    outcome = ScrubOutcome.Failed;
                    reason = ClearSkipReason.MaintenanceFailed;
                }
            }
            finally
            {
                // Die Exportdatei enthält Klaridentitäten und wird in jedem Pfad entfernt (die Restdatei bleibt bis zum Ablauf der Aufbewahrung)
                if (export is not null)
                    leftoverExport = await TryDeleteExportAsync(export).ConfigureAwait(false) ? null : export;
            }
        }

        var duration = (int)Math.Min(int.MaxValue, _time.GetElapsedTime(started).TotalMilliseconds);
        var runOutcome = outcome switch
        {
            ScrubOutcome.Failed => ScrubRunOutcome.Failed,
            ScrubOutcome.DataAtRisk => ScrubRunOutcome.DataAtRisk,
            _ => ScrubRunOutcome.Completed,
        };
        await _recorder.RecordAsync(
            new ScrubRunRecord(processed, scrubbed, trigger, duration, runOutcome, riskFrom, riskTo), ct).ConfigureAwait(false);
        if (leftoverExport is not null)
            await _alerts.ExportNotDeletedAsync(leftoverExport, ct).ConfigureAwait(false);
        if (riskFrom is { } from && riskFile is not null)
            await _alerts.DataAtRiskAsync(from, riskTo, riskFile, ct).ConfigureAwait(false);
        return new ScrubResult(outcome, reason, processed, scrubbed, watermark);
    }

    /// <summary>Löscht unabhängig vom Abbruchtoken (auch bei Abbruch muss die Datei verschwinden); <c>false</c>, wenn sie bleibt.</summary>
    private async Task<bool> TryDeleteExportAsync(string export)
    {
        try
        {
            await _maintenance.DeleteExportAsync(export, CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Entfernt abgelaufene Scrubber-Dateien; Fehler hindern den Lauf nicht (best effort).</summary>
    private async Task CleanupExpiredAsync(CancellationToken ct)
    {
        if (_options.ArchiveDirectory is null)
            return;
        try
        {
            var cutoff = _time.GetUtcNow().UtcDateTime - TimeSpan.FromDays(_options.ExportRetentionDays);
            await _maintenance.DeleteArchivesOlderThanAsync(_options.ArchiveDirectory, cutoff, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // best effort: der nächste Lauf versucht es erneut
        }
    }

    /// <summary>Erneuter Abgleich unmittelbar vor dem Leeren (verengt das Zeitfenster).</summary>
    private async Task<ClearSkipReason> RecheckAsync(long watermark, CancellationToken ct)
    {
        var newest = await _maintenance.GetNewestRecordIdAsync(ct).ConfigureAwait(false);
        if (newest is null)
            return ClearSkipReason.NewestRecordUnknown;
        return newest.Value > watermark ? ClearSkipReason.NewerRecordsPresent : ClearSkipReason.None;
    }

    /// <summary>Geht den Präfix ab dem Wasserzeichen durch und liefert (geprüft, bereinigbar, neues Wasserzeichen).</summary>
    private async Task<(int Processed, int Eligible, long Watermark)> EvaluateAsync(long stored, DateTime now, CancellationToken ct)
    {
        var watermark = stored;
        var cursor = stored;
        var processed = 0;
        var eligible = 0;
        var ledgerCutoff = now - _options.SafetyMargin;
        var noiseCutoff = now - _options.NoiseMaxAge;
        var expected = stored + 1; // lückenlos: jede RecordId bis zum Wasserzeichen muss im Journal stehen

        while (processed < _options.MaxEntriesPerRun)
        {
            var page = Math.Min(_options.BatchSize, _options.MaxEntriesPerRun - processed);
            var entries = await _journal.ReadAfterAsync(cursor, page, ct).ConfigureAwait(false);
            if (entries.Count == 0)
                break;
            EnsureAscending(entries, cursor);

            var confirmed = await ConfirmAsync(entries, ledgerCutoff, ct).ConfigureAwait(false);
            foreach (var entry in entries)
            {
                processed++;
                if (entry.RecordId != expected || !IsEligible(entry, confirmed, ledgerCutoff, noiseCutoff))
                    return (processed, eligible, watermark);
                eligible++;
                watermark = entry.RecordId;
                expected++;
            }

            cursor = entries[^1].RecordId;
            if (entries.Count < page)
                break;
        }

        return (processed, eligible, watermark);
    }

    private static bool IsEligible(
        ScrubJournalEntry entry, IReadOnlySet<string> confirmed, DateTime ledgerCutoff, DateTime noiseCutoff) =>
        entry.Class switch
        {
            ScrubRecordClass.Ledger => entry.TimeCreatedUtc <= ledgerCutoff
                && entry.EventKey is { Length: > 0 } key && confirmed.Contains(key),
            ScrubRecordClass.Noise => entry.TimeCreatedUtc <= noiseCutoff,
            _ => false,
        };

    private static void EnsureAscending(IReadOnlyList<ScrubJournalEntry> entries, long after)
    {
        var previous = after;
        foreach (var entry in entries)
        {
            if (entry.RecordId <= previous)
                throw new InvalidOperationException("Scrub-Journal nicht streng aufsteigend; Lauf abgebrochen.");
            previous = entry.RecordId;
        }
    }

    /// <summary>Fragt nur Schlüssel alt genug erscheinender Ledger-Einträge ab und schneidet die Antwort auf die Anfrage zu.</summary>
    private async Task<IReadOnlySet<string>> ConfirmAsync(
        IReadOnlyList<ScrubJournalEntry> entries, DateTime ledgerCutoff, CancellationToken ct)
    {
        var keys = entries
            .Where(e => e.Class == ScrubRecordClass.Ledger && e.TimeCreatedUtc <= ledgerCutoff && e.EventKey is { Length: > 0 })
            .Select(e => e.EventKey!)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (keys.Count == 0)
            return new HashSet<string>(StringComparer.Ordinal);

        var answer = await _confirmer.ConfirmAsync(keys, ct).ConfigureAwait(false);
        return keys.Where(answer.Contains).ToHashSet(StringComparer.Ordinal);
    }

    private async Task<ClearSkipReason> CheckClearPreconditionsAsync(long watermark, CancellationToken ct)
    {
        if (!_options.ClearEnabled)
            return ClearSkipReason.ClearDisabled;
        if (watermark <= 0)
            return ClearSkipReason.NothingEligible;
        if (_spool.Depth != 0)
            return ClearSkipReason.SpoolNotEmpty;
        var newest = await _maintenance.GetNewestRecordIdAsync(ct).ConfigureAwait(false);
        if (newest is null)
            return ClearSkipReason.NewestRecordUnknown;
        return newest.Value > watermark ? ClearSkipReason.NewerRecordsPresent : ClearSkipReason.None;
    }
}
