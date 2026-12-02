using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Spool;

/// <summary>Schreibt pseudonymisierte Ereignisse idempotent in die Ledger-Tabelle.</summary>
public interface IAuditEventWriter
{
    /// <summary>Schreibt den Stapel in einer Transaktion; bereits vorhandene <c>EventKey</c>s werden übersprungen.</summary>
    /// <returns>Anzahl tatsächlich neu eingefügter Zeilen.</returns>
    Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct);
}

/// <summary>Ablage für dauerhaft nicht schreibbare Ereignisse (<c>DeadLetterEvents</c>, Spec 7).</summary>
public interface IDeadLetterSink
{
    /// <summary>
    /// Legt das (pseudonymisierte, nur mit <c>SubjectKey</c>) Ereignis mit Fehlergrund ab. Der Grund enthält nur
    /// Ausnahmetyp und SQL-Fehlerangaben (<see cref="SqlErrorDescription.Describe"/>), nie Meldungstexte (#52).
    /// </summary>
    Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct);
}

/// <summary>Ergebnis eines Drain-Durchlaufs.</summary>
public sealed record DrainResult(int Written, int DeadLettered, long Pending, TimeSpan? BackOffOn = null);

/// <summary>
/// Leert den Spool stapelweise: Spool-Einträge werden erst nach bestätigtem SQL-Commit bzw. nach
/// erfolgreicher Dead-Letter-Ablage entfernt. Transiente Fehler lassen alles im Spool (späterer Versuch);
/// bei dauerhaftem Fehler wird der Stapel einzeln wiederholt, um nur das schuldige Ereignis abzusondern.
/// </summary>
/// <remarks>
/// Reihenfolge je Durchlauf (#40): Stapel lesen → ausstehende Identitäten nach <c>DataSubjects</c> übertragen
/// → <c>SubjectKey</c> → <c>SubjectId</c> auflösen → Ledger schreiben. Da die Erfassung eine Identität vor dem
/// zugehörigen Ereignis puffert, ist jede Identität eines gelesenen Ereignisses beim Übertragen bereits vorhanden.
/// Schlüssel ohne <c>DataSubjects</c>-Eintrag gehen in den Dead-Letter (nie still „UNKNOWN“).
/// </remarks>
/// <param name="isTransient">Klassifiziert Ausnahmen; <c>true</c> = später erneut versuchen.</param>
/// <param name="log">Meldet Störungen mit SQL-Fehlerangaben (nie Meldungstexte), je Störung einmal, und deren Ende.</param>
public sealed class SpoolDrainer(
    IDurableSpool spool,
    ISubjectKeyResolver subjects,
    IAuditEventWriter writer,
    IDeadLetterSink deadLetters,
    Func<Exception, bool> isTransient,
    int batchSize = 500,
    Serilog.ILogger? log = null)
{
    internal static readonly TimeSpan MinimumBackOffAfterTransient = TimeSpan.FromSeconds(5);

    private readonly Serilog.ILogger _log = log ?? Serilog.Core.Logger.None;
    private string? _fault;
    private DateTime? _lastTransientFailureOn;

    /// <summary>Ledger-Writer (für Verdrahtungstests).</summary>
    internal IAuditEventWriter Writer => writer;

    /// <summary>Dead-Letter-Senke (für Verdrahtungstests).</summary>
    internal IDeadLetterSink DeadLetters => deadLetters;

    /// <summary>Ein Durchlauf über höchstens einen Stapel.</summary>
    public async Task<DrainResult> DrainOnceAsync(CancellationToken ct)
    {
        IReadOnlyList<SpooledEvent> batch;
        IReadOnlyDictionary<string, long> ids;
        try
        {
            // Erst lesen, dann Identitäten übertragen: so sind alle Identitäten des Stapels bereits gepuffert
            batch = await spool.DequeueBatchAsync(batchSize, ct).ConfigureAwait(false);
            await subjects.FlushPendingIdentitiesAsync(ct).ConfigureAwait(false);
            if (batch.Count == 0)
            {
                Recovered();
                return new DrainResult(0, 0, spool.Depth);
            }
            ids = await subjects.ResolveAsync(
                batch.SelectMany(b => b.Event.SubjectKeys()).ToHashSet(StringComparer.Ordinal), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (isTransient(ex))
        {
            Fault("Identitäten übertragen/auflösen", ex);
            var now = DateTime.UtcNow;
            _lastTransientFailureOn = now;
            // Mindestens 5 s warten, damit der Drain-Loop keine tighte Schleife produziert;
            // transiente DB-Ausfälle werden so entlastet (#31).
            return new DrainResult(0, 0, spool.Depth, MinimumBackOffAfterTransient);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fault("Identitäten übertragen/auflösen", ex);
            throw;
        }

        var ready = new List<(SpooledEvent Item, LedgerAuditEvent Ledger)>(batch.Count);
        var done = new List<long>();
        var dead = 0;
        foreach (var item in batch)
        {
            if (item.Event.TryToLedger(ids, out var ledger))
                ready.Add((item, ledger));
            else if (await TryDeadLetterAsync(item.Event, UnresolvedReason, ct).ConfigureAwait(false))
            {
                done.Add(item.Id);
                dead++;
            }
        }

        if (ready.Count == 0)
        {
            await spool.CommitAsync(done, ct).ConfigureAwait(false);
            Recovered();
            return new DrainResult(0, dead, spool.Depth);
        }

        try
        {
            await writer.WriteBatchAsync(ready.Select(r => r.Ledger).ToList(), ct).ConfigureAwait(false);
            await spool.CommitAsync(done.Concat(ready.Select(r => r.Item.Id)), ct).ConfigureAwait(false);
            Recovered();
            return new DrainResult(ready.Count, dead, spool.Depth);
        }
        catch (Exception ex) when (isTransient(ex))
        {
            Fault("Ledger schreiben (vorübergehend)", ex);
            await spool.CommitAsync(done, ct).ConfigureAwait(false);
            return new DrainResult(0, dead, spool.Depth);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fault("Ledger schreiben (dauerhaft, Stapel wird einzeln wiederholt)", ex);
            return await IsolateAsync(ready, done, dead, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Grund für Ereignisse, deren <c>SubjectKey</c> weder gepuffert noch in <c>DataSubjects</c> vorhanden ist.</summary>
    public const string UnresolvedReason = "SubjectKey ohne Eintrag in DataSubjects – Identität nicht auflösbar.";

    private async Task<DrainResult> IsolateAsync(
        List<(SpooledEvent Item, LedgerAuditEvent Ledger)> ready, List<long> done, int dead, CancellationToken ct)
    {
        var written = 0;

        foreach (var (item, ledger) in ready)
        {
            try
            {
                await writer.WriteBatchAsync([ledger], ct).ConfigureAwait(false);
                done.Add(item.Id);
                written++;
            }
            catch (Exception ex) when (isTransient(ex))
            {
                Fault("Ledger schreiben (vorübergehend)", ex);
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Fault("Ereignis nicht schreibbar, Dead-Letter", ex);
                // Nur Typ und SQL-Fehlerangaben (#52): Meldungstexte können Klaridentitäten enthalten
                if (await TryDeadLetterAsync(item.Event, SqlErrorDescription.Describe(ex), ct).ConfigureAwait(false))
                {
                    done.Add(item.Id);
                    dead++;
                }
            }
        }

        await spool.CommitAsync(done, ct).ConfigureAwait(false);
        return new DrainResult(written, dead, spool.Depth);
    }

    /// <summary>Scheitert auch die Dead-Letter-Ablage, bleibt das Ereignis im Spool (kein Verlust).</summary>
    private async Task<bool> TryDeadLetterAsync(PendingAuditEvent e, string reason, CancellationToken ct)
    {
        try
        {
            await deadLetters.WriteAsync(e, reason, ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fault("Dead-Letter-Ablage", ex);
            return false;
        }
    }

    /// <summary>Warnt einmal je Störung (Schritt und Fehlerangabe); keine Meldungstexte, keine Identitäten.</summary>
    private void Fault(string step, Exception ex)
    {
        var error = SqlErrorDescription.Describe(ex);
        var key = step + "|" + error;
        if (key == _fault)
            return;
        _fault = key;
        _log.Warning("Spool-Leerung: {Step} fehlgeschlagen ({Error}); Ereignisse bleiben bis zur Klärung im Spool.", step, error);
    }

    private void Recovered()
    {
        if (_fault is null)
            return;
        _fault = null;
        _log.Information("Spool-Leerung: Schreiben in die Ledger-DB wieder möglich.");
    }
}
