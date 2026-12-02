using SmbFileAuditMonitor.Shared.Data;
using Serilog;

namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>
/// Führt eine Ledger-Verifikation aus (Spec 1b): liest die vertrauenswürdigen Digests, prüft die Datenbank dagegen,
/// zeichnet das Ergebnis in <c>LedgerVerificationRecords</c> auf und alarmiert bei Manipulation. Läufe sind serialisiert.
/// Ein fehlender oder unlesbarer Vertrauensanker zählt als Fehlschlag (kritisch); Betriebsfehler der Prüfung selbst
/// (z. B. SQL nicht erreichbar) sind keine Manipulation und werden weder aufgezeichnet noch alarmiert, sondern geworfen.
/// </summary>
public sealed class LedgerVerificationRunner(
    IDigestStore digests,
    ILedgerVerifier verifier,
    ILedgerVerificationStore store,
    ILedgerAlertSink alerts,
    TimeProvider clock,
    ILogger? logger = null) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ILogger _log = (logger ?? Log.Logger).ForContext<LedgerVerificationRunner>();

    /// <inheritdoc />
    public void Dispose() => _gate.Dispose();

    /// <summary>Verifiziert, zeichnet auf und alarmiert.</summary>
    public async Task<LedgerVerificationResult> RunAsync(string triggerType, CancellationToken ct)
    {
        if (triggerType is not (LedgerTriggers.Scheduled or LedgerTriggers.OnDemand))
        {
            throw new ArgumentException("Unbekannter Auslöser.", nameof(triggerType));
        }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var started = clock.GetTimestamp();
            var outcome = await EvaluateAsync(ct).ConfigureAwait(false);
            var result = new LedgerVerificationResult(
                outcome.Succeeded,
                clock.GetUtcNow().UtcDateTime,
                triggerType,
                digests.Location,
                outcome.FailureDetail,
                (int)clock.GetElapsedTime(started).TotalMilliseconds);

            if (!result.Succeeded)
            {
                // Zuerst alarmieren, dann aufzeichnen: der Alarm darf nicht an einem Datenbankfehler hängen
                _log.Fatal("LEDGER-MANIPULATION ERKANNT bzw. Vertrauensanker nicht prüfbar ({Trigger}): {Detail}", triggerType, result.FailureDetail);
                await NotifyAsync(() => alerts.TamperDetectedAsync(result, ct)).ConfigureAwait(false);
            }

            await store.RecordAsync(result, ct).ConfigureAwait(false);
            if (result.Succeeded)
            {
                _log.Information("Ledger-Verifikation erfolgreich ({Trigger}, {DurationMs} ms).", triggerType, result.DurationMs);
                await NotifyAsync(() => alerts.VerifiedAsync(result, ct)).ConfigureAwait(false);
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<LedgerVerifyOutcome> EvaluateAsync(CancellationToken ct)
    {
        IReadOnlyList<string> trusted;
        try
        {
            trusted = await digests.ReadAllAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            // Nur der Typname: Ausnahmetexte können Pfade oder Freigabenamen enthalten
            return new LedgerVerifyOutcome(false, $"Digest-Speicher (WORM-Share) nicht lesbar oder beschädigt ({ex.GetType().Name}).");
        }

        return trusted.Count == 0
            ? new LedgerVerifyOutcome(false, "Keine Digests im Digest-Speicher (WORM-Share): kein Vertrauensanker für die Prüfung.")
            : await verifier.VerifyAsync(trusted, ct).ConfigureAwait(false);
    }

    private async Task NotifyAsync(Func<Task> send)
    {
        try
        {
            await send().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Error("Ledger-Meldung an die Oberfläche fehlgeschlagen ({Error}).", SqlErrorDescription.Describe(ex));
        }
    }
}
