using System.Globalization;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Bilanz eines Retention-Laufs.</summary>
public sealed record RetentionResult(int Eligible, int Shredded, int Blocked);

/// <summary>
/// Aufbewahrungsjob: schreddert Subjekte nach Fristablauf (Standard 3 Jahre, BGB §§ 195/199). Ausgenommen sind
/// Subjekte mit Legal Hold oder offenem Betroffenenantrag; der Speicher prüft das beim Shred erneut. Jede Entscheidung
/// wird nur mit der Pseudonym-Id protokolliert.
/// </summary>
public sealed class RetentionJob
{
    /// <summary>Standardfrist in Tagen (3 Jahre).</summary>
    public const int DefaultRetentionDays = 1095;

    private const string Actor = "system";

    private readonly IDataSubjectAdminStore _store;
    private readonly IAppAuditLog _audit;
    private readonly int _retentionDays;

    /// <summary>Erzeugt den Job.</summary>
    public RetentionJob(IDataSubjectAdminStore store, IAppAuditLog audit, int retentionDays = DefaultRetentionDays)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(retentionDays);
        (_store, _audit, _retentionDays) = (store, audit, retentionDays);
    }

    /// <summary>Führt einen Lauf aus.</summary>
    public async Task<RetentionResult> RunAsync(CancellationToken ct)
    {
        var eligible = await _store.ListShredEligibleAsync(_retentionDays, ct).ConfigureAwait(false);
        int shredded = 0, blocked = 0;
        foreach (var id in eligible)
        {
            var outcome = await _store.ShredAsync(id, ct).ConfigureAwait(false);
            var resource = id.ToString(CultureInfo.InvariantCulture);
            if (outcome == ShredOutcome.Shredded)
            {
                shredded++;
                await _audit.WriteAsync(
                    new AppAuditEntry(Actor, "ErasureExecuted", "Subject", resource, "Aufbewahrungsfrist abgelaufen", "Success"),
                    ct).ConfigureAwait(false);
            }
            else
            {
                blocked++;
                await _audit.WriteAsync(
                    new AppAuditEntry(Actor, "ErasureBlocked", "Subject", resource, $"Grund: {outcome}", "Failure"),
                    ct).ConfigureAwait(false);
            }
        }

        return new RetentionResult(eligible.Count, shredded, blocked);
    }
}
