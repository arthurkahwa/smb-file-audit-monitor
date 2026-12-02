using SmbFileAuditMonitor.WebApp.Ledger;

namespace SmbFileAuditMonitor.WebApp.Operations;

/// <summary>Seite der Dead-Letter-Liste mit Zählern je Status (ohne Nutzlast).</summary>
public sealed record DeadLetterPage(
    IReadOnlyList<DeadLetterItem> Items, int Page, int PageSize, int Total, int Pending, int Replayed, int Discarded);

/// <summary>Ein Abgleichslauf (<c>ReconciliationScanRecords</c>); <c>Error</c> enthält nur Typnamen.</summary>
public sealed record ReconciliationScanDto(
    long Id,
    int ServerId,
    int ShareId,
    string ShareName,
    DateTime StartedOn,
    DateTime? CompletedOn,
    string ScanType,
    int FilesScanned,
    int DiscrepanciesFound,
    string Status,
    string? Error);

/// <summary>Abdeckung je Freigabe.</summary>
/// <param name="CoverageOn">Ende des letzten abgeschlossenen Abgleichs = lückenlos abgedeckt bis hierhin (UTC).</param>
/// <param name="TotalDiscrepancies">Summe der in allen Läufen rekonstruierten Ereignisse.</param>
public sealed record ShareCoverageDto(
    int ShareId,
    string ShareName,
    int ServerId,
    string ServerName,
    DateTime? CoverageOn,
    DateTime? LastScanOn,
    string? LastStatus,
    int TotalDiscrepancies);

/// <summary>Antwort von <c>GET /api/ops/reconciliation</c>: Abdeckung je Freigabe und Verlauf (neueste zuerst).</summary>
public sealed record ReconciliationOverview(
    IReadOnlyList<ShareCoverageDto> Coverage, IReadOnlyList<ReconciliationScanDto> Items, int Page, int PageSize, int Total);

/// <summary>Anfrage zum Verwerfen.</summary>
public sealed record DiscardRequest(string? Reason);

/// <summary>Ergebnis einer Dead-Letter-Aktion.</summary>
public sealed record DeadLetterActionDto(long Id, string Outcome);

/// <summary>Lesender Zugriff für die Betriebsseite.</summary>
public interface IOperationsQuery
{
    /// <summary>Dead-Letter-Einträge, neueste zuerst; <paramref name="status"/> <c>null</c> = alle.</summary>
    Task<DeadLetterPage> GetDeadLettersAsync(string? status, int page, int pageSize, CancellationToken ct);

    /// <summary>Abdeckung und Abgleichsverlauf; <paramref name="shareId"/> <c>null</c> = alle Freigaben.</summary>
    Task<ReconciliationOverview> GetReconciliationAsync(int? shareId, int page, int pageSize, CancellationToken ct);
}
