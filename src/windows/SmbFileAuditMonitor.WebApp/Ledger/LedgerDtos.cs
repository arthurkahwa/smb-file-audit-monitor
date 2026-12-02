namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Ergebnis einer Verifikation für Oberfläche und SignalR (<c>LedgerTamperAlert</c> / <c>LedgerVerified</c>).</summary>
public sealed record LedgerVerificationDto(
    bool Succeeded,
    DateTime VerifiedOn,
    string TriggerType,
    string? DigestSource,
    string? FailureDetail,
    int DurationMs);

/// <summary>Antwort von <c>GET /api/ledger/status</c>; <c>LastResult</c> ist <c>Unknown</c>, <c>Passed</c> oder <c>TamperDetected</c>.</summary>
public sealed record LedgerStatusDto(
    string LastResult,
    DateTime? LastVerifiedOn,
    string? DigestSource,
    string? LastFailureDetail,
    DateTime? NextScheduledVerification,
    bool Configured);

/// <summary>Seite der Verifikationshistorie.</summary>
public sealed record LedgerHistoryDto(IReadOnlyList<LedgerVerificationDto> Items, int Page, int PageSize, int Total);

/// <summary>Dead-Letter-Eintrag ohne Nutzlast (die Nutzlast bleibt in der Datenbank).</summary>
public sealed record DeadLetterItem(long Id, DateTime CapturedOn, int ServerId, string FailureReason, int AttemptCount, string Status);

/// <summary>Zähler je Status und die jüngsten offenen Einträge.</summary>
public sealed record DeadLetterOverview(int Pending, int Replayed, int Discarded, IReadOnlyList<DeadLetterItem> Items);
