namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>Auslöser einer Verifikation (Spalte <c>TriggerType</c>).</summary>
public static class LedgerTriggers
{
    /// <summary>Geplanter Lauf des Hintergrunddienstes.</summary>
    public const string Scheduled = "Scheduled";

    /// <summary>Manueller Lauf über <c>POST /api/ledger/verify</c>.</summary>
    public const string OnDemand = "OnDemand";
}

/// <summary>Ergebnis einer Verifikation; <see cref="Succeeded"/> = false bedeutet Manipulation bzw. fehlender Vertrauensanker.</summary>
public sealed record LedgerVerificationResult(
    bool Succeeded,
    DateTime VerifiedOn,
    string TriggerType,
    string? DigestSource,
    string? FailureDetail,
    int DurationMs);

/// <summary>Ergebnis von <c>sys.sp_verify_database_ledger</c> ohne Zeit- und Quellenangaben.</summary>
public sealed record LedgerVerifyOutcome(bool Succeeded, string? FailureDetail);

/// <summary>Erzeugt einen Ledger-Digest (<c>sys.sp_generate_database_ledger_digest</c>) als JSON-Objekt.</summary>
public interface ILedgerDigestSource
{
    /// <summary>Liefert das JSON des aktuellen Digests.</summary>
    Task<string> GenerateAsync(CancellationToken ct);
}

/// <summary>Write-once-Ablage der Digests (WORM-Share).</summary>
public interface IDigestStore
{
    /// <summary>Beschreibung des Speicherorts für <c>DigestSource</c> (Pfad, keine Zugangsdaten).</summary>
    string Location { get; }

    /// <summary>Legt einen neuen Digest ab; überschreibt nie eine vorhandene Datei.</summary>
    Task<string> WriteAsync(DateTime generatedOn, string digestJson, CancellationToken ct);

    /// <summary>Liest alle abgelegten Digests (JSON-Objekte), älteste zuerst.</summary>
    Task<IReadOnlyList<string>> ReadAllAsync(CancellationToken ct);
}

/// <summary>Prüft die Datenbank gegen vertrauenswürdige Digests (<c>sys.sp_verify_database_ledger</c>).</summary>
public interface ILedgerVerifier
{
    /// <summary>Verifiziert gegen die übergebenen Digest-Objekte.</summary>
    Task<LedgerVerifyOutcome> VerifyAsync(IReadOnlyList<string> digestJsonObjects, CancellationToken ct);
}

/// <summary>Persistenz der Prüfergebnisse (<c>dbo.LedgerVerificationRecords</c>).</summary>
public interface ILedgerVerificationStore
{
    /// <summary>Hängt ein Ergebnis an.</summary>
    Task RecordAsync(LedgerVerificationResult result, CancellationToken ct);

    /// <summary>Jüngstes Ergebnis oder <c>null</c>.</summary>
    Task<LedgerVerificationResult?> GetLatestAsync(CancellationToken ct);

    /// <summary>Seitenweise, neueste zuerst; <paramref name="page"/> beginnt bei 1.</summary>
    Task<LedgerHistoryPage> GetHistoryAsync(int page, int pageSize, CancellationToken ct);
}

/// <summary>Eine Seite der Verifikationshistorie.</summary>
public sealed record LedgerHistoryPage(IReadOnlyList<LedgerVerificationResult> Items, int Page, int PageSize, int Total);

/// <summary>Meldet Ergebnisse an die Oberfläche (SignalR) bzw. Betreiber.</summary>
public interface ILedgerAlertSink
{
    /// <summary>KRITISCH: Verifikation fehlgeschlagen.</summary>
    Task TamperDetectedAsync(LedgerVerificationResult result, CancellationToken ct);

    /// <summary>Routinemäßig erfolgreiche Verifikation.</summary>
    Task VerifiedAsync(LedgerVerificationResult result, CancellationToken ct);
}
