using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Meldet Verifikationsergebnisse über den Hub an alle verbundenen Administratoren und Auditoren (Spec Component 5).</summary>
public sealed class SignalRLedgerAlertSink(IHubContext<AuditHub> hub, IOptions<LedgerOptions> options) : ILedgerAlertSink
{
    /// <summary>Hub-Methode für den kritischen Alarm.</summary>
    public const string TamperMethod = "LedgerTamperAlert";

    /// <summary>Hub-Methode für eine erfolgreiche Routineprüfung.</summary>
    public const string VerifiedMethod = "LedgerVerified";

    /// <inheritdoc />
    public Task TamperDetectedAsync(LedgerVerificationResult result, CancellationToken ct) =>
        options.Value.AlertOnVerificationFailure
            ? hub.Clients.All.SendAsync(TamperMethod, LedgerMapping.ToDto(result), ct)
            : Task.CompletedTask;

    /// <inheritdoc />
    public Task VerifiedAsync(LedgerVerificationResult result, CancellationToken ct) =>
        hub.Clients.All.SendAsync(VerifiedMethod, LedgerMapping.ToDto(result), ct);
}

/// <summary>Abbildung der Shared-Ergebnisse auf die REST-/Hub-DTOs.</summary>
internal static class LedgerMapping
{
    public static LedgerVerificationDto ToDto(LedgerVerificationResult r) =>
        new(r.Succeeded, r.VerifiedOn, r.TriggerType, r.DigestSource, r.FailureDetail, r.DurationMs);
}
