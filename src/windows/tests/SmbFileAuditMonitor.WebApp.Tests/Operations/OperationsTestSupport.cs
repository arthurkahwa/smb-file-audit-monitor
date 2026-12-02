using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Operations;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Operations;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Operations;

/// <summary>Fake für Betriebsabfragen und Dead-Letter-Aktionen (Speicher statt SQL).</summary>
internal sealed class FakeOperations : IOperationsQuery, IDeadLetterAdmin
{
    private static readonly DateTime T0 = new(2026, 3, 1, 9, 0, 0, DateTimeKind.Utc);

    public List<DeadLetterItem> DeadLetters { get; } =
    [
        new(7, T0, 1, "Timeout", 5, "Pending"),
        new(8, T0.AddMinutes(1), 1, "FK-Verletzung", 1, "Pending"),
        new(9, T0.AddMinutes(2), 2, "Unbekannt", 2, "Replayed"),
    ];

    public List<ReconciliationScanDto> Scans { get; } =
    [
        new(1, 1, 10, "Finance", T0, T0.AddMinutes(5), "Scheduled", 1200, 3, "Completed", null),
        new(2, 1, 11, "Archiv", T0.AddHours(1), null, "Startup", 0, 0, "Failed", "IOException"),
    ];

    public Dictionary<long, DeadLetterOutcome> ReplayOutcomes { get; } = [];

    public Dictionary<long, DeadLetterOutcome> DiscardOutcomes { get; } = [];

    public List<(string Kind, long Id, string Actor, string? Reason)> Calls { get; } = [];

    public (string? Status, int Page, int PageSize)? LastDeadLetterQuery { get; private set; }

    public int? LastShareFilter { get; private set; }

    public Task<DeadLetterPage> GetDeadLettersAsync(string? status, int page, int pageSize, CancellationToken ct)
    {
        LastDeadLetterQuery = (status, page, pageSize);
        var rows = DeadLetters.Where(d => status is null || d.Status == status).OrderByDescending(d => d.Id).ToList();
        int Count(string s) => DeadLetters.Count(d => d.Status == s);
        return Task.FromResult(new DeadLetterPage(
            rows.Skip((page - 1) * pageSize).Take(pageSize).ToList(), page, pageSize, rows.Count,
            Count("Pending"), Count("Replayed"), Count("Discarded")));
    }

    public Task<ReconciliationOverview> GetReconciliationAsync(int? shareId, int page, int pageSize, CancellationToken ct)
    {
        LastShareFilter = shareId;
        var rows = Scans.Where(s => shareId is null || s.ShareId == shareId).ToList();
        IReadOnlyList<ShareCoverageDto> coverage =
        [
            new(10, "Finance", 1, "FS01", T0.AddMinutes(5), T0, "Completed", 3),
            new(11, "Archiv", 1, "FS01", null, T0.AddHours(1), "Failed", 0),
        ];
        return Task.FromResult(new ReconciliationOverview(
            coverage.Where(c => shareId is null || c.ShareId == shareId).ToList(), rows, page, pageSize, rows.Count));
    }

    public Task<DeadLetterOutcome> ReplayAsync(long id, string actor, string? sourceIp, CancellationToken ct)
    {
        Calls.Add(("replay", id, actor, null));
        return Task.FromResult(ReplayOutcomes.GetValueOrDefault(id, DeadLetterOutcome.Replayed));
    }

    public Task<DeadLetterOutcome> DiscardAsync(long id, string actor, string reason, string? sourceIp, CancellationToken ct)
    {
        Calls.Add(("discard", id, actor, reason));
        return Task.FromResult(DiscardOutcomes.GetValueOrDefault(id, DeadLetterOutcome.Discarded));
    }
}

/// <summary>Testinstanz der WebApp mit Fake-Betriebsdaten.</summary>
internal static class OperationsTestApp
{
    public static WebApplicationFactory<Program> Create(FakeOperations ops, bool negotiate = false) =>
        EventsTestApp.Create(new FakeLedger(), new() { ["Auth:Negotiate:Enabled"] = negotiate ? "true" : "false" })
            .WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            {
                s.RemoveAll<IOperationsQuery>();
                s.RemoveAll<IDeadLetterAdmin>();
                s.AddSingleton<IOperationsQuery>(ops);
                s.AddSingleton<IDeadLetterAdmin>(ops);
            }));
}
