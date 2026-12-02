using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

internal sealed class FakeVerificationStore : ILedgerVerificationStore
{
    public List<LedgerVerificationResult> Records { get; } = [];

    public Task RecordAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        Records.Add(result);
        return Task.CompletedTask;
    }

    public Task<LedgerVerificationResult?> GetLatestAsync(CancellationToken ct) =>
        Task.FromResult(Records.Count == 0 ? null : Records[^1]);

    public Task<LedgerHistoryPage> GetHistoryAsync(int page, int pageSize, CancellationToken ct)
    {
        var items = Enumerable.Reverse(Records).Skip((page - 1) * pageSize).Take(pageSize).ToList();
        return Task.FromResult(new LedgerHistoryPage(items, page, pageSize, Records.Count));
    }
}

internal sealed class FakeTrigger : ILedgerVerifyTrigger
{
    public int Calls { get; private set; }

    public bool TryTrigger()
    {
        Calls++;
        return true;
    }

    public Task WaitAsync(CancellationToken ct) => Task.Delay(Timeout.Infinite, ct);
}

internal sealed class FakeDeadLetters : IDeadLetterOverviewQuery
{
    public DeadLetterOverview Overview { get; set; } = new(0, 0, 0, []);

    public Task<DeadLetterOverview> GetAsync(CancellationToken ct) => Task.FromResult(Overview);
}

internal static class LedgerTestApp
{
    public static WebApplicationFactory<Program> Create(
        FakeVerificationStore? store = null,
        FakeTrigger? trigger = null,
        FakeDeadLetters? deadLetters = null,
        bool enabled = true,
        bool negotiate = false) =>
        EventsTestApp.Create(new FakeLedger(), new()
        {
            ["Auth:Negotiate:Enabled"] = negotiate ? "true" : "false",
            ["LedgerSettings:Enabled"] = enabled ? "true" : "false",
            ["LedgerSettings:StartupVerificationDelaySeconds"] = "3600",
            ["LedgerSettings:DigestIntervalMinutes"] = "1440",
        }).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<ILedgerVerificationStore>();
            s.AddSingleton<ILedgerVerificationStore>(store ?? new FakeVerificationStore());
            s.RemoveAll<ILedgerVerifyTrigger>();
            s.AddSingleton<ILedgerVerifyTrigger>(trigger ?? new FakeTrigger());
            s.RemoveAll<IDeadLetterOverviewQuery>();
            s.AddSingleton<IDeadLetterOverviewQuery>(deadLetters ?? new FakeDeadLetters());
            // Keine echten SQL-/Share-Zugriffe der Hintergrunddienste
            s.RemoveAll<ILedgerDigestSource>();
            s.AddSingleton<ILedgerDigestSource>(new StaticDigestSource());
            s.RemoveAll<IDigestStore>();
            s.AddSingleton<IDigestStore>(new MemoryDigestStore());
            s.RemoveAll<ILedgerVerifier>();
            s.AddSingleton<ILedgerVerifier>(new AlwaysOkVerifier());
        }));

    public static LedgerVerificationResult Result(bool ok = true, int minute = 0, string? detail = null) => new(
        ok, new DateTime(2026, 3, 1, 12, minute, 0, DateTimeKind.Utc), LedgerTriggers.Scheduled, @"\\LABWORM\LedgerDigests", detail, 120);
}

internal sealed class StaticDigestSource : ILedgerDigestSource
{
    public Task<string> GenerateAsync(CancellationToken ct) => Task.FromResult("""{"block_id":1,"hash":"0x01"}""");
}

internal sealed class MemoryDigestStore : IDigestStore
{
    public string Location => "memory";

    public Task<string> WriteAsync(DateTime generatedOn, string digestJson, CancellationToken ct) => Task.FromResult("memory");

    public Task<IReadOnlyList<string>> ReadAllAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>(["""{"block_id":1}"""]);
}

internal sealed class AlwaysOkVerifier : ILedgerVerifier
{
    public Task<LedgerVerifyOutcome> VerifyAsync(IReadOnlyList<string> digestJsonObjects, CancellationToken ct) =>
        Task.FromResult(new LedgerVerifyOutcome(true, null));
}
