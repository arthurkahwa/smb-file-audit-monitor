using Serilog;
using Serilog.Core;
using Serilog.Events;
using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Ledger;

internal sealed class FakeDigestStore : IDigestStore
{
    public string Location { get; set; } = @"\\LABWORM\LedgerDigests";
    public List<(DateTime On, string Json)> Written { get; } = [];
    public List<string> Stored { get; } = [];
    public Exception? ReadFailure { get; set; }

    public Task<string> WriteAsync(DateTime generatedOn, string digestJson, CancellationToken ct)
    {
        Written.Add((generatedOn, digestJson));
        Stored.Add(digestJson);
        return Task.FromResult($"digest-{Written.Count}.json");
    }

    public Task<IReadOnlyList<string>> ReadAllAsync(CancellationToken ct) =>
        ReadFailure is null ? Task.FromResult<IReadOnlyList<string>>(Stored.ToList()) : Task.FromException<IReadOnlyList<string>>(ReadFailure);
}

internal sealed class FakeDigestSource(string json = """{"block_id":3,"hash":"0xAB"}""") : ILedgerDigestSource
{
    public Exception? Failure { get; set; }

    public Task<string> GenerateAsync(CancellationToken ct) => Failure is null ? Task.FromResult(json) : Task.FromException<string>(Failure);
}

internal sealed class FakeVerifier : ILedgerVerifier
{
    public LedgerVerifyOutcome Outcome { get; set; } = new(true, null);
    public Exception? Failure { get; set; }
    public List<IReadOnlyList<string>> Calls { get; } = [];
    public TimeSpan Delay { get; set; }
    public int Concurrent;
    public int MaxConcurrent;
    public Action? OnCall { get; set; }

    public async Task<LedgerVerifyOutcome> VerifyAsync(IReadOnlyList<string> digestJsonObjects, CancellationToken ct)
    {
        Calls.Add(digestJsonObjects);
        OnCall?.Invoke();
        var now = Interlocked.Increment(ref Concurrent);
        MaxConcurrent = Math.Max(MaxConcurrent, now);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, ct);
        }

        Interlocked.Decrement(ref Concurrent);
        return Failure is null ? Outcome : throw Failure;
    }
}

internal sealed class FakeVerificationStore : ILedgerVerificationStore
{
    public List<LedgerVerificationResult> Records { get; } = [];
    public Exception? Failure { get; set; }

    public Task RecordAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        if (Failure is not null)
        {
            return Task.FromException(Failure);
        }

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

internal sealed class FakeAlertSink : ILedgerAlertSink
{
    public List<string> Events { get; } = [];
    public List<LedgerVerificationResult> Tamper { get; } = [];
    public Exception? Failure { get; set; }

    public Task TamperDetectedAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        Events.Add("tamper");
        Tamper.Add(result);
        return Failure is null ? Task.CompletedTask : Task.FromException(Failure);
    }

    public Task VerifiedAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        Events.Add("verified");
        return Task.CompletedTask;
    }
}

/// <summary>Sammelt Serilog-Ereignisse im Speicher.</summary>
internal sealed class CapturingSink : ILogEventSink
{
    public List<LogEvent> Events { get; } = [];

    public void Emit(LogEvent logEvent)
    {
        // Mehrere Schleifen des Hosts loggen nebenläufig
        lock (Events)
            Events.Add(logEvent);
    }

    public ILogger Logger() => new LoggerConfiguration().MinimumLevel.Verbose().WriteTo.Sink(this).CreateLogger();
}
