using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Privacy;

internal sealed class RecordingAuditLog : IAppAuditLog
{
    public List<AppAuditEntry> Entries { get; } = [];

    public Task WriteAsync(AppAuditEntry entry, CancellationToken ct)
    {
        Entries.Add(entry);
        return Task.CompletedTask;
    }
}

internal sealed class StubSubjectStore : IDataSubjectAdminStore
{
    public Dictionary<long, SubjectRecord> Subjects { get; } = new()
    {
        [7] = new SubjectRecord(7, @"LAB\alice", "Alice", "S-1-5-21-77", DateTime.UnixEpoch, DateTime.UnixEpoch, false, null),
        [8] = new SubjectRecord(8, null, null, null, DateTime.UnixEpoch, DateTime.UnixEpoch, false, DateTime.UnixEpoch),
        [42] = new SubjectRecord(42, @"LAB\erika", "Erika Muster", "S-1-5-21-42", DateTime.UnixEpoch, DateTime.UnixEpoch, false, null),
        [43] = new SubjectRecord(43, @"LAB\bob", null, "S-1-5-21-43", DateTime.UnixEpoch, DateTime.UnixEpoch, false, null),
    };

    /// <summary>Anzahl der Batch-Abfragen (Nachweis: ein Lookup je Anfrage, nicht je Zeile).</summary>
    public int GetManyCalls { get; private set; }

    public Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct)
    {
        GetManyCalls++;
        IReadOnlyDictionary<long, SubjectRecord> result = Subjects.Where(kv => subjectIds.Contains(kv.Key))
            .ToDictionary(kv => kv.Key, kv => kv.Value);
        return Task.FromResult(result);
    }

    public Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<SubjectRecord>>(Subjects.Values.Where(s => s.ErasedOn is null).Take(limit).ToList());

    public Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct) => Task.FromResult(Subjects.GetValueOrDefault(subjectId));

    public Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct) => Task.FromResult(ShredOutcome.Shredded);

    public Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<long>>([]);

    public Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<DsarEvent>>([new DsarEvent(1, DateTime.UnixEpoch, "Create", @"\\FS01\a.txt", null, "FS01", "Matched")]);
}

internal static class PrivacyTestApp
{
    public static WebApplicationFactory<Program> Create(RecordingAuditLog audit) =>
        EventsTestApp.Create(new FakeLedger()).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IDataSubjectAdminStore>();
            s.RemoveAll<IAppAuditLog>();
            s.AddSingleton<IDataSubjectAdminStore>(new StubSubjectStore());
            s.AddSingleton<IAppAuditLog>(audit);
        }));
}
