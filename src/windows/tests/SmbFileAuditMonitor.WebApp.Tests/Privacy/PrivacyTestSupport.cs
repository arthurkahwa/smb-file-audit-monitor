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
    };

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
