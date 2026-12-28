using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Fake für das Anwendungs-Audit-Log: sammelt Einträge im Speicher.</summary>
internal sealed class FakeAuditLog : IAppAuditLog
{
    public List<AppAuditEntry> Entries { get; } = [];

    public bool Fail { get; set; }

    public Task WriteAsync(AppAuditEntry entry, CancellationToken ct)
    {
        if (Fail)
            throw new InvalidOperationException("Audit-Log nicht erreichbar.");
        Entries.Add(entry);
        return Task.CompletedTask;
    }
}

/// <summary>Fake für den Administrationsspeicher der Betroffenen.</summary>
internal sealed class FakeSubjectAdminStore : IDataSubjectAdminStore
{
    public Dictionary<long, SubjectRecord> Subjects { get; } = [];

    public Dictionary<long, ShredOutcome> Blocked { get; } = [];

    public List<long> Eligible { get; } = [];

    public List<DsarEvent> Events { get; } = [];

    public List<long> ShredCalls { get; } = [];

    public int? LastRetentionDays { get; private set; }

    public Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct) =>
        Task.FromResult(Subjects.GetValueOrDefault(subjectId));

    public Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct) =>
        Task.FromResult<IReadOnlyDictionary<long, SubjectRecord>>(
            Subjects.Where(kv => subjectIds.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value));

    public Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<SubjectRecord>>(Subjects.Values.Where(s => s.ErasedOn is null).Take(limit).ToList());

    public Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct)
    {
        ShredCalls.Add(subjectId);
        if (Blocked.TryGetValue(subjectId, out var outcome))
            return Task.FromResult(outcome);
        return Task.FromResult(Subjects.ContainsKey(subjectId) ? ShredOutcome.Shredded : ShredOutcome.NotFound);
    }

    public Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct)
    {
        LastRetentionDays = retentionDays;
        return Task.FromResult<IReadOnlyList<long>>([.. Eligible]);
    }

    public Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<DsarEvent>>([.. Events]);
}
