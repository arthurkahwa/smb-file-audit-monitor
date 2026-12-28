using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Auflösung SubjectId → Identität nur für SecurityAuditors und immer protokolliert (Issue #29).</summary>
public class SubjectIdentityResolverTests
{
    private readonly FakeSubjectAdminStore _store = new();
    private readonly FakeAuditLog _audit = new();
    private readonly SubjectIdentityResolver _sut;

    public SubjectIdentityResolverTests()
    {
        _sut = new SubjectIdentityResolver(_store, _audit);
        _store.Subjects[7] = new SubjectRecord(7, @"LAB\alice", "Alice", "S-1-5-21-1", DateTime.UnixEpoch, DateTime.UnixEpoch, false, null);
        _store.Subjects[8] = new SubjectRecord(8, null, null, null, DateTime.UnixEpoch, DateTime.UnixEpoch, false, DateTime.UnixEpoch);
    }

    [Fact]
    public async Task Ohne_Rolle_wird_abgewiesen_und_protokolliert_ohne_Identitaet()
    {
        var result = await _sut.ResolveAsync(@"LAB\mallory", isSecurityAuditor: false, 7, "10.0.0.5", CancellationToken.None);

        Assert.Equal(ResolutionStatus.Denied, result.Status);
        Assert.Null(result.Identity);
        var entry = Assert.Single(_audit.Entries);
        Assert.Equal("IdentityResolutionDenied", entry.Action);
        Assert.Equal("Denied", entry.Result);
        Assert.Equal(@"LAB\mallory", entry.ActorName);
        Assert.Equal("7", entry.ResourceId);
        Assert.Equal("10.0.0.5", entry.SourceIpAddress);
        Assert.DoesNotContain("alice", entry.Detail ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Ohne_Rolle_wird_der_Speicher_nicht_gelesen()
    {
        var store = new CountingStore(_store);
        var sut = new SubjectIdentityResolver(store, _audit);

        await sut.ResolveAsync("x", false, 7, null, CancellationToken.None);

        Assert.Equal(0, store.GetCalls);
    }

    [Fact]
    public async Task Mit_Rolle_wird_aufgeloest_und_protokolliert_ohne_Klarnamen()
    {
        var result = await _sut.ResolveAsync(@"LAB\olaf", true, 7, null, CancellationToken.None);

        Assert.Equal(ResolutionStatus.Resolved, result.Status);
        Assert.Equal(@"LAB\alice", result.Identity!.UserName);
        var entry = Assert.Single(_audit.Entries);
        Assert.Equal("IdentityResolved", entry.Action);
        Assert.Equal("Success", entry.Result);
        Assert.DoesNotContain("alice", entry.Detail ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5", entry.Detail ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task Geschreddertes_Subjekt_liefert_Erased_ohne_Identitaet()
    {
        var result = await _sut.ResolveAsync("olaf", true, 8, null, CancellationToken.None);

        Assert.Equal(ResolutionStatus.Erased, result.Status);
        Assert.Null(result.Identity);
        Assert.Equal("IdentityResolved", Assert.Single(_audit.Entries).Action);
    }

    [Fact]
    public async Task Unbekannte_Id_liefert_NotFound_und_Protokoll()
    {
        var result = await _sut.ResolveAsync("olaf", true, 99, null, CancellationToken.None);

        Assert.Equal(ResolutionStatus.NotFound, result.Status);
        Assert.Equal("Failure", Assert.Single(_audit.Entries).Result);
    }

    [Fact]
    public async Task Faellt_das_Protokoll_aus_wird_keine_Identitaet_herausgegeben()
    {
        _audit.Fail = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _sut.ResolveAsync("olaf", true, 7, null, CancellationToken.None));
    }

    private sealed class CountingStore(IDataSubjectAdminStore inner) : IDataSubjectAdminStore
    {
        public int GetCalls { get; private set; }

        public Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct)
        {
            GetCalls++;
            return inner.GetAsync(subjectId, ct);
        }

        public Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct) =>
            inner.GetManyAsync(subjectIds, ct);

        public Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct) => inner.ListActiveAsync(limit, ct);

        public Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct) => inner.ShredAsync(subjectId, ct);

        public Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct) =>
            inner.ListShredEligibleAsync(retentionDays, ct);

        public Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct) =>
            inner.ReadEventsAsync(subjectId, ct);
    }
}
