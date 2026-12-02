using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Retention-Job: 3 Jahre, Legal Hold, offene Anträge, Crypto-Shred (Issue #29).</summary>
public class RetentionJobTests
{
    private readonly FakeSubjectAdminStore _store = new();
    private readonly FakeAuditLog _audit = new();

    private RetentionJob Sut(int days = 1095) => new(_store, _audit, days);

    [Fact]
    public async Task Standardfrist_ist_drei_Jahre()
    {
        await new RetentionJob(_store, _audit).RunAsync(CancellationToken.None);

        Assert.Equal(1095, _store.LastRetentionDays);
    }

    [Fact]
    public async Task Berechtigte_werden_geschreddert_und_je_Subjekt_protokolliert()
    {
        foreach (var id in new long[] { 3, 4 })
        {
            _store.Subjects[id] = new SubjectRecord(id, @"LAB\x", "X", "S-1", DateTime.UnixEpoch, DateTime.UnixEpoch, false, null);
            _store.Eligible.Add(id);
        }

        var result = await Sut().RunAsync(CancellationToken.None);

        Assert.Equal(new RetentionResult(2, 2, 0), result);
        Assert.Equal([3L, 4L], _store.ShredCalls);
        Assert.Equal(2, _audit.Entries.Count(e => e.Action == "ErasureExecuted" && e.Result == "Success"));
        Assert.All(_audit.Entries, e => Assert.Equal("system", e.ActorName));
        Assert.All(_audit.Entries, e => Assert.DoesNotContain("LAB", e.Detail ?? "", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(ShredOutcome.LegalHold)]
    [InlineData(ShredOutcome.OpenRequest)]
    [InlineData(ShredOutcome.AlreadyErased)]
    public async Task Gesperrte_werden_nicht_geschreddert_und_protokolliert(ShredOutcome outcome)
    {
        _store.Subjects[5] = new SubjectRecord(5, "u", null, null, DateTime.UnixEpoch, DateTime.UnixEpoch, false, null);
        _store.Eligible.Add(5);
        _store.Blocked[5] = outcome;

        var result = await Sut().RunAsync(CancellationToken.None);

        Assert.Equal(new RetentionResult(1, 0, 1), result);
        var entry = Assert.Single(_audit.Entries);
        Assert.Equal("ErasureBlocked", entry.Action);
        Assert.Contains(outcome.ToString(), entry.Detail);
    }

    [Fact]
    public async Task Fehler_bei_einem_Subjekt_stoppt_die_uebrigen_nicht_nicht()
    {
        _store.Eligible.AddRange([1L, 2L]);
        _store.Subjects[2] = new SubjectRecord(2, "u", null, null, DateTime.UnixEpoch, DateTime.UnixEpoch, false, null);

        var result = await Sut().RunAsync(CancellationToken.None);

        Assert.Equal(1, result.Shredded);
        Assert.Equal(1, result.Blocked);
    }

    [Fact]
    public void Nicht_positive_Frist_wird_abgelehnt() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new RetentionJob(_store, _audit, 0));
}
