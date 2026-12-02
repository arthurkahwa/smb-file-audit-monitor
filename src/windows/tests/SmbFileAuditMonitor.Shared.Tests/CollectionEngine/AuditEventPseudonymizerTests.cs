using System.Text.Json;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tests für die Überführung korrelierter Ereignisse in identitätsfreie Datensätze (Spec 3b.1, 3b.9, 10.9).
/// </summary>
public class AuditEventPseudonymizerTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly EventOrigin Origin = new("FS01", MonitoredServerId: 3, MonitoredShareId: 7);

    private readonly FakeResolver _resolver = new();
    private readonly AuditEventPseudonymizer _sut;

    public AuditEventPseudonymizerTests()
    {
        _sut = new AuditEventPseudonymizer(_resolver, new EventDeduplicator(Key, 750));
    }

    private static CorrelatedEvent Event(
        SubjectIdentity? subject = null,
        AttributionState state = AttributionState.Matched,
        IReadOnlyList<SubjectIdentity>? candidates = null,
        string path = @"D:\Shares\Finance\Report.xlsx") =>
        new(path.ToLowerInvariant(), path, FileAction.Rename, T0, @"D:\Shares\Finance\Alt.xlsx", subject, state, 0.9,
            candidates ?? []);

    [Fact]
    public async Task Create_UebernimmtFelderUndPseudonym()
    {
        var e = Event(Alice);

        var p = await _sut.CreateAsync(e, Origin, CancellationToken.None);

        Assert.Equal(FakeResolver.KeyOf(Alice), p.SubjectKey);
        Assert.Equal(new EventDeduplicator(Key, 750).ComputeKey("FS01", e), p.EventKey);
        Assert.Equal("FS01", p.MachineName);
        Assert.Equal(3, p.MonitoredServerId);
        Assert.Equal(7, p.MonitoredShareId);
        Assert.Equal(@"D:\Shares\Finance\Report.xlsx", p.FilePath);
        Assert.Equal(@"D:\Shares\Finance\Alt.xlsx", p.OldFilePath);
        Assert.False(p.PathTruncated);
        Assert.Equal("Rename", p.Action);
        Assert.Equal(T0, p.Timestamp);
        Assert.Equal("Matched", p.AttributionState);
        Assert.Equal(0.9, p.CorrelationConfidence);
        Assert.Null(p.CorrelationAmbiguity);
    }

    [Fact]
    public async Task Create_OhneSubjekt_UnknownPseudonym()
    {
        var p = await _sut.CreateAsync(Event(null, AttributionState.NoSubject), Origin, CancellationToken.None);

        Assert.Equal(SubjectPseudonymizer.UnknownSubjectKey, p.SubjectKey);
    }

    [Fact]
    public async Task Create_Mehrdeutig_KandidatenAlsPseudonyme()
    {
        var p = await _sut.CreateAsync(Event(Alice, AttributionState.Ambiguous, [Alice, Bob]), Origin, CancellationToken.None);

        Assert.Equal("""["key-1001","key-1002"]""", p.CorrelationAmbiguity);
    }

    [Fact]
    public async Task Create_UeberlangerPfad_WirdMitFlagGekuerzt_SchluesselBleibtEindeutig()
    {
        var prefix = @"D:\Shares\" + new string('x', 1200);
        var p1 = await _sut.CreateAsync(Event(Alice, path: prefix + @"\a.txt"), Origin, CancellationToken.None);
        var p2 = await _sut.CreateAsync(Event(Alice, path: prefix + @"\b.txt"), Origin, CancellationToken.None);

        Assert.Equal(AuditEventPseudonymizer.MaxPathLength, p1.FilePath.Length);
        Assert.True(p1.PathTruncated);
        Assert.NotEqual(p1.EventKey, p2.EventKey);
    }

    [Fact]
    public async Task Create_SerialisierterDatensatzEnthaeltKeineKlaridentitaet()
    {
        var p = await _sut.CreateAsync(Event(Alice, AttributionState.Ambiguous, [Alice, Bob]), Origin, CancellationToken.None);

        var json = JsonSerializer.Serialize(p);
        Assert.DoesNotContain("alice", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bob", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", json, StringComparison.Ordinal);
    }

    private sealed class FakeResolver : ISubjectPseudonymizer
    {
        public static string KeyOf(SubjectIdentity s) => "key-" + s.Sid[(s.Sid.LastIndexOf('-') + 1)..];

        public Task<string> PseudonymizeAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct) =>
            Task.FromResult(subject is null ? SubjectPseudonymizer.UnknownSubjectKey : KeyOf(subject));
    }
}
