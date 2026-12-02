using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Auditing;

/// <summary>Zeitplan, Aufzeichnung und Alarmierung der periodischen SACL-Prüfung (Spec 3b.5).</summary>
public class AuditConfigCheckServiceTests
{
    private sealed class FakeVerifier : ISaclVerifier
    {
        public Dictionary<int, Queue<SaclCheckResult>> Results { get; } = [];
        public HashSet<int> Throwing { get; } = [];
        public List<int> Calls { get; } = [];

        public Task<SaclCheckResult> VerifyAsync(MonitoredShareConfig share, CancellationToken ct)
        {
            lock (Calls)
                Calls.Add(share.ShareId);
            if (Throwing.Contains(share.ShareId))
                throw new InvalidOperationException("GEHEIM");
            var queue = Results.GetValueOrDefault(share.ShareId);
            return Task.FromResult(queue is { Count: > 1 } ? queue.Dequeue() : queue?.Peek() ?? Healthy(share.ShareId));
        }
    }

    private sealed class FakeStore : IAuditConfigCheckStore
    {
        public List<SaclCheckResult> Recorded { get; } = [];
        public bool Fail { get; set; }

        public Task RecordAsync(SaclCheckResult result, CancellationToken ct)
        {
            if (Fail)
                throw new InvalidOperationException("DB weg");
            lock (Recorded)
                Recorded.Add(result);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeSink : IAuditAlertSink
    {
        public List<AuditAlert> Alerts { get; } = [];
        public bool Fail { get; set; }

        public Task RaiseAsync(AuditAlert alert, CancellationToken ct)
        {
            if (Fail)
                throw new InvalidOperationException("SignalR weg");
            lock (Alerts)
                Alerts.Add(alert);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeRepairer : ISaclRepairer
    {
        public List<int> Calls { get; } = [];
        public bool Result { get; set; } = true;

        public Task<bool> TryRepairAsync(MonitoredShareConfig share, CancellationToken ct)
        {
            Calls.Add(share.ShareId);
            return Task.FromResult(Result);
        }
    }

    private static readonly DateTimeOffset Start = new(2026, 1, 1, 10, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(Start);
    private readonly FakeVerifier _verifier = new();
    private readonly FakeStore _store = new();
    private readonly FakeSink _sink = new();

    private static SaclCheckResult Healthy(int id) => new(id, true, true, true, null, "Audit-Policy und SACL sind in Ordnung.");

    private static SaclCheckResult NoSacl(int id) => new(id, true, false, true, null, "SACL fehlt.");

    private static MonitoredShareConfig Share(int id, bool enabled = true) =>
        new(id, $@"\\FS01\S{id}", $@"D:\S{id}", $"S{id}", enabled, false, null, true, null, null, false);

    private AuditConfigCheckService Sut(AuditConfigCheckOptions? options = null, ISaclRepairer? repairer = null, double random = 0) =>
        new(_verifier, _store, _sink, _clock, options ?? new AuditConfigCheckOptions(), repairer, () => random);

    private static async Task WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Zeitüberschreitung beim Warten auf die Prüfung.");
            await Task.Delay(1);
        }
    }

    [Fact]
    public async Task GesundeFreigabe_wirdAufgezeichnet_ohneAlarm()
    {
        var results = await Sut().RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Equal([Healthy(1)], results);
        Assert.Equal([Healthy(1)], _store.Recorded);
        Assert.Empty(_sink.Alerts);
        Assert.False(Sut().IsAuditingNotConfigured(1));
    }

    [Fact]
    public async Task FehlerhafteFreigabe_wirdAufgezeichnet_undLoestHochSchwereAlarmAus()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1)]);
        var sut = Sut();

        await sut.RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Equal([NoSacl(1)], _store.Recorded);
        var alert = Assert.Single(_sink.Alerts);
        Assert.Equal(AuditAlertKind.AuditingNotConfigured, alert.Kind);
        Assert.Equal(AuditAlertSeverity.High, alert.Severity);
        Assert.Equal(1, alert.ShareId);
        Assert.Contains("SACL fehlt", alert.Message, StringComparison.Ordinal);
        Assert.True(sut.IsAuditingNotConfigured(1));
    }

    [Fact]
    public async Task Flag_wirdNachBehebungZurueckgenommen()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1), Healthy(1)]);
        var sut = Sut();

        await sut.RunOnceAsync([Share(1)], CancellationToken.None);
        Assert.True(sut.IsAuditingNotConfigured(1));
        await sut.RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.False(sut.IsAuditingNotConfigured(1));
        Assert.Single(_sink.Alerts);
    }

    [Fact]
    public async Task FileShareDrift_ergibtGleicheAlarmKlasse()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([new SaclCheckResult(1, true, true, true, false, "File Share aus.")]);

        await Sut().RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Equal(AuditAlertKind.AuditingNotConfigured, Assert.Single(_sink.Alerts).Kind);
    }

    [Fact]
    public async Task DeaktivierteFreigabe_wirdUebersprungen()
    {
        await Sut().RunOnceAsync([Share(1, enabled: false), Share(2)], CancellationToken.None);

        Assert.Equal([2], _verifier.Calls);
        Assert.Equal([2], _store.Recorded.Select(r => r.ShareId));
    }

    [Fact]
    public async Task SpeicherFehler_verhindertAlarmNicht_undStoppAndereFreigabenNicht()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1)]);
        _store.Fail = true;

        await Sut().RunOnceAsync([Share(1), Share(2)], CancellationToken.None);

        Assert.Equal([1, 2], _verifier.Calls);
        Assert.Single(_sink.Alerts);
    }

    [Fact]
    public async Task AlarmFehler_stoppAufzeichnungNicht()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1)]);
        _verifier.Results[2] = new Queue<SaclCheckResult>([NoSacl(2)]);
        _sink.Fail = true;

        await Sut().RunOnceAsync([Share(1), Share(2)], CancellationToken.None);

        Assert.Equal([1, 2], _store.Recorded.Select(r => r.ShareId));
    }

    [Fact]
    public async Task AusnahmeDesVerifiers_wirdAlsFehlerErgebnisAufgezeichnet_undAlarmiert()
    {
        _verifier.Throwing.Add(1);
        var sut = Sut();

        await sut.RunOnceAsync([Share(1), Share(2)], CancellationToken.None);

        var failed = _store.Recorded.Single(r => r.ShareId == 1);
        Assert.False(failed.IsHealthy);
        Assert.DoesNotContain("GEHEIM", failed.Detail, StringComparison.Ordinal);
        Assert.Contains(_sink.Alerts, a => a.ShareId == 1);
        Assert.True(sut.IsAuditingNotConfigured(1));
        Assert.Contains(_store.Recorded, r => r.ShareId == 2 && r.IsHealthy);
    }

    [Fact]
    public async Task AutoRepairAus_RepairerWirdNieAufgerufen()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1)]);
        var repairer = new FakeRepairer();

        await Sut(repairer: repairer).RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Empty(repairer.Calls);
        Assert.Single(_sink.Alerts);
    }

    [Fact]
    public async Task AutoRepairAn_repariertPruftErneut_undAlarmiertNurBeiRestfehler()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1), Healthy(1)]);
        var repairer = new FakeRepairer();

        await Sut(new AuditConfigCheckOptions(AutoRepairSacl: true), repairer).RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Equal([1], repairer.Calls);
        Assert.Equal(2, _store.Recorded.Count);
        Assert.False(_store.Recorded[0].IsHealthy);
        Assert.True(_store.Recorded[1].IsHealthy);
        Assert.Empty(_sink.Alerts);
    }

    [Fact]
    public async Task AutoRepairAn_Fehlschlag_alarmiert()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([NoSacl(1)]);
        var repairer = new FakeRepairer { Result = false };

        await Sut(new AuditConfigCheckOptions(AutoRepairSacl: true), repairer).RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Equal([1], repairer.Calls);
        Assert.Single(_sink.Alerts);
    }

    [Fact]
    public async Task AutoRepairAn_reparaturNurBeiFehlendemSacl_nichtBeiPolicyFehler()
    {
        _verifier.Results[1] = new Queue<SaclCheckResult>([new SaclCheckResult(1, false, true, true, null, "Policy aus.")]);
        var repairer = new FakeRepairer();

        await Sut(new AuditConfigCheckOptions(AutoRepairSacl: true), repairer).RunOnceAsync([Share(1)], CancellationToken.None);

        Assert.Empty(repairer.Calls);
    }

    [Fact]
    public void AutoRepairOhneRepairer_wirdAbgelehnt()
    {
        Assert.Throws<ArgumentException>(() => Sut(new AuditConfigCheckOptions(AutoRepairSacl: true)));
    }

    [Fact]
    public void Optionen_StandardwerteUndGrenzen()
    {
        var defaults = new AuditConfigCheckOptions();
        Assert.Equal(60, defaults.SaclCheckIntervalMinutes);
        Assert.False(defaults.AutoRepairSacl);

        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(SaclCheckIntervalMinutes: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(SaclCheckIntervalMinutes: -5));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(SaclCheckIntervalMinutes: 24 * 60 + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(JitterFraction: -0.1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(JitterFraction: 0.51));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditConfigCheckOptions(JitterFraction: double.NaN));
    }

    [Fact]
    public async Task Schleife_pruftBeimStart_unddannJeIntervall()
    {
        using var cts = new CancellationTokenSource();
        var run = Sut(new AuditConfigCheckOptions(SaclCheckIntervalMinutes: 60, JitterFraction: 0))
            .RunAsync(() => [Share(1)], cts.Token);

        await WaitUntil(() => _verifier.Calls.Count == 1);
        _clock.Advance(TimeSpan.FromMinutes(59));
        await Task.Delay(20);
        Assert.Single(_verifier.Calls);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await WaitUntil(() => _verifier.Calls.Count == 2);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    [Fact]
    public async Task Schleife_Jitter_verlaengertDasIntervallHoechstensUmDenBruchteil()
    {
        using var cts = new CancellationTokenSource();
        var run = Sut(new AuditConfigCheckOptions(SaclCheckIntervalMinutes: 60, JitterFraction: 0.5), random: 1.0)
            .RunAsync(() => [Share(1)], cts.Token);

        await WaitUntil(() => _verifier.Calls.Count == 1);
        _clock.Advance(TimeSpan.FromMinutes(89));
        await Task.Delay(20);
        Assert.Single(_verifier.Calls);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await WaitUntil(() => _verifier.Calls.Count == 2);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    [Fact]
    public async Task Schleife_ueberlebtFehlerDerFreigabenquelle()
    {
        using var cts = new CancellationTokenSource();
        var calls = 0;
        var run = Sut(new AuditConfigCheckOptions(JitterFraction: 0)).RunAsync(() =>
        {
            if (Interlocked.Increment(ref calls) == 1)
                throw new InvalidOperationException("Konfiguration kaputt");
            return [Share(1)];
        }, cts.Token);

        await WaitUntil(() => Volatile.Read(ref calls) == 1);
        await Task.Delay(20);
        _clock.Advance(TimeSpan.FromMinutes(60));
        await WaitUntil(() => _verifier.Calls.Count == 1);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    [Fact]
    public async Task Abbruch_beendetDieSchleife()
    {
        using var cts = new CancellationTokenSource();
        var run = Sut().RunAsync(() => [Share(1)], cts.Token);
        await WaitUntil(() => _verifier.Calls.Count == 1);

        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }
}
