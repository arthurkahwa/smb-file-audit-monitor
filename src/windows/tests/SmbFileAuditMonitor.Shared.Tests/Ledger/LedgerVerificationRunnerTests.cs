using Microsoft.Extensions.Time.Testing;
using Serilog.Events;
using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Ledger;

/// <summary>Orchestrierung der Ledger-Verifikation (Issue #28): Ergebnis, Aufzeichnung, Alarm bei Manipulation.</summary>
public class LedgerVerificationRunnerTests
{
    private readonly FakeDigestStore _digests = new() { Stored = { """{"block_id":1,"hash":"0x01"}""", """{"block_id":2,"hash":"0x02"}""" } };
    private readonly FakeVerifier _verifier = new();
    private readonly FakeVerificationStore _store = new();
    private readonly FakeAlertSink _alerts = new();
    private readonly CapturingSink _log = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    private LedgerVerificationRunner Sut() => new(_digests, _verifier, _store, _alerts, _time, _log.Logger());

    [Fact]
    public async Task Erfolg_zeichntAufUndMeldetBestaetigung()
    {
        var result = await Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(LedgerTriggers.Scheduled, result.TriggerType);
        Assert.Equal(_time.GetUtcNow().UtcDateTime, result.VerifiedOn);
        Assert.Equal(_digests.Location, result.DigestSource);
        Assert.Null(result.FailureDetail);
        Assert.Equal([result], _store.Records);
        Assert.Equal(["verified"], _alerts.Events);
        Assert.Equal(2, _verifier.Calls.Single().Count);
    }

    [Fact]
    public async Task Manipulation_zeichntAufUndLoestKritischenAlarmAus()
    {
        _verifier.Outcome = new LedgerVerifyOutcome(false, "Hash-Abweichung in Block 2");

        var result = await Sut().RunAsync(LedgerTriggers.OnDemand, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal("Hash-Abweichung in Block 2", result.FailureDetail);
        Assert.Equal([result], _store.Records);
        Assert.Equal(["tamper"], _alerts.Events);
        Assert.Contains(_log.Events, e => e.Level == LogEventLevel.Fatal || e.Level == LogEventLevel.Error);
    }

    [Fact]
    public async Task Manipulation_Alarmfehler_verhindertAufzeichnungNicht()
    {
        _verifier.Outcome = new LedgerVerifyOutcome(false, "x");
        _alerts.Failure = new InvalidOperationException("hub weg");

        var result = await Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Single(_store.Records);
    }

    [Fact]
    public async Task OhneDigests_gilt_alsFehlenderVertrauensanker_underzeugtAlarm()
    {
        _digests.Stored.Clear();

        var result = await Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains("Digest", result.FailureDetail, StringComparison.Ordinal);
        Assert.Empty(_verifier.Calls);
        Assert.Equal(["tamper"], _alerts.Events);
    }

    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(InvalidDataException))]
    [InlineData(typeof(UnauthorizedAccessException))]
    public async Task DigestSpeicherNichtLesbar_gilt_alsFehlschlag_mitTypnameOhneAusnahmetext(Type failure)
    {
        _digests.ReadFailure = (Exception)Activator.CreateInstance(failure, "geheimer-pfad-detail")!;

        var result = await Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(failure.Name, result.FailureDetail, StringComparison.Ordinal);
        Assert.DoesNotContain("geheimer-pfad-detail", result.FailureDetail, StringComparison.Ordinal);
        Assert.Equal(["tamper"], _alerts.Events);
        Assert.Empty(_verifier.Calls);
    }

    [Fact]
    public async Task Betriebsfehler_derVerifikation_istKeineManipulation_wirdNichtAufgezeichnet()
    {
        _verifier.Failure = new TimeoutException("sql down");

        await Assert.ThrowsAsync<TimeoutException>(() => Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None));

        Assert.Empty(_store.Records);
        Assert.Empty(_alerts.Events);
    }

    [Fact]
    public async Task Dauer_wirdGemessen()
    {
        _verifier.OnCall = () => _time.Advance(TimeSpan.FromMilliseconds(1234));

        var result = await Sut().RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.Equal(1234, result.DurationMs);
    }

    [Fact]
    public async Task ParallelLaeufe_werdenSerialisiert()
    {
        _verifier.Delay = TimeSpan.FromMilliseconds(50);
        var sut = Sut();

        await Task.WhenAll(sut.RunAsync(LedgerTriggers.Scheduled, CancellationToken.None), sut.RunAsync(LedgerTriggers.OnDemand, CancellationToken.None));

        Assert.Equal(1, _verifier.MaxConcurrent);
        Assert.Equal(2, _store.Records.Count);
    }

    [Fact]
    public async Task UngueltigerTriggerTyp_wirdAbgewiesen() =>
        await Assert.ThrowsAsync<ArgumentException>(() => Sut().RunAsync("Foo", CancellationToken.None));
}
