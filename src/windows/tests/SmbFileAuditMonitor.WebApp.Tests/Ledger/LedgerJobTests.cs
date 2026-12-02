using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

/// <summary>Zeitplan der Hintergrunddienste: Digest alle 30 Minuten, Verifikation alle 6 Stunden (Spec 0.6.3 / 1b).</summary>
public sealed class LedgerJobTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    private sealed class CountingSource : ILedgerDigestSource
    {
        public int Calls;
        public bool FailFirst;

        public Task<string> GenerateAsync(CancellationToken ct) =>
            Interlocked.Increment(ref Calls) == 1 && FailFirst ? throw new InvalidOperationException("sql down") : Task.FromResult("""{"block_id":1}""");
    }

    private sealed class CountingStore : IDigestStore
    {
        public int Writes;
        public string Location => "w";

        public Task<string> WriteAsync(DateTime generatedOn, string digestJson, CancellationToken ct)
        {
            Interlocked.Increment(ref Writes);
            return Task.FromResult("x");
        }

        public Task<IReadOnlyList<string>> ReadAllAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>(["{}"]);
    }

    private sealed class Counting : ILedgerVerifier
    {
        public int Calls;

        public Task<LedgerVerifyOutcome> VerifyAsync(IReadOnlyList<string> digestJsonObjects, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(new LedgerVerifyOutcome(true, null));
        }
    }

    private sealed class Trigger : ILedgerVerifyTrigger
    {
        private readonly System.Threading.Channels.Channel<bool> _channel = System.Threading.Channels.Channel.CreateBounded<bool>(1);

        public bool TryTrigger() => _channel.Writer.TryWrite(true);

        public async Task WaitAsync(CancellationToken ct)
        {
            await _channel.Reader.ReadAsync(ct);
        }
    }

    private static LedgerOptions Options(int digestMinutes = 30, int verifyHours = 6, int startupSeconds = 60) =>
        new() { Enabled = true, DigestIntervalMinutes = digestMinutes, VerificationIntervalHours = verifyHours, StartupVerificationDelaySeconds = startupSeconds };

    private static async Task Settle(Func<bool> condition)
    {
        for (var i = 0; i < 400 && !condition(); i++)
            await Task.Delay(5);
        Assert.True(condition(), "Bedingung nicht rechtzeitig erfüllt.");
    }

    // Uhr schrittweise vorstellen, bis die Bedingung erfüllt ist: ein einzelnes Vorstellen geht verloren, wenn der Dienst
    // seinen Timer noch nicht registriert hat (langsame CI-Läufer). Bedingungen daher mit >= formulieren.
    private async Task AdvanceUntil(TimeSpan step, Func<bool> condition)
    {
        for (var i = 0; i < 400 && !condition(); i++)
        {
            _time.Advance(step);
            await Task.Delay(5);
        }

        Assert.True(condition(), "Bedingung nicht rechtzeitig erfüllt.");
    }

    private LedgerDigestService Digest(CountingSource source, CountingStore store, LedgerOptions options) =>
        Digest(source, store, new TestOptionsMonitor<LedgerOptions>(options));

    private LedgerDigestService Digest(CountingSource source, CountingStore store, IOptionsMonitor<LedgerOptions> options) => new(
        new LedgerDigestPublisher(source, store, _time), options, _time, NullLogger<LedgerDigestService>.Instance);

    [Fact]
    public async Task Digest_wirdSofortUndDannJeIntervallErzeugt()
    {
        var store = new CountingStore();
        using var service = Digest(new CountingSource(), store, Options());
        await service.StartAsync(CancellationToken.None);

        await Settle(() => Volatile.Read(ref store.Writes) == 1);
        await AdvanceUntil(TimeSpan.FromMinutes(30), () => Volatile.Read(ref store.Writes) >= 2);

        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Digest_Fehler_beendetDenDienstNicht()
    {
        var store = new CountingStore();
        var source = new CountingSource { FailFirst = true };
        using var service = Digest(source, store, Options());
        await service.StartAsync(CancellationToken.None);

        // Erst den fehlgeschlagenen Lauf abwarten, dann die Uhr schrittweise vorstellen.
        await Settle(() => Volatile.Read(ref source.Calls) >= 1);
        await AdvanceUntil(TimeSpan.FromMinutes(30), () => Volatile.Read(ref store.Writes) >= 1);

        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Digest_ausgeschaltet_laeuftNicht()
    {
        var store = new CountingStore();
        var options = Options();
        options.Enabled = false;
        using var service = Digest(new CountingSource(), store, options);

        await service.StartAsync(CancellationToken.None);
        await Task.Delay(50);
        _time.Advance(TimeSpan.FromHours(2));
        await Task.Delay(50);

        Assert.Equal(0, store.Writes);
        await service.StopAsync(CancellationToken.None);
    }

    private (LedgerVerificationService Service, Counting Verifier, FakeVerificationStore Store, Trigger Trigger, LedgerState State) Verify(LedgerOptions options) =>
        Verify(new TestOptionsMonitor<LedgerOptions>(options));

    private (LedgerVerificationService Service, Counting Verifier, FakeVerificationStore Store, Trigger Trigger, LedgerState State) Verify(TestOptionsMonitor<LedgerOptions> monitor)
    {
        var options = monitor.CurrentValue;
        var verifier = new Counting();
        var store = new FakeVerificationStore();
        var trigger = new Trigger();
        var runner = new LedgerVerificationRunner(new CountingStore(), verifier, store, new NoAlerts(), _time);
        var state = new LedgerState(Microsoft.Extensions.Options.Options.Create(options));
        return (new LedgerVerificationService(runner, trigger, state, monitor, _time, NullLogger<LedgerVerificationService>.Instance), verifier, store, trigger, state);
    }

    private sealed class NoAlerts : ILedgerAlertSink
    {
        public Task TamperDetectedAsync(LedgerVerificationResult result, CancellationToken ct) => Task.CompletedTask;

        public Task VerifiedAsync(LedgerVerificationResult result, CancellationToken ct) => Task.CompletedTask;
    }

    [Fact]
    public async Task Verifikation_laeuftNachStartverzoegerung_dannJeIntervall_alsScheduled()
    {
        var (service, verifier, store, _, state) = Verify(Options());
        using var _ = service;
        await service.StartAsync(CancellationToken.None);

        await Settle(() => state.NextVerificationOn is not null);
        Assert.Equal(_time.GetUtcNow().UtcDateTime.AddSeconds(60), state.NextVerificationOn);
        Assert.Equal(0, verifier.Calls);

        await AdvanceUntil(TimeSpan.FromSeconds(60), () => Volatile.Read(ref verifier.Calls) >= 1);
        // Danach liegt der nächste Lauf rund sechs Stunden voraus (Vorstellen der Uhr kann um einen Schritt überholen).
        await Settle(() => state.NextVerificationOn is { } next && next > _time.GetUtcNow().UtcDateTime.AddHours(5));

        await AdvanceUntil(TimeSpan.FromHours(6), () => Volatile.Read(ref verifier.Calls) >= 2);
        Assert.All(store.Records, r => Assert.Equal(LedgerTriggers.Scheduled, r.TriggerType));
        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Verifikation_aufAnforderung_laeuftSofort_alsOnDemand()
    {
        var (service, verifier, store, trigger, state) = Verify(Options());
        using var _ = service;
        await service.StartAsync(CancellationToken.None);
        await Settle(() => state.NextVerificationOn is not null);

        trigger.TryTrigger();

        await Settle(() => verifier.Calls == 1);
        Assert.Equal(LedgerTriggers.OnDemand, store.Records.Single().TriggerType);
        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Digest_neues_Intervall_wirkt_ohne_Neustart()
    {
        var store = new CountingStore();
        var monitor = new TestOptionsMonitor<LedgerOptions>(Options(digestMinutes: 30));
        using var service = Digest(new CountingSource(), store, monitor);
        await service.StartAsync(CancellationToken.None);
        await Settle(() => Volatile.Read(ref store.Writes) == 1);

        monitor.Set(Options(digestMinutes: 5)); // gespeicherter Wert aus der Einstellungsseite

        // Ohne Übernahme käme der zweite Digest erst nach 30 Minuten
        for (var i = 0; i < 5 && Volatile.Read(ref store.Writes) < 2; i++)
        {
            _time.Advance(TimeSpan.FromMinutes(5));
            await Task.Delay(50);
        }

        Assert.True(Volatile.Read(ref store.Writes) >= 2, "Das neue Intervall wurde nicht übernommen.");
        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Verifikation_neues_Intervall_wirkt_ohne_Neustart()
    {
        var monitor = new TestOptionsMonitor<LedgerOptions>(Options(verifyHours: 6));
        var (service, verifier, _, _, state) = Verify(monitor);
        using var _ = service;
        await service.StartAsync(CancellationToken.None);
        await AdvanceUntil(TimeSpan.FromSeconds(60), () => Volatile.Read(ref verifier.Calls) >= 1);
        await Settle(() => state.NextVerificationOn is { } next && next > _time.GetUtcNow().UtcDateTime.AddHours(5));

        monitor.Set(Options(verifyHours: 1));

        await Settle(() => state.NextVerificationOn is { } next && next <= _time.GetUtcNow().UtcDateTime.AddHours(1));
        for (var i = 0; i < 4 && Volatile.Read(ref verifier.Calls) < 2; i++)
        {
            _time.Advance(TimeSpan.FromMinutes(30));
            await Task.Delay(50);
        }

        Assert.True(Volatile.Read(ref verifier.Calls) >= 2, "Das neue Intervall wurde nicht übernommen.");
        await service.StopAsync(CancellationToken.None);
    }
}
