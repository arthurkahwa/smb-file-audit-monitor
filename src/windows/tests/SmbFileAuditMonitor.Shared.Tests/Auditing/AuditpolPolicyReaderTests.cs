using SmbFileAuditMonitor.Shared.Auditing;

namespace SmbFileAuditMonitor.Shared.Tests.Auditing;

/// <summary>Zusammenspiel von Prozessausführung (Fake) und Parser; jeder Fehler ergibt ein Fehlerergebnis.</summary>
public class AuditpolPolicyReaderTests
{
    private const string Ok =
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n" +
        "TESTHOST,System,File System,{0CCE921D-69AE-11D9-BED3-505054503030},Success,\r\n";

    private sealed class FakeRunner(Func<AuditSubcategory, AuditpolRunResult> run) : IAuditpolRunner
    {
        public List<AuditSubcategory> Calls { get; } = [];

        public Task<AuditpolRunResult> RunAsync(AuditSubcategory subcategory, CancellationToken ct)
        {
            Calls.Add(subcategory);
            return Task.FromResult(run(subcategory));
        }
    }

    [Fact]
    public async Task ExitCode0_undGueltigeAusgabe_ergibtEinstellung()
    {
        var runner = new FakeRunner(_ => new AuditpolRunResult(0, Ok, false));

        var reading = await new AuditpolPolicyReader(runner).ReadAsync(AuditSubcategory.FileSystem, CancellationToken.None);

        Assert.True(reading.SuccessAudited);
        Assert.Equal([AuditSubcategory.FileSystem], runner.Calls);
    }

    [Fact]
    public async Task ExitCodeUngleich0_scheitert_auchBeiGueltigerAusgabe()
    {
        var runner = new FakeRunner(_ => new AuditpolRunResult(1, Ok, false));

        var reading = await new AuditpolPolicyReader(runner).ReadAsync(AuditSubcategory.FileSystem, CancellationToken.None);

        Assert.False(reading.SuccessAudited);
        Assert.NotNull(reading.Error);
    }

    [Fact]
    public async Task AbgeschnittenerAusgabe_scheitert()
    {
        var runner = new FakeRunner(_ => new AuditpolRunResult(0, Ok, true));

        var reading = await new AuditpolPolicyReader(runner).ReadAsync(AuditSubcategory.FileSystem, CancellationToken.None);

        Assert.False(reading.SuccessAudited);
    }

    [Fact]
    public async Task AusnahmeDesRunners_wirdZumFehlerergebnis_ohneAusnahmetext()
    {
        var runner = new FakeRunner(_ => throw new InvalidOperationException("GEHEIM-PFAD"));

        var reading = await new AuditpolPolicyReader(runner).ReadAsync(AuditSubcategory.FileSystem, CancellationToken.None);

        Assert.False(reading.SuccessAudited);
        Assert.DoesNotContain("GEHEIM", reading.Error, StringComparison.Ordinal);
        Assert.Contains(nameof(InvalidOperationException), reading.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Abbruch_wirdWeitergereicht()
    {
        var runner = new FakeRunner(_ => throw new OperationCanceledException());

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            new AuditpolPolicyReader(runner).ReadAsync(AuditSubcategory.FileSystem, CancellationToken.None));
    }
}
