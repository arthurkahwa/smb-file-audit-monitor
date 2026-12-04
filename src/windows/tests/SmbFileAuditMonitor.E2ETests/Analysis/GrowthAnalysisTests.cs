using SmbFileAuditMonitor.LoadTests.Soak;

namespace SmbFileAuditMonitor.E2ETests.Analysis;

/// <summary>Wachstumsanalyse der Soak-Zeitreihen (Speicher, Handles, Spool-Tiefe).</summary>
public class GrowthAnalysisTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static List<Sample> Series(params double[] values) =>
        values.Select((v, i) => new Sample(T0.AddMinutes(10 * i), v)).ToList();

    [Fact]
    public void Konstante_Reihe_hat_kein_Wachstum()
    {
        var r = GrowthAnalysis.Analyze(Series(100, 100, 100, 100, 100, 100), TimeSpan.Zero);

        Assert.Equal(100, r.Baseline);
        Assert.Equal(0, r.GrowthPercent);
        Assert.Equal(0, r.SlopePerHour, 6);
    }

    [Fact]
    public void Lineares_Wachstum_liefert_Steigung_je_Stunde()
    {
        // +10 je 10 Minuten = +60 je Stunde
        var r = GrowthAnalysis.Analyze(Series(100, 110, 120, 130, 140, 150, 160), TimeSpan.Zero);

        Assert.Equal(60, r.SlopePerHour, 6);
        Assert.Equal(160, r.Max);
    }

    [Fact]
    public void Aufwaermphase_wird_ignoriert_und_Median_glaettet_Ausreisser()
    {
        // Erste 20 Minuten (Aufwärmen) zählen nicht; ein einzelner Ausreißer verschiebt den Median nicht
        var r = GrowthAnalysis.Analyze(Series(10, 50, 200, 200, 900, 200, 200, 200, 200, 200, 200), TimeSpan.FromMinutes(20));

        Assert.Equal(200, r.Baseline);
        Assert.Equal(200, r.End);
        Assert.Equal(0, r.GrowthPercent);
        Assert.Equal(900, r.Max);
    }

    [Fact]
    public void Zu_wenige_Messpunkte_nach_dem_Aufwaermen_sind_ein_Fehler()
    {
        Assert.Throws<ArgumentException>(() => GrowthAnalysis.Analyze(Series(1, 2, 3), TimeSpan.FromMinutes(15)));
    }
}
