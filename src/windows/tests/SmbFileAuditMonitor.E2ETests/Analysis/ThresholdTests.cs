using SmbFileAuditMonitor.LoadTests.Reporting;

namespace SmbFileAuditMonitor.E2ETests.Analysis;

/// <summary>Bewertung der Messwerte gegen die dokumentierten Schwellwerte (docs/testing-guide.md).</summary>
public class ThresholdTests
{
    [Fact]
    public void Ohne_Messwerte_gibt_es_keine_Pruefung()
    {
        Assert.Empty(Thresholds.Default.Evaluate(new Measurements()));
    }

    [Fact]
    public void Api_innerhalb_der_Grenzen_besteht()
    {
        var checks = Thresholds.Default.Evaluate(new Measurements { ApiP95Ms = 120, ApiP99Ms = 400, ApiRequests = 10_000, ApiFailures = 5 });

        Assert.All(checks, c => Assert.True(c.Passed, c.Name));
        Assert.Contains(checks, c => c.Name == "API Fehlerquote");
    }

    [Fact]
    public void Fehlerquote_ueber_Grenze_faellt_durch()
    {
        var checks = Thresholds.Default.Evaluate(new Measurements { ApiP95Ms = 120, ApiP99Ms = 400, ApiRequests = 1000, ApiFailures = 2 });

        Assert.False(checks.Single(c => c.Name == "API Fehlerquote").Passed);
    }

    [Fact]
    public void Ein_verlorenes_oder_doppeltes_Ereignis_faellt_immer_durch()
    {
        var checks = Thresholds.Default.Evaluate(new Measurements { IngestExpected = 720_000, IngestLost = 1, IngestDuplicates = 1, IngestP95Ms = 2000, IngestP99Ms = 3000 });

        Assert.False(checks.Single(c => c.Name == "Ledger verlorene Ereignisse").Passed);
        Assert.False(checks.Single(c => c.Name == "Ledger doppelte Ereignisse").Passed);
        Assert.True(checks.Single(c => c.Name == "Ledger-Latenz p95").Passed);
    }

    [Fact]
    public void Speicherwachstum_und_Spool_werden_je_Prozess_bewertet()
    {
        var m = new Measurements { SpoolMax = 40, SpoolEnd = 0 };
        m.Processes["watcher"] = new ProcessGrowth(MemoryGrowthPercent: 35, HandleGrowthPercent: 2);

        var checks = Thresholds.Default.Evaluate(m);

        Assert.False(checks.Single(c => c.Name == "watcher Speicherwachstum").Passed);
        Assert.True(checks.Single(c => c.Name == "watcher Handle-Wachstum").Passed);
        Assert.True(checks.Single(c => c.Name == "Spool-Tiefe max").Passed);
        Assert.True(checks.Single(c => c.Name == "Spool-Tiefe am Ende").Passed);
    }

    [Fact]
    public void Erreichte_Rate_unter_95_Prozent_des_Ziels_faellt_durch()
    {
        var checks = Thresholds.Default.Evaluate(new Measurements { TargetRate = 100, AchievedRate = 90 });

        Assert.False(checks.Single(c => c.Name == "Erzeugte Rate").Passed);
    }
}
