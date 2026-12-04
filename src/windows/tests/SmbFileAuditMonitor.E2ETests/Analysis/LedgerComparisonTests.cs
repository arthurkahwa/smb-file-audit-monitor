using SmbFileAuditMonitor.LoadTests.Throughput;

namespace SmbFileAuditMonitor.E2ETests.Analysis;

/// <summary>Abgleich erzeugter Dateioperationen mit Ledger-Zeilen: verloren, doppelt, unerwartet, Latenz.</summary>
public class LedgerComparisonTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static ExpectedOp Op(string path, string action, int sec = 0) => new(path, action, T0.AddSeconds(sec));

    private static LedgerRow Row(string path, string action, double ingestSec) =>
        new(@"\\SRV\daten\" + path, action, T0, T0.AddSeconds(ingestSec));

    [Fact]
    public void Vollstaendiger_Lauf_hat_weder_Verlust_noch_Doppelung()
    {
        var result = LedgerComparison.Compare(
            [Op(@"_last\r1\a.txt", "Create"), Op(@"_last\r1\a.txt", "Delete", 4)],
            [Row(@"_last\r1\a.txt", "Create", 2), Row(@"_last\r1\a.txt", "delete", 5)],
            TimeSpan.Zero);

        Assert.Equal(2, result.Expected);
        Assert.Equal(2, result.Found);
        Assert.Equal(0, result.Lost);
        Assert.Equal(0, result.Duplicates);
        Assert.Equal(0, result.Unexpected);
        Assert.Equal([2000d, 1000d], result.LatenciesMs.Order().Reverse());
    }

    [Fact]
    public void Fehlende_Zeile_zaehlt_als_verloren_und_wird_als_Beispiel_genannt()
    {
        var result = LedgerComparison.Compare([Op(@"r\a.txt", "Create"), Op(@"r\b.txt", "Create")], [Row(@"r\a.txt", "Create", 1)], TimeSpan.Zero);

        Assert.Equal(1, result.Lost);
        Assert.Contains(@"Create r\b.txt", result.LostSamples);
    }

    [Fact]
    public void Zweite_Zeile_fuer_dieselbe_Operation_ist_eine_Doppelung()
    {
        var result = LedgerComparison.Compare([Op(@"r\a.txt", "Create")], [Row(@"r\a.txt", "Create", 1), Row(@"r\a.txt", "Create", 2)], TimeSpan.Zero);

        Assert.Equal(0, result.Lost);
        Assert.Equal(1, result.Duplicates);
    }

    [Fact]
    public void Zeilen_ohne_erwartete_Operation_sind_unerwartet()
    {
        var result = LedgerComparison.Compare([Op(@"r\a.txt", "Create")], [Row(@"r\a.txt", "Create", 1), Row(@"r\a.txt", "Rename", 1)], TimeSpan.Zero);

        Assert.Equal(1, result.Unexpected);
    }

    [Fact]
    public void Pfadvergleich_verlangt_ganzen_Pfadbestandteil()
    {
        // "xa.txt" endet zwar auf "a.txt", ist aber eine andere Datei
        var result = LedgerComparison.Compare([Op(@"r\a.txt", "Create")], [new LedgerRow(@"\\SRV\d\rx\a.txt", "Create", T0, T0)], TimeSpan.Zero);

        Assert.Equal(1, result.Lost);
    }

    [Fact]
    public void Uhrversatz_wird_von_der_Latenz_abgezogen()
    {
        // Die SQL-Uhr geht 3 s vor: Ingest 5 s nach der Operation laut SQL-Uhr entspricht 2 s echter Latenz
        var result = LedgerComparison.Compare([Op(@"r\a.txt", "Create")], [Row(@"r\a.txt", "Create", 5)], TimeSpan.FromSeconds(3));

        Assert.Equal(2000d, Assert.Single(result.LatenciesMs));
    }
}
