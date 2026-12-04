namespace SmbFileAuditMonitor.LoadTests.Soak;

/// <summary>Messpunkt einer Zeitreihe.</summary>
public sealed record Sample(DateTimeOffset Time, double Value);

/// <summary>Kennzahlen einer Zeitreihe nach dem Aufwärmen.</summary>
public sealed record GrowthResult(double Baseline, double End, double GrowthPercent, double SlopePerHour, double Max);

/// <summary>
/// Wachstum einer Soak-Zeitreihe: Messpunkte vor Ende der Aufwärmphase zählen nicht; Ausgangs- und Endwert sind Mediane
/// der ersten bzw. letzten fünf Messpunkte (robust gegen einzelne GC-Spitzen), die Steigung eine Ausgleichsgerade.
/// </summary>
public static class GrowthAnalysis
{
    private const int MedianWindow = 5;

    /// <summary>Wertet die Reihe aus; mindestens zwei Messpunkte nach dem Aufwärmen.</summary>
    public static GrowthResult Analyze(IReadOnlyList<Sample> samples, TimeSpan warmUp)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (samples.Count == 0)
        {
            throw new ArgumentException("Keine Messpunkte.", nameof(samples));
        }

        var start = samples[0].Time + warmUp;
        var kept = samples.Where(s => s.Time >= start).OrderBy(s => s.Time).ToList();
        if (kept.Count < 2)
        {
            throw new ArgumentException("Zu wenige Messpunkte nach dem Aufwärmen.", nameof(samples));
        }

        var baseline = Median(kept.Take(MedianWindow).Select(s => s.Value));
        var end = Median(kept.TakeLast(MedianWindow).Select(s => s.Value));
        var growth = baseline == 0 ? 0 : (end - baseline) / baseline * 100;

        // Kleinste Quadrate, x in Stunden ab dem ersten verbliebenen Messpunkt
        double n = kept.Count, sx = 0, sy = 0, sxy = 0, sxx = 0;
        foreach (var s in kept)
        {
            var x = (s.Time - kept[0].Time).TotalHours;
            sx += x;
            sy += s.Value;
            sxy += x * s.Value;
            sxx += x * x;
        }

        var denominator = n * sxx - sx * sx;
        var slope = denominator == 0 ? 0 : (n * sxy - sx * sy) / denominator;
        return new GrowthResult(baseline, end, growth, slope, kept.Max(s => s.Value));
    }

    private static double Median(IEnumerable<double> values)
    {
        var sorted = values.Order().ToArray();
        var mid = sorted.Length / 2;
        return sorted.Length % 2 == 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
    }
}
