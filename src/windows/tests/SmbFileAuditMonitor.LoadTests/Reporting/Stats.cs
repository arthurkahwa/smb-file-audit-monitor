namespace SmbFileAuditMonitor.LoadTests.Reporting;

/// <summary>Perzentile (Nearest-Rank) über Messreihen.</summary>
public static class Stats
{
    /// <summary>Perzentil <paramref name="p"/> (0–100) oder <c>null</c> bei leerer Reihe.</summary>
    public static double? Percentile(IEnumerable<double> values, double p)
    {
        ArgumentNullException.ThrowIfNull(values);
        var sorted = values.Order().ToArray();
        if (sorted.Length == 0)
        {
            return null;
        }

        var rank = (int)Math.Ceiling(p / 100 * sorted.Length);
        return sorted[Math.Clamp(rank - 1, 0, sorted.Length - 1)];
    }
}
