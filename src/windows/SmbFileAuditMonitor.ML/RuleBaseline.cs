namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Regelbasierte Basislinie (Kaltstart und Untergrenze auch mit Modell). Schwellwerte siehe <c>docs/ml-guide.md</c>:
/// <list type="bullet">
/// <item>Massenlöschung: Score 0,95 × min(1, Löschungen im Fenster / <see cref="MlSettings.MassDeleteThreshold"/>).</item>
/// <item>Massenaktivität: Ereignisse im Fenster / <see cref="MlSettings.BulkActivityThreshold"/>, Gewicht 0,6 in der Geschäftszeit;
///   außerhalb gilt ein Drittel des Schwellwerts und Gewicht 0,95.</item>
/// <item>Kontext (nie allein verdächtig, max. 0,6): außerhalb der Geschäftszeit 0,25, destruktive Aktion 0,15, sensibles Ziel 0,2.</item>
/// </list>
/// </summary>
internal static class RuleBaseline
{
    /// <summary>Anteil des Massenaktivitäts-Schwellwerts außerhalb der Geschäftszeit.</summary>
    public const double OffHoursBulkFactor = 1.0 / 3.0;

    public static double Score(ActivityContext c, MlSettings settings)
    {
        var deleteBurst = Math.Min(1.0, c.DeleteWindowCount / (double)Math.Max(1, settings.MassDeleteThreshold));
        var bulkThreshold = Math.Max(1.0, settings.BulkActivityThreshold * (c.OffHours ? OffHoursBulkFactor : 1.0));
        var volume = Math.Min(1.0, c.WindowCount / bulkThreshold);
        var burst = Math.Max(0.95 * deleteBurst, volume * (c.OffHours ? 0.95 : 0.6));
        var context = (c.OffHours ? 0.25 : 0) + (c.Destructive ? 0.15 : 0) + (c.Sensitive ? 0.2 : 0);
        return Math.Clamp(Math.Max(burst, context), 0.0, 1.0);
    }
}
