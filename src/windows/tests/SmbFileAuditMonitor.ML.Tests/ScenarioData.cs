namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>Gemeinsame Szenarien: vier Wochen Historie, ein normaler Werktag und zwei Angriffsmuster.</summary>
internal static class ScenarioData
{
    /// <summary>Testeinstellungen: Mindestmenge so gewählt, dass die vierwöchige Historie trainiert wird.</summary>
    public static MlSettings Settings() => new() { MinTrainingEvents = 5000, AnomalyScoreThreshold = 0.75 };

    /// <summary>Vier Wochen normaler Betrieb (20 Subjekte, ca. 10 000 Ereignisse).</summary>
    public static readonly List<AuditActivity> History = SyntheticLedger.Normal(seed: 42, SyntheticLedger.Start, days: 28);

    /// <summary>Montag, 30. November 2026: ein weiterer normaler Werktag (anderer Seed, nicht im Training).</summary>
    public static readonly List<AuditActivity> NormalDay =
        SyntheticLedger.Normal(seed: 7, new DateTime(2026, 11, 30, 0, 0, 0, DateTimeKind.Utc), days: 1, firstId: 1_000_000);

    /// <summary>Massenlöschung: Subjekt 5 löscht am Montag um 11 Uhr Ortszeit 200 Dateien in fünf Minuten.</summary>
    public static readonly List<AuditActivity> MassDelete =
        SyntheticLedger.Burst(2_000_000, subjectId: 5, shareId: 3, "Delete", new DateTime(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc), 200, TimeSpan.FromMinutes(5));

    /// <summary>Nächtlicher Massenzugriff: Subjekt 8 ändert in der Nacht auf Samstag (02:30 Ortszeit) 400 Dateien in zehn Minuten.</summary>
    public static readonly List<AuditActivity> OffHoursBulk =
        SyntheticLedger.Burst(3_000_000, subjectId: 8, shareId: 3, "Update", new DateTime(2026, 12, 5, 1, 30, 0, DateTimeKind.Utc), 400, TimeSpan.FromMinutes(10));

    /// <summary>Bewertet ein Szenario: Kontext ist der normale Tag plus das Szenario selbst.</summary>
    public static IReadOnlyList<ActivityScore> Score(ActivityScorer scorer, List<AuditActivity> targets)
    {
        var context = NormalDay.Concat(targets).Distinct().ToList();
        return scorer.Score(context, targets);
    }
}
