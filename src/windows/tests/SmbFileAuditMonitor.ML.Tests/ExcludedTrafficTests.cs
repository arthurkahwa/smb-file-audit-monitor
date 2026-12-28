namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>
/// Issue #83: Test- und Generatorverkehr (Smoke-/Lasttestordner) darf weder alle Ereignisse „Kritisch“ färben
/// noch das Training dominieren. Ausnahme per <see cref="MlSettings.ExcludedPathSegments"/>, nicht per festem Pfad.
/// </summary>
public sealed class ExcludedTrafficTests
{
    private const long GeneratorSubject = 6;

    private static MlSettings Settings(params string[] excluded) =>
        new() { MinTrainingEvents = 5000, AnomalyScoreThreshold = 0.75, ExcludedPathSegments = [.. excluded] };

    /// <summary>Gleichförmige Serie des Generators: Create/Update/Delete im Wechsel, alle unter <c>_lasttest</c>.</summary>
    private static List<AuditActivity> GeneratorBurst(long firstId, DateTime start, int count, TimeSpan duration, string folder = "_lasttest") =>
        [.. Enumerable.Range(0, count).Select(i => new AuditActivity(
            firstId + i, GeneratorSubject, 1, (i % 3) switch { 0 => "Create", 1 => "Update", _ => "Delete" },
            $@"C:\Shares\folderwatcher\{folder}\20261204-005615\b{i}", start + duration / count * i))];

    [Fact]
    public void Ausgenommener_Generatorverkehr_wird_nicht_als_kritisch_bewertet()
    {
        var burst = GeneratorBurst(10_000_000, new DateTime(2026, 12, 4, 2, 0, 0, DateTimeKind.Utc), 6000, TimeSpan.FromMinutes(9));
        var scores = new ActivityScorer(Settings("_lasttest"), null).Score(burst, burst);

        Assert.Equal(burst.Count, scores.Count);
        Assert.All(scores, s =>
        {
            Assert.Equal(RiskLevels.Low, s.RiskLevel);
            Assert.False(s.IsSuspicious);
            Assert.Equal(0.0, s.AnomalyScore);
        });
    }

    [Fact]
    public void Ohne_Ausnahme_bleibt_die_Serie_kritisch()
    {
        var burst = GeneratorBurst(10_000_000, new DateTime(2026, 12, 4, 2, 0, 0, DateTimeKind.Utc), 6000, TimeSpan.FromMinutes(9));
        var scores = new ActivityScorer(Settings(), null).Score(burst, burst);

        Assert.Contains(scores, s => s.RiskLevel == RiskLevels.Critical);
    }

    [Fact]
    public void Normale_Arbeit_desselben_Subjekts_wird_vom_Generatorverkehr_nicht_aufgeblaeht()
    {
        var start = new DateTime(2026, 12, 4, 10, 0, 0, DateTimeKind.Utc);
        var burst = GeneratorBurst(10_000_000, start, 6000, TimeSpan.FromMinutes(9));
        var normal = Enumerable.Range(0, 5).Select(i => new AuditActivity(
            20_000_000 + i, GeneratorSubject, 1, "Update", $@"\\fs01\projekte\p6\plan{i}.dwg", start.AddMinutes(2 * i))).ToList();

        var scores = new ActivityScorer(Settings("_lasttest"), null).Score([.. burst, .. normal], normal);

        Assert.All(scores, s => Assert.True(s.AnomalyScore < 0.5, $"Ereignis {s.EventId}: {s.AnomalyScore:F2}"));
    }

    [Fact]
    public void Ausnahme_gilt_fuer_ganze_Segmente_ohne_Beachtung_der_Schreibweise()
    {
        var start = new DateTime(2026, 12, 4, 2, 0, 0, DateTimeKind.Utc);
        var settings = Settings("_LastTest");
        var scorer = new ActivityScorer(settings, null);

        var excluded = GeneratorBurst(1, start, 600, TimeSpan.FromMinutes(5));
        Assert.All(scorer.Score(excluded, excluded), s => Assert.Equal(0.0, s.AnomalyScore));

        // Teilwort ist kein Segment: bleibt bewertet
        var other = GeneratorBurst(1_000, start, 600, TimeSpan.FromMinutes(5), folder: "_lasttest2");
        Assert.Contains(scorer.Score(other, other), s => s.IsSuspicious);
    }

    [Fact]
    public void Echte_Massenloeschung_bleibt_trotz_Ausnahmen_hoch()
    {
        var scorer = new ActivityScorer(Settings("_lasttest", "_smoke"), null);
        var scores = ScenarioData.Score(scorer, ScenarioData.MassDelete);

        Assert.Contains(scores, s => s.RiskLevel == RiskLevels.Critical);
        Assert.All(scores.Skip(60), s => Assert.True(s.IsSuspicious));
    }

    [Fact]
    public void Training_ignoriert_ausgenommenen_Verkehr()
    {
        var generator = GeneratorBurst(50_000_000, new DateTime(2026, 11, 20, 12, 0, 0, DateTimeKind.Utc), 20_000, TimeSpan.FromHours(4));
        var model = new ModelTrainer(Settings("_lasttest")).Train([.. ScenarioData.History, .. generator], new DateTime(2026, 11, 29, 3, 0, 0, DateTimeKind.Utc));

        Assert.NotNull(model);
        Assert.Equal(ScenarioData.History.Count, model.TrainingEventCount);
    }

    [Fact]
    public void Training_nur_aus_ausgenommenem_Verkehr_ergibt_kein_Modell()
    {
        var generator = GeneratorBurst(50_000_000, new DateTime(2026, 11, 20, 12, 0, 0, DateTimeKind.Utc), 20_000, TimeSpan.FromHours(4));

        Assert.Null(new ModelTrainer(Settings("_lasttest")).Train(generator, new DateTime(2026, 11, 29, 3, 0, 0, DateTimeKind.Utc)));
    }

    [Fact]
    public void Normalbetrieb_nach_grosser_Gleichfoermig_Historie_ist_ueberwiegend_niedrig()
    {
        // Historie: 28 Tage Normalbetrieb plus große Generatorserie, die ohne Ausnahme das Training dominieren würde
        var generator = GeneratorBurst(50_000_000, new DateTime(2026, 11, 20, 12, 0, 0, DateTimeKind.Utc), 40_000, TimeSpan.FromHours(4));
        var settings = Settings("_lasttest");
        var model = new ModelTrainer(settings).Train([.. ScenarioData.History, .. generator], new DateTime(2026, 11, 29, 3, 0, 0, DateTimeKind.Utc))!;

        var scores = ScenarioData.Score(new ActivityScorer(settings, model), ScenarioData.NormalDay);

        var lowOrMedium = scores.Count(s => s.RiskLevel is RiskLevels.Low or RiskLevels.Medium) / (double)scores.Count;
        Assert.True(lowOrMedium >= 0.99, $"Low/Medium {lowOrMedium:P1}");
        Assert.DoesNotContain(scores, s => s.RiskLevel == RiskLevels.Critical);
    }
}
