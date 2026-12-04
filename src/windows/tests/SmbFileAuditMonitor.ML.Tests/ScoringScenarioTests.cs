namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>Einmal trainiertes Modell für alle Szenariotests (Training ist deterministisch).</summary>
public sealed class TrainedModelFixture
{
    public TrainedModelFixture()
    {
        Model = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, new DateTime(2026, 11, 29, 3, 0, 0, DateTimeKind.Utc))
            ?? throw new InvalidOperationException("Training ohne Modell.");
    }

    public AnomalyModel Model { get; }
}

/// <summary>
/// Abnahme Issue #32/#70: Massenlöschung und nächtlicher Massenzugriff werden hoch bewertet, normaler Betrieb niedrig –
/// sowohl mit der regelbasierten Basislinie (Kaltstart) als auch mit dem trainierten ML.NET-Modell.
/// </summary>
public sealed class ScoringScenarioTests(TrainedModelFixture fixture) : IClassFixture<TrainedModelFixture>
{
    public static TheoryData<bool> Modes => new() { false, true };

    private ActivityScorer Scorer(bool trained) => new(ScenarioData.Settings(), trained ? fixture.Model : null);

    [Theory]
    [MemberData(nameof(Modes))]
    public void Massenloeschung_wird_hoch_bewertet(bool trained)
    {
        var scores = ScenarioData.Score(Scorer(trained), ScenarioData.MassDelete);

        Assert.Equal(ScenarioData.MassDelete.Count, scores.Count);
        // Spätestens ab dem Erreichen des Schwellwerts der Serie ist jedes Ereignis verdächtig
        Assert.All(scores.Skip(60), s => Assert.True(s.IsSuspicious, $"Ereignis {s.EventId}: {s.AnomalyScore:F2}"));
        Assert.True(scores.Max(s => s.AnomalyScore) >= 0.9);
        Assert.Contains(scores, s => s.RiskLevel == RiskLevels.Critical);
    }

    [Theory]
    [MemberData(nameof(Modes))]
    public void Naechtlicher_Massenzugriff_wird_hoch_bewertet(bool trained)
    {
        var scores = ScenarioData.Score(Scorer(trained), ScenarioData.OffHoursBulk);

        Assert.All(scores.Skip(150), s => Assert.True(s.IsSuspicious, $"Ereignis {s.EventId}: {s.AnomalyScore:F2}"));
        Assert.True(scores.Average(s => s.AnomalyScore) >= 0.75);
    }

    [Theory]
    [MemberData(nameof(Modes))]
    public void Normaler_Betrieb_wird_niedrig_bewertet(bool trained)
    {
        var scores = ScenarioData.Score(Scorer(trained), ScenarioData.NormalDay);

        Assert.Equal(ScenarioData.NormalDay.Count, scores.Count);
        var suspiciousShare = scores.Count(s => s.IsSuspicious) / (double)scores.Count;
        Assert.True(suspiciousShare <= 0.01, $"Fehlalarmquote {suspiciousShare:P1}");
        Assert.True(scores.Average(s => s.AnomalyScore) < 0.3, $"Mittel {scores.Average(s => s.AnomalyScore):F2}");
        Assert.DoesNotContain(scores, s => s.RiskLevel == RiskLevels.Critical);
    }

    [Theory]
    [MemberData(nameof(Modes))]
    public void Angriffe_liegen_deutlich_ueber_dem_Normalbetrieb(bool trained)
    {
        var scorer = Scorer(trained);
        var normal = ScenarioData.Score(scorer, ScenarioData.NormalDay).Select(s => s.AnomalyScore).Order().ToList();
        var p99 = normal[(int)(normal.Count * 0.99)];

        var burst = ScenarioData.Score(scorer, ScenarioData.MassDelete).Skip(100).Min(s => s.AnomalyScore);
        var night = ScenarioData.Score(scorer, ScenarioData.OffHoursBulk).Skip(200).Min(s => s.AnomalyScore);

        Assert.True(burst > p99 + 0.2, $"Serie {burst:F2} vs. p99 {p99:F2}");
        Assert.True(night > p99 + 0.2, $"Nacht {night:F2} vs. p99 {p99:F2}");
    }

    [Theory]
    [MemberData(nameof(Modes))]
    public void Verdaechtig_ist_immer_High_oder_Critical(bool trained)
    {
        var scorer = Scorer(trained);
        var all = ScenarioData.Score(scorer, ScenarioData.MassDelete)
            .Concat(ScenarioData.Score(scorer, ScenarioData.OffHoursBulk))
            .Concat(ScenarioData.Score(scorer, ScenarioData.NormalDay));

        Assert.All(all, s =>
        {
            Assert.InRange(s.AnomalyScore, 0.0, 1.0);
            Assert.Equal(s.IsSuspicious, s.RiskLevel is RiskLevels.High or RiskLevels.Critical);
        });
    }

    [Fact]
    public void Modellversion_unterscheidet_Basislinie_und_Modell()
    {
        Assert.Equal(ActivityScorer.BaselineVersion, Scorer(trained: false).ModelVersion);
        Assert.Equal(fixture.Model.Version, Scorer(trained: true).ModelVersion);
        Assert.StartsWith("kmeans-v1-20261129T0300Z", fixture.Model.Version, StringComparison.Ordinal);
        Assert.All(ScenarioData.Score(Scorer(true), ScenarioData.MassDelete), s => Assert.Equal(fixture.Model.Version, s.ModelVersion));
    }
}
