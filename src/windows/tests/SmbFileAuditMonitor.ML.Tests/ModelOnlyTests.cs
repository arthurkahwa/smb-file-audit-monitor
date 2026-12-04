namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>
/// Das trainierte Modell allein (ohne Regel-Basislinie) trennt Angriffsmuster vom Normalbetrieb: es trägt also eigene
/// Erkennungsleistung bei und ist nicht nur eine Kopie der Regeln.
/// </summary>
public sealed class ModelOnlyTests(TrainedModelFixture fixture) : IClassFixture<TrainedModelFixture>
{
    private double[] ModelScores(List<AuditActivity> targets)
    {
        var extractor = new FeatureExtractor(ScenarioData.Settings());
        var contexts = extractor.Extract(ScenarioData.NormalDay.Concat(targets).ToList(), targets);
        return fixture.Model.Score([.. targets.Select((a, i) => FeatureExtractor.Vector(a, contexts[i], fixture.Model.Profiles))]);
    }

    [Fact]
    public void Modell_allein_bewertet_Angriffe_ueber_dem_Normalbetrieb()
    {
        var normal = ModelScores(ScenarioData.NormalDay).Order().ToArray();
        var p99 = normal[(int)(normal.Length * 0.99)];

        var burst = ModelScores(ScenarioData.MassDelete).Skip(100).Min();
        var night = ModelScores(ScenarioData.OffHoursBulk).Skip(200).Min();

        Assert.True(normal.Average() < 0.2, $"Mittel normal {normal.Average():F2}");
        Assert.True(burst >= 0.75, $"Serie {burst:F2} (p99 normal {p99:F2})");
        Assert.True(night >= 0.75, $"Nacht {night:F2} (p99 normal {p99:F2})");
    }

    [Fact]
    public void Modell_erkennt_ungewoehnliche_Freigabe_und_Uhrzeit_eines_Subjekts()
    {
        // Subjekt 4 (sonst nur Freigabe 2, nur tagsüber) ändert am Montagabend 21:30 Ortszeit 30 Dateien auf Freigabe 1
        var odd = SyntheticLedger.Burst(4_000_000, subjectId: 4, shareId: 1, "Update", new DateTime(2026, 11, 30, 20, 30, 0, DateTimeKind.Utc), 30, TimeSpan.FromMinutes(10));
        var normal = ModelScores(ScenarioData.NormalDay).Order().ToArray();

        var scores = ModelScores(odd);

        Assert.True(scores.Average() > normal[(int)(normal.Length * 0.99)], $"Mittel {scores.Average():F2}");
    }
}
