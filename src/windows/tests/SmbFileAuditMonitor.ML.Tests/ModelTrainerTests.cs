namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>Training: Kaltstart-Grenze, Reproduzierbarkeit und Speichern/Laden (Issue #70).</summary>
public sealed class ModelTrainerTests : IDisposable
{
    private static readonly DateTime TrainedOn = new(2026, 11, 29, 3, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sfam-ml-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public void Unter_MinTrainingEvents_entsteht_kein_Modell()
    {
        var settings = ScenarioData.Settings();
        settings.MinTrainingEvents = ScenarioData.History.Count + 1;

        Assert.Null(new ModelTrainer(settings).Train(ScenarioData.History, TrainedOn));
    }

    [Fact]
    public void Training_ist_reproduzierbar()
    {
        var a = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!;
        var b = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!;

        Assert.Equal(a.Version, b.Version);
        Assert.Equal(
            ScenarioData.Score(new ActivityScorer(ScenarioData.Settings(), a), ScenarioData.NormalDay).Select(s => s.AnomalyScore),
            ScenarioData.Score(new ActivityScorer(ScenarioData.Settings(), b), ScenarioData.NormalDay).Select(s => s.AnomalyScore));
    }

    [Fact]
    public void Metadaten_beschreiben_das_Training()
    {
        var model = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!;

        Assert.Equal(TrainedOn, model.TrainedOn);
        Assert.Equal(ScenarioData.History.Count, model.TrainingEventCount);
        Assert.InRange(model.TrainingAlertRate, 0.0, 0.01);
    }

    [Fact]
    public void Gespeichertes_Modell_bewertet_nach_dem_Laden_identisch()
    {
        var model = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!;

        var saved = model.Save(_dir);
        var loaded = AnomalyModel.Load(saved.ModelPath, saved.ModelSha256, saved.MetaSha256);

        Assert.True(File.Exists(saved.ModelPath));
        Assert.StartsWith(_dir, saved.ModelPath, StringComparison.Ordinal);
        Assert.Matches("^[0-9a-f]{64}$", saved.ModelSha256);
        Assert.Matches("^[0-9a-f]{64}$", saved.MetaSha256);
        Assert.Equal(model.Version, loaded.Version);
        Assert.Equal(model.TrainingEventCount, loaded.TrainingEventCount);
        var expected = ScenarioData.Score(new ActivityScorer(ScenarioData.Settings(), model), ScenarioData.OffHoursBulk).Select(s => s.AnomalyScore);
        var actual = ScenarioData.Score(new ActivityScorer(ScenarioData.Settings(), loaded), ScenarioData.OffHoursBulk).Select(s => s.AnomalyScore);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Laden_einer_fehlenden_Datei_wirft_FileNotFound()
    {
        Assert.Throws<FileNotFoundException>(() => AnomalyModel.Load(Path.Combine(_dir, "fehlt.zip"), new string('0', 64), new string('0', 64)));
    }

    [Fact]
    public void Manipulierte_Modelldatei_wird_nicht_geladen()
    {
        var saved = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!.Save(_dir);
        File.AppendAllText(saved.ModelPath, "x");

        Assert.Throws<InvalidDataException>(() => AnomalyModel.Load(saved.ModelPath, saved.ModelSha256, saved.MetaSha256));
    }

    [Fact]
    public void Manipulierte_Metadaten_werden_nicht_geladen()
    {
        var saved = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!.Save(_dir);
        var meta = Path.Combine(Path.GetDirectoryName(saved.ModelPath)!, "meta.json");
        File.WriteAllText(meta, File.ReadAllText(meta).Replace("\"RawP99\"", "\"RawP99\": 1e9, \"X\"", StringComparison.Ordinal));

        Assert.Throws<InvalidDataException>(() => AnomalyModel.Load(saved.ModelPath, saved.ModelSha256, saved.MetaSha256));
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    public void Fehlende_oder_ungueltige_Pruefsumme_wird_abgelehnt(string hash)
    {
        var saved = new ModelTrainer(ScenarioData.Settings()).Train(ScenarioData.History, TrainedOn)!.Save(_dir);

        Assert.Throws<InvalidDataException>(() => AnomalyModel.Load(saved.ModelPath, hash, saved.MetaSha256));
    }
}
