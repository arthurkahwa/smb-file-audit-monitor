using System.Globalization;
using Microsoft.ML;
using Microsoft.ML.Trainers;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Training des Anomalie-Modells (Spec Component 2 „Batch training“): unüberwachtes Lernen des Normalverhaltens aus der
/// Ledger-Historie mit <see cref="KMeansTrainer"/>: das Normalverhalten wird in Cluster zusammengefasst, der Rohscore eines
/// Ereignisses ist der quadrierte Abstand zum nächsten Clusterzentrum im standardisierten Merkmalsraum. Damit fallen sowohl
/// ungewöhnliche Kombinationen (Uhrzeit, Freigabe) als auch ungewöhnliche Größenordnungen (Serien) auf.
/// Hinweis: <c>RandomizedPcaTrainer</c> (Spec-Vorschlag) wurde verworfen, weil sein normierter Rekonstruktionsfehler
/// Ausreißer entlang der Hauptkomponenten – also gerade Massenserien – mit 0 bewertet (siehe docs/ml-guide.md).
/// Deterministisch (fester Seed, ein Thread): gleiche Historie ergibt dasselbe Modell.
/// </summary>
public sealed class ModelTrainer(MlSettings settings)
{
    /// <summary>Fester Seed für MLContext und Trainer (Reproduzierbarkeit).</summary>
    public const int Seed = 20261202;

    /// <summary>Anzahl Cluster des Normalverhaltens.</summary>
    public const int Clusters = 8;

    /// <summary>
    /// Trainiert auf <paramref name="history"/>. Liefert null, wenn weniger als <see cref="MlSettings.MinTrainingEvents"/>
    /// Ereignisse vorliegen (Kaltstart: die regelbasierte Basislinie bleibt aktiv).
    /// </summary>
    public AnomalyModel? Train(IReadOnlyList<AuditActivity> history, DateTime trainedOn)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(history);
        // Test-/Generatorverkehr (MlSettings.ExcludedPathSegments) lernt das Modell nicht als Normalverhalten
        var filter = new TrafficFilter(settings);
        if (!filter.IsEmpty)
            history = [.. history.Where(a => !filter.IsExcluded(a))];
        if (history.Count < Math.Max(1, settings.MinTrainingEvents))
            return null;

        var ordered = history.DistinctBy(a => a.EventId).OrderBy(a => a.Timestamp).ThenBy(a => a.EventId).ToList();
        var extractor = new FeatureExtractor(settings);
        var contexts = extractor.Extract(ordered, ordered);
        var profiles = FeatureExtractor.BuildProfiles(ordered, contexts);
        var vectors = ordered.Select((a, i) => FeatureExtractor.Vector(a, contexts[i], profiles)).ToList();

        var ml = new MLContext(seed: Seed);
        var data = ml.Data.LoadFromEnumerable(vectors.Select(v => new AnomalyModel.FeatureRow { Features = v }));
        var pipeline = ml.Transforms.NormalizeMeanVariance(nameof(AnomalyModel.FeatureRow.Features))
            .Append(ml.Clustering.Trainers.KMeans(new KMeansTrainer.Options
            {
                FeatureColumnName = nameof(AnomalyModel.FeatureRow.Features),
                NumberOfClusters = Clusters,
                InitializationAlgorithm = KMeansTrainer.InitializationAlgorithm.KMeansPlusPlus,
                NumberOfThreads = 1,
                MaximumNumberOfIterations = 100,
            }));
        var transformer = pipeline.Fit(data);

        var raw = AnomalyModel.RawScores(ml, transformer, vectors);
        var p50 = FeatureExtractor.Percentile(raw.Select(r => (double)r), 0.50);
        var p99 = FeatureExtractor.Percentile(raw.Select(r => (double)r), 0.99);
        var alerts = raw.Select((r, i) => Math.Max(RuleBaseline.Score(contexts[i], settings), AnomalyModel.Calibrate(r, p50, p99)))
            .Count(s => s >= settings.AnomalyScoreThreshold);

        var version = string.Create(CultureInfo.InvariantCulture,
            $"kmeans-v1-{DateTime.SpecifyKind(trainedOn, DateTimeKind.Utc):yyyyMMdd'T'HHmm'Z'}-n{ordered.Count}");
        var meta = new ModelMeta(
            version,
            DateTime.SpecifyKind(trainedOn, DateTimeKind.Utc),
            ordered.Count,
            alerts / (double)ordered.Count,
            p50,
            p99,
            [.. profiles.Subjects.Values.OrderBy(p => p.SubjectId)],
            profiles.Global);
        return new AnomalyModel(ml, transformer, meta);
    }
}

/// <summary>
/// Bewertet Ereignisse: Score = Maximum aus regelbasierter Basislinie und (falls trainiert) kalibriertem Modellscore.
/// Ohne Modell gilt <see cref="BaselineVersion"/>. Thread-sicher.
/// </summary>
public sealed class ActivityScorer
{
    /// <summary>Modellversion der reinen Basislinie (Kaltstart).</summary>
    public const string BaselineVersion = "rules-v1";

    private readonly MlSettings _settings;
    private readonly AnomalyModel? _model;
    private readonly FeatureExtractor _extractor;
    private readonly TrafficFilter _filter;

    /// <summary>Erzeugt den Bewerter; <paramref name="model"/> null = Basislinie.</summary>
    public ActivityScorer(MlSettings settings, AnomalyModel? model)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _settings = settings;
        _model = model;
        _extractor = new FeatureExtractor(settings);
        _filter = new TrafficFilter(settings);
    }

    /// <summary>Wert für <c>FileAuditEventScores.ModelVersion</c>.</summary>
    public string ModelVersion => _model?.Version ?? BaselineVersion;

    /// <summary>
    /// Bewertet <paramref name="targets"/> in Reihenfolge. <paramref name="context"/> muss die Ereignisse derselben Subjekte im
    /// Serienfenster vor den Zielen enthalten (Ziele selbst dürfen enthalten sein).
    /// </summary>
    public IReadOnlyList<ActivityScore> Score(IReadOnlyCollection<AuditActivity> context, IReadOnlyCollection<AuditActivity> targets)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(targets);
        var all = targets as IReadOnlyList<AuditActivity> ?? [.. targets];

        // Ausgenommener Verkehr: Score 0, und er zählt nicht in die Serien anderer Ereignisse desselben Subjekts
        var excluded = all.Select(_filter.IsExcluded).ToArray();
        var list = _filter.IsEmpty ? all : [.. all.Where((_, i) => !excluded[i])];
        var kept = _filter.IsEmpty ? context : [.. context.Where(a => !_filter.IsExcluded(a))];

        var contexts = _extractor.Extract(kept, list);
        var model = _model is null || list.Count == 0
            ? null
            : _model.Score([.. list.Select((a, i) => FeatureExtractor.Vector(a, contexts[i], _model.Profiles))]);

        var result = new ActivityScore[all.Count];
        var k = 0;
        for (var i = 0; i < all.Count; i++)
        {
            if (excluded[i])
            {
                result[i] = new ActivityScore(all[i].EventId, 0.0, RiskLevels.Low, false, ModelVersion);
                continue;
            }

            var score = RuleBaseline.Score(contexts[k], _settings);
            if (model is not null)
                score = Math.Max(score, model[k]);
            score = Math.Round(score, 4);
            var (level, suspicious) = RiskLevels.FromScore(score, _settings.AnomalyScoreThreshold);
            result[i] = new ActivityScore(all[i].EventId, score, level, suspicious, ModelVersion);
            k++;
        }

        return result;
    }
}
