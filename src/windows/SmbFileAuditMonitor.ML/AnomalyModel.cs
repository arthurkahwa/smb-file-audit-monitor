using System.Text.Json;
using Microsoft.ML;
using Microsoft.ML.Data;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Trainiertes Anomalie-Modell: ML.NET-Pipeline (NormalizeMeanVariance → KMeansTrainer, Abstand zum nächsten Zentrum) über die Merkmale aus
/// <see cref="FeatureExtractor"/>, die Subjektprofile und die Kalibrierung des Rohscores auf 0–1.
/// Ablage je Version in einem eigenen Verzeichnis: <c>&lt;ModelDirectory&gt;/&lt;Version&gt;/model.zip</c> plus <c>meta.json</c>.
/// </summary>
public sealed class AnomalyModel
{
    internal const string ModelFileName = "model.zip";
    internal const string MetaFileName = "meta.json";

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly MLContext _ml;
    private readonly ITransformer _transformer;
    private readonly Lock _gate = new();

    internal AnomalyModel(MLContext ml, ITransformer transformer, ModelMeta meta)
    {
        _ml = ml;
        _transformer = transformer;
        Meta = meta;
        Profiles = new ProfileSet(meta.Subjects.ToDictionary(p => p.SubjectId), meta.Global);
    }

    /// <summary>Eindeutige Version, z. B. <c>kmeans-v1-20261129T0300Z-n10843</c> (Spalte <c>ModelVersion</c>).</summary>
    public string Version => Meta.Version;

    /// <summary>Trainingszeitpunkt (UTC).</summary>
    public DateTime TrainedOn => Meta.TrainedOn;

    /// <summary>Anzahl der Trainingsereignisse.</summary>
    public int TrainingEventCount => Meta.TrainingEventCount;

    /// <summary>Anteil der Trainingsereignisse, die das Modell selbst als verdächtig einstufen würde (Fehlalarm-Näherung).</summary>
    public double TrainingAlertRate => Meta.TrainingAlertRate;

    internal ModelMeta Meta { get; }

    internal ProfileSet Profiles { get; }

    /// <summary>
    /// Speichert Pipeline und Metadaten unter <paramref name="directory"/>/<see cref="Version"/> und liefert Pfad und
    /// SHA-256-Prüfsummen beider Dateien (für <c>MlModelMetadata</c>). Das Verzeichnis muss vorher geschützt angelegt sein.
    /// </summary>
    public SavedModel Save(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var target = Path.Combine(directory, Version);
        Directory.CreateDirectory(target);
        var schema = _ml.Data.LoadFromEnumerable(Array.Empty<FeatureRow>()).Schema;
        byte[] model;
        using (var buffer = new MemoryStream())
        {
            lock (_gate)
                _ml.Model.Save(_transformer, schema, buffer);
            model = buffer.ToArray();
        }

        var meta = JsonSerializer.SerializeToUtf8Bytes(Meta, Json);
        var modelPath = Path.Combine(target, ModelFileName);
        File.WriteAllBytes(modelPath, model);
        File.WriteAllBytes(Path.Combine(target, MetaFileName), meta);
        // Prüfsummen aus den geschriebenen Bytes im Speicher, nicht erneut von der Platte gelesen
        return new SavedModel(modelPath, Sha256(model), Sha256(meta));
    }

    /// <summary>
    /// Lädt ein mit <see cref="Save"/> abgelegtes Modell. Beide Dateien werden einmal in den Speicher gelesen, gegen die
    /// erwarteten SHA-256-Prüfsummen geprüft und erst dann aus genau diesen Bytes geladen (keine Lücke zwischen Prüfen und Laden).
    /// </summary>
    /// <exception cref="FileNotFoundException">Modelldatei fehlt.</exception>
    /// <exception cref="InvalidDataException">Prüfsumme fehlt, ist ungültig oder stimmt nicht.</exception>
    public static AnomalyModel Load(string modelPath, string modelSha256, string metaSha256)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(modelPath);
        if (!File.Exists(modelPath))
            throw new FileNotFoundException("Modelldatei nicht gefunden.", modelPath);
        var model = File.ReadAllBytes(modelPath);
        var meta = File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(modelPath) ?? ".", MetaFileName));
        Verify(model, modelSha256, "model.zip");
        Verify(meta, metaSha256, "meta.json");

        var parsed = JsonSerializer.Deserialize<ModelMeta>(meta, Json) ?? throw new InvalidDataException("Modell-Metadaten leer.");
        var ml = new MLContext(seed: ModelTrainer.Seed);
        using var stream = new MemoryStream(model, writable: false);
        var transformer = ml.Model.Load(stream, out _);
        return new AnomalyModel(ml, transformer, parsed);
    }

    private static void Verify(byte[] content, string expected, string name)
    {
        if (string.IsNullOrWhiteSpace(expected) || expected.Length != 64)
            throw new InvalidDataException($"Keine gültige SHA-256-Prüfsumme für {name} hinterlegt.");
        if (!System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(Sha256(content)), System.Text.Encoding.ASCII.GetBytes(expected.ToLowerInvariant())))
            throw new InvalidDataException($"Prüfsumme von {name} stimmt nicht: Datei wurde verändert.");
    }

    private static string Sha256(byte[] content) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(content));

    /// <summary>Kalibrierter Score 0–1 je Merkmalsvektor.</summary>
    internal double[] Score(IReadOnlyList<float[]> vectors)
    {
        if (vectors.Count == 0)
            return [];
        float[] raw;
        lock (_gate)
            raw = RawScores(_ml, _transformer, vectors);
        return [.. raw.Select(r => Calibrate(r, Meta.RawP50, Meta.RawP99))];
    }

    internal static float[] RawScores(MLContext ml, ITransformer transformer, IReadOnlyList<float[]> vectors)
    {
        var data = ml.Data.LoadFromEnumerable(vectors.Select(v => new FeatureRow { Features = v }));
        // KMeans liefert je Cluster den quadrierten Abstand; maßgeblich ist das nächste Zentrum
        return [.. ml.Data.CreateEnumerable<ScoreRow>(transformer.Transform(data), reuseRowObject: false).Select(s => s.Score.Min())];
    }

    /// <summary>
    /// Kalibrierung: bis zum Median der Trainingswerte 0, vom Median bis zum 99. Perzentil linear bis 0,5 (normales Verhalten
    /// bleibt unter „Medium“), darüber 0,5 + 0,5·(1 − e^(−(raw − p99)/(p99 − p50))) – je weiter über dem Üblichen, desto näher an 1.
    /// </summary>
    internal static double Calibrate(double raw, double p50, double p99)
    {
        if (double.IsNaN(raw) || raw <= p50)
            return 0;
        var scale = Math.Max(p99 - p50, 1e-6);
        var top = p50 + scale;
        if (raw <= top)
            return 0.5 * (raw - p50) / scale;
        return Math.Clamp(0.5 + 0.5 * (1 - Math.Exp(-(raw - top) / scale)), 0.0, 1.0);
    }

    /// <summary>Eingabezeile der Pipeline.</summary>
    internal sealed class FeatureRow
    {
        [VectorType(FeatureExtractor.VectorLength)]
        public float[] Features { get; set; } = [];
    }

    /// <summary>Ausgabe des KMeans-Trainers: quadrierte Abstände zu allen Zentren.</summary>
    internal sealed class ScoreRow
    {
        public float[] Score { get; set; } = [];
    }
}

/// <summary>Ergebnis von <see cref="AnomalyModel.Save"/>: Pfad zu <c>model.zip</c> und SHA-256 (hex, klein) beider Dateien.</summary>
public sealed record SavedModel(string ModelPath, string ModelSha256, string MetaSha256);

/// <summary>Serialisierte Metadaten eines Modells (meta.json).</summary>
internal sealed record ModelMeta(
    string Version,
    DateTime TrainedOn,
    int TrainingEventCount,
    double TrainingAlertRate,
    double RawP50,
    double RawP99,
    List<SubjectProfile> Subjects,
    SubjectProfile Global);
