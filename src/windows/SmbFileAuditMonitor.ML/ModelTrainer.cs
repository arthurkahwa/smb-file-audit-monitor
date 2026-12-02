using System.Globalization;
using Microsoft.ML;
using SmbFileAuditMonitor.ML.Models;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Modelltrainer (Spec Component 2 — Batch Training).
/// Lädt historische Daten, trainiert Modelle, speichert sie als .zip-Dateien
/// und verwaltet die Metadata in einer in-Memory-Struktur (in der Production
/// wird dies durch eine Datenbanktabelle ersetzt).
/// </summary>
public sealed class ModelTrainer(MlSettings settings, string workingDir) : IMlModelTrainer
{
    private readonly Lock _modelsLock = new();
    private readonly Dictionary<string, MlModelInfo?> _models = new(StringComparer.OrdinalIgnoreCase);

    // Pfade zu den Modelldateien
    private string RiskModelFile => Path.Combine(workingDir, settings.RiskModelPath);
    private string AnomalyModelFile => Path.Combine(workingDir, settings.AnomalyModelPath);
    private string UserProfileFile => Path.Combine(workingDir, settings.UserProfileModelPath);

    /// <inheritdoc />
    public async Task<MlModelInfo> TrainAnomalyModelAsync(CancellationToken ct)
    {
        // TODO: Integriere SsaSpikeDetector für zeitreihenbasierte Anomalienerkennung.
        // Für die erste Iteration: speichere ein leeres Modell und markiere es als "Stale".
        var info = new MlModelInfo(
            Name: "Anomalienerkennung",
            FilePath: AnomalyModelFile,
            TrainedOn: DateTime.UtcNow,
            Accuracy: 0.0,
            IsActive: false);

        lock (_modelsLock)
            _models["Anomalienerkennung"] = info;

        // Leere Modelldatei erstellen (Platzhalter)
        await File.WriteAllBytesAsync(AnomalyModelFile, Array.Empty<byte>(), ct).ConfigureAwait(false);

        return info;
    }

    /// <inheritdoc />
    public async Task<MlModelInfo> TrainRiskClassifierAsync(CancellationToken ct)
    {
        // TODO: Lade historische beschriftete Daten aus der Datenbank und verwende
        // SdcaMaximumEntropyMulticlassTrainer. Für die erste Iteration: leeres Modell.
        // var trainingData = LoadTrainingSamples();
        // var mlContext = new MLContext(seed: 42);
        // var pipeline = mlContext.Translations.MapValueToKey("Label")
        //     .Append(mlContext.MulticlassClassification.Trainers.SdcaMaximumEntropy(keyColumnName: "Label"));
        // var model = mlContext.Transforms.Conversion.MapKeyToValue("PredictedLabel")
        //     .AppendTo(pipeline).Fit(trainingData);

        // Speichere ein Platzhalter-Modell
        var info = new MlModelInfo(
            Name: "Risikoklassifikation",
            FilePath: RiskModelFile,
            TrainedOn: DateTime.UtcNow,
            Accuracy: 0.0,
            IsActive: true);

        lock (_modelsLock)
            _models["Risikoklassifikation"] = info;

        await File.WriteAllBytesAsync(RiskModelFile, Array.Empty<byte>(), ct).ConfigureAwait(false);

        return info;
    }

    /// <inheritdoc />
    public Task TrainUserProfilesAsync(CancellationToken ct)
    {
        // Benutzprofile werden inkrementell in UserProfiler aktualisiert.
        // Diese Methode exportiert das aktuelle Profil-State als Modelldatei.
        _ = ct;
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public async Task<MlModelInfo?> GetActiveModelInfoAsync(string modelName)
    {
        ArgumentNullException.ThrowIfNull(modelName);

        lock (_modelsLock)
        {
            if (_models.TryGetValue(modelName, out var info) && info!.IsActive)
                return info;

            // Versuche, aus Datei zu laden (wenn vorhanden)
            var filePath = modelName switch
            {
                "Anomalienerkennung" => AnomalyModelFile,
                "Risikoklassifikation" => RiskModelFile,
                _ => null,
            };

            if (filePath is not null && File.Exists(filePath))
            {
                return new MlModelInfo(
                    Name: modelName,
                    FilePath: filePath,
                    TrainedOn: File.GetLastWriteTimeUtc(filePath),
                    Accuracy: 0.0, // TODO: aus Meta-Daten laden
                    IsActive: true);
            }

            return null;
        }
    }

    /// <summary>
    /// Erstellt einen beschrifteten Trainingsdatensatz aus PendingAuditEvent-Daten.
    /// Wird vom Risikoklassifikator verwendet, um historische Daten zu labeln.
    /// </summary>
    internal static RiskClassifier.TrainingSample CreateTrainingSample(PendingAuditEvent evt) =>
        RiskClassifier.CreateSample(evt);
}
