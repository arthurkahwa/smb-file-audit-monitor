using SmbFileAuditMonitor.ML.Models;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Risikoklassifikator (Spec Component 2.2).
///
/// Implementiert zwei Stufen:
/// 1. **Regelbasiert** — bewertet Zeit, Aktion, Dateierweiterung und Pfad-Keyword.
///    Dies funktioniert sofort ohne Trainingsdaten.
/// 2. **ML.NET** — optional: SdcaMaximumEntropyMulticlassTrainer auf historischen
///    beschrifteten Daten. Wenn kein Modell geladen werden kann, fällt der
///    regelbasierte Pfad zurück.
/// </summary>
public sealed class RiskClassifier : IRiskClassifier
{
    private readonly MlSettings _settings;

    internal RiskClassifier(MlSettings settings)
    {
        _settings = settings;
    }

    /// <summary>Risikostufen in aufsteigender Ordnung (für Gewichtung).</summary>
    private static readonly string[] RiskLevels = ["Niedrig", "Mittel", "Hoch", "Kritisch"];

    /// <inheritdoc />
    public Task<RiskResult> ClassifyAsync(PendingAuditEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);

        var ruleScore = ComputeRuleScore(_settings, evt);
        var mlScore = TryMlScore(evt);

        // Regel-Ergebnis gewinnt, falls ML-Score null ist (kein Modell geladen)
        var score = mlScore ?? ruleScore;
        return Task.FromResult(new RiskResult(Level: RiskLevels[Math.Min(score, RiskLevels.Length - 1)]));
    }

    /// <summary>Berechnet einen regelbasierten Risiko-Score (0 = Niedrig … 3 = Kritisch).</summary>
    private static int ComputeRuleScore(MlSettings settings, PendingAuditEvent evt)
    {
        var score = 0;

        // Zeit (22–6 Uhr = höheres Risiko)
        var hour = evt.Timestamp.Hour;
        if (hour is >= 22 or <= 5)
            score += 1;

        // Aktion (Delete/Rename/Move = höheres Risiko)
        if (evt.Action is "Delete" or "Rename" or "Move")
            score += 1;
        else if (evt.Action == "PermissionChange")
            score += 1;

        // Sensible Dateierweiterung
        var extension = Path.GetExtension(evt.FilePath).ToLowerInvariant();
        if (settings.SensitiveExtensions.Contains(extension))
            score += 1;

        // Sensibles Verzeichnis im Pfad
        var pathLower = evt.FilePath.ToLowerInvariant();
        foreach (var keyword in settings.SensitiveDirectoryKeywords)
        {
            if (pathLower.Contains(keyword))
            {
                score += 1;
                break;
            }
        }

        return Math.Min(score, RiskLevels.Length - 1);
    }

    /// <summary>
    /// Versucht, einen ML.NET-basierten Score zu berechnen (null = kein Modell geladen, regelbasiert nutzen).
    /// TODO: Integriere SdcaMaximumEntropyMulticlassTrainer für multiclass risk classification.
    /// </summary>
    private static int? TryMlScore(PendingAuditEvent _) => null; // TODO: ML.NET pipeline

    /// <summary>
    /// Erstellt ein beschriftetes Trainingsbeispiel aus einem bekannten Ereignis und seinem erwarteten Risiko.
    /// Wird vom Trainer verwendet, um historische Daten zu labeln.
    /// </summary>
    internal static TrainingSample CreateSample(PendingAuditEvent evt) => new(evt, ComputeRuleScore(new MlSettings(), evt));

    /// <summary>Ein einzelnes beschriftetes Trainingsbeispiel für den Risikoklassifikator.</summary>
    internal sealed record TrainingSample(PendingAuditEvent Event, int Label);
}
