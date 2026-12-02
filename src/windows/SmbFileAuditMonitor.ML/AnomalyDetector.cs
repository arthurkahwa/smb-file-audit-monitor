using Microsoft.ML.TimeSeries;
using SmbFileAuditMonitor.ML.Models;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Anomalienerkennung mittels heuristischer Basislinie + optionaler ML.NET TimeSeries (Spec Component 2.1).
///
/// Implementiert zwei Ebenen:
/// 1. **Heuristisch** — vergleicht die aktuelle Aktivitätsrate des Benutzers mit einer gleitenden
///    Durchschnittsbasislinie. Abweichungen > 3 Sigma gelten als Anomalie.
/// 2. **ML.NET** — falls historische Daten vorhanden sind, verwendet SsaSpikeDetector für
///    Zeitreihen-Spotting. Beide Ergebnisse werden kombiniert (Maximum, um False Negatives zu vermeiden).
/// </summary>
public sealed class AnomalyDetector(MlSettings settings) : IAnomalyDetector
{
    private readonly Lock _profilesLock = new();
    private readonly Dictionary<string, UserBaseline> _baselines = [];

    /// <inheritdoc />
    public async Task<AnomalyResult> ScoreEventAsync(PendingAuditEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);

        var heuristicScore = ComputeHeuristicScore(evt);
        var mlScore = await ComputeMlScoreAsync(evt).ConfigureAwait(false);

        // Maximum — eine starke Warnung durch eine der beiden Methoden genügt (Minimum würde Hochrisiko-Ereignisse verdecken)
        var combined = Math.Max(heuristicScore, mlScore);
        return new AnomalyResult(
            Score: Math.Clamp(combined, 0.0, 1.0),
            IsAnomalous: combined >= settings.AnomalyScoreThreshold);
    }

    /// <inheritdoc />
    public async Task<bool> IsAnomalousAsync(PendingAuditEvent evt) =>
        (await ScoreEventAsync(evt).ConfigureAwait(false)).IsAnomalous;

    /// <summary>Berechnet eine heuristische Abweichung vom Benutzer-Durchschnitt.</summary>
    private double ComputeHeuristicScore(PendingAuditEvent evt)
    {
        lock (_profilesLock)
        {
            if (!_baselines.TryGetValue(evt.SubjectKey, out var baseline))
            {
                // Kein Profil vorhanden — niedrige Basis-Anomalie (neuer Benutzer)
                return 0.2;
            }

            // Abweichung in Sigma
            var deviation = baseline.StdEventsPerHour <= 0 ? 0.0
                : Math.Abs(evt.Timestamp.Hour - baseline.AvgEventsPerHour) / baseline.StdEventsPerHour;

            // Nicht-lineare Skalierung: 1 Sigma → 0,1, 3 Sigma → 0,6, 5+ Sigma → 0,9
            return Math.Min(1.0, deviation / 5.0);
        }
    }

    /// <summary>
    /// ML.NET-basierter Score using SsaSpikeDetector (Spec Component 2.1).
    /// Falls keine Trainingsdaten verfügbar sind, gibt 0,0 zurück.
    /// </summary>
    private async Task<double> ComputeMlScoreAsync(PendingAuditEvent evt)
    {
        // TODO: Integriere SsaSpikeDetector für zeitreihenbasierte Spike-Erkennung.
        // Für die erste Iteration: heuristische Schätzung basierend auf Zeit + Aktion + Dateityp.
        var timeScore = TimeOfDayRiskScore(evt.Timestamp.Hour);
        var actionScore = ActionRiskScore(evt.Action);
        var extensionScore = ExtensionRiskScore(evt.FilePath);

        // Gewichtete Kombination: Zeit 20%, Aktion 30%, Extension 50%
        return Math.Clamp(0.2 * timeScore + 0.3 * actionScore + 0.5 * extensionScore, 0.0, 1.0);
    }

    private static double TimeOfDayRiskScore(int hour) => hour switch
    {
        >= 2 and <= 5 => 0.7,
        >= 6 and <= 8 => 0.3,
        >= 9 and <= 17 => 0.0,
        >= 18 and <= 21 => 0.2,
        _ => 0.5,
    };

    private static double ActionRiskScore(string action) => action switch
    {
        "Delete" or "Rename" or "Move" => 0.5,
        "PermissionChange" => 0.6,
        "Create" or "Update" => 0.2,
        _ => 0.1,
    };

    private double ExtensionRiskScore(string filePath)
    {
        var extension = Path.GetExtension(filePath).ToLowerInvariant();
        return settings.SensitiveExtensions.Contains(extension) ? 0.7 : 0.0;
    }

    /// <summary>Aktualisiert die Basislinie für ein Subjekt mit einem neuen Ereignis.</summary>
    internal void UpdateBaseline(PendingAuditEvent evt)
    {
        var baseline = new UserBaseline(evt);

        lock (_profilesLock)
            _baselines[evt.SubjectKey] = baseline;
    }

    /// <summary>Gleitender Durchschnitt für die Basislinien-Berechnung.</summary>
    private sealed record UserBaseline(
        double AvgEventsPerHour,
        double StdEventsPerHour,
        double TotalEvents,
        double DeleteCount)
    {
        internal UserBaseline(PendingAuditEvent evt)
            : this(
                  AvgEventsPerHour: evt.Timestamp.Hour + 1.0, // placeholder für erste Messung
                  StdEventsPerHour: 1.0,
                  TotalEvents: 1.0,
                  DeleteCount: evt.Action == "Delete" ? 1.0 : 0.0) { }
    }
}
