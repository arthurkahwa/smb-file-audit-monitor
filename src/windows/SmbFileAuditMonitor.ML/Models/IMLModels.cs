namespace SmbFileAuditMonitor.ML.Models;

using SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Ergebnis der Anomalienerkennung (Score 0,0–1,0).</summary>
/// <param name="Score">Anomalie-Score, 0,0 = normal bis 1,0 = hochanomalous.</param>
/// <param name="IsAnomalous">True, wenn Score den Schwellenwert überschreitet.</param>
public sealed record AnomalyResult(double Score, bool IsAnomalous);

/// <summary>Ergebnis der Risikoklassifikation.</summary>
/// <param name="Level">"Niedrig" | "Mittel" | "Hoch" | "Kritisch".</param>
public sealed record RiskResult(string Level);

/// <summary>Benutzerverhaltens-Profil für Abweichungserkennung.</summary>
/// <param name="UserName">Domäne\Benutzername.</param>
/// <param name="AvgEventsPerHour">Durchschnittliche Ereigniszahl pro Stunde.</param>
/// <param name="StdEventsPerHour">Standardabweichung der stündlichen Ereigniszahl.</param>
/// <param name="TypicalShares">Mengen der üblicherweise zugreiften Freigaben.</param>
/// <param name="TypicalExtensions">Mengen der üblicherweise zugegriffenen Dateierweiterungen.</param>
/// <param name="AvgActivityHourOfDay">Durchschnittliche Aktivitätsstunde (0–23).</param>
/// <param name="DeleteRatio">Anteil der Löschaktionen am Gesamtaufkommen.</param>
public sealed record UserProfile(
    string UserName,
    double AvgEventsPerHour,
    double StdEventsPerHour,
    HashSet<string> TypicalShares,
    HashSet<string> TypicalExtensions,
    double AvgActivityHourOfDay,
    double DeleteRatio);

/// <summary>Metadata über trainierte ML-Modelle.</summary>
/// <param name="Name">Modellname (z. B. "Anomalienerkennung").</param>
/// <param name="FilePath">Pfad zur gespeicherten .zip-Modelldatei.</param>
/// <param name="TrainedOn">Zeitpunkt des letzten Trainings.</param>
/// <param name="Accuracy">Letzte Evaluierungsgenauigkeit.</param>
/// <param name="IsActive">True, wenn dieses Modell aktiv verwendet wird.</param>
public sealed record MlModelInfo(string Name, string FilePath, DateTime TrainedOn, double Accuracy, bool IsActive);

/// <summary>Schnittstelle für die Anomalienerkennung (Spec Component 2.1).</summary>
public interface IAnomalyDetector
{
    /// <summary>Bewertet ein einzelnes Audit-Ereignis auf Anomalie (Score 0,0–1,0).</summary>
    Task<AnomalyResult> ScoreEventAsync(PendingAuditEvent evt);

    /// <summary>True, wenn der Score den Konfigurationsschwellenwert überschreitet.</summary>
    Task<bool> IsAnomalousAsync(PendingAuditEvent evt);
}

/// <summary>Schnittstelle für die Risikoklassifikation (Spec Component 2.2).</summary>
public interface IRiskClassifier
{
    /// <summary>Klassifiziert ein Audit-Ereignis nach Risikoniveau.</summary>
    Task<RiskResult> ClassifyAsync(PendingAuditEvent evt);
}

/// <summary>Schnittstelle für Benutzerverhaltensprofile (Spec Component 2.4).</summary>
public interface IUserProfiler
{
    /// <summary>Lädt das Profil eines Benutzers (null, wenn noch kein Profil existiert).</summary>
    Task<UserProfile?> GetProfileAsync(string userName);

    /// <summary>Aktualisiert das Profil mit einem neuen Ereignis.</summary>
    Task UpdateProfileAsync(string userName, PendingAuditEvent evt);

    /// <summary>Berechnet die Abweichung eines Ereignisses vom Benutzer-Baseline.</summary>
    Task<double> DeviationScoreAsync(PendingAuditEvent evt);
}

/// <summary>Schnittstelle zum Trainieren und Verwalten von ML-Modellen (Spec Component 2 — Batch).</summary>
public interface IMlModelTrainer
{
    /// <summary>Trainiert das Anomalienerkennungsmodell mit historischen Ereignisdaten.</summary>
    Task<MlModelInfo> TrainAnomalyModelAsync(CancellationToken ct);

    /// <summary>Trainiert den Risikoklassifikator mit historischen Ereignisdaten.</summary>
    Task<MlModelInfo> TrainRiskClassifierAsync(CancellationToken ct);

    /// <summary>Erstellt oder aktualisiert Benutzprofile aus historischen Daten.</summary>
    Task TrainUserProfilesAsync(CancellationToken ct);

    /// <summary>Lädt die Metadata des aktiven Modells (null, wenn keins existiert).</summary>
    Task<MlModelInfo?> GetActiveModelInfoAsync(string modelName);
}
