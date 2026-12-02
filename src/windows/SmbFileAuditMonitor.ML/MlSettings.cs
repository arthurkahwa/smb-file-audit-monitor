namespace SmbFileAuditMonitor.ML;

/// <summary>Konfiguration für ML-Dienste (Spec Component 2).</summary>
public class MlSettings
{
    public const string SectionName = "MlSettings";

    /// <summary>Schwellenwert, ab dem ein Ereignis als anomal gilt (0,0–1,0). Standard: 0,75.</summary>
    public double AnomalyScoreThreshold { get; set; } = 0.75;

    /// <summary>Pfad zur Modelldatei für die Risikoklassifikation.</summary>
    public string RiskModelPath { get; set; } = "models/risk_classifier.zip";

    /// <summary>Pfad zur Modelldatei für die Anomalienerkennung.</summary>
    public string AnomalyModelPath { get; set; } = "models/anomaly_detector.zip";

    /// <summary>Pfad zur Modelldatei für Benutzprofile.</summary>
    public string UserProfileModelPath { get; set; } = "models/user_profiles.zip";

    /// <summary>Cron-Ausdruck für das automatische Retraining (Standard: Sonntags 04:00).</summary>
    public string RetrainingScheduleCron { get; set; } = "0 4 * * 0";

    /// <summary>Minimale Anzahl Training-Ereignisse vor erstem Training.</summary>
    public int MinTrainingEvents { get; set; } = 10000;

    /// <summary>Dateierweiterungen, die als sensibel gelten (höheres Risiko).</summary>
    public List<string> SensitiveExtensions { get; set; } = new() { ".pst", ".bak", ".sql", ".key", ".pfx", ".kdbx", ".pem", ".p12" };

    /// <summary>Stichwörter im Pfad, die auf sensible Verzeichnisse hinweisen.</summary>
    public List<string> SensitiveDirectoryKeywords { get; set; } = new() { "confidential", "hr", "payroll", "legal", "executive", "finance" };

    /// <summary> Echtzeit-Bewertung nach dem Insert in das Ledger aktivieren (Standard: true).</summary>
    public bool EnableRealTimeScoring { get; set; } = true;
}
