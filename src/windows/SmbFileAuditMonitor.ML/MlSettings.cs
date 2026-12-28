namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Konfiguration Abschnitt <c>MlSettings</c> (Spec Component 2 „ML configuration“), ausgewertet vom Bewertungsdienst der Web-App.
/// Alle Schwellwerte sind in <c>docs/ml-guide.md</c> begründet.
/// </summary>
public sealed class MlSettings
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "MlSettings";

    /// <summary>Ab diesem Score (0–1) gilt ein Ereignis als verdächtig (Risikostufe High/Critical). Standard 0,75.</summary>
    public double AnomalyScoreThreshold { get; set; } = 0.75;

    /// <summary>Bewertungsdienst aktiv (Spec-Name beibehalten). Standard <c>true</c>.</summary>
    public bool EnableRealTimeScoring { get; set; } = true;

    /// <summary>
    /// Ablage der versionierten Modelldateien. Leer: <c>%ProgramData%\SmbFileAuditMonitor\WebApp\ml-models</c> (Windows)
    /// bzw. <c>App_Data/ml-models</c> unter dem Inhaltsverzeichnis (andere Plattformen). Relative Pfade gelten ab dem Inhaltsverzeichnis.
    /// </summary>
    public string ModelDirectory { get; set; } = string.Empty;

    /// <summary>Zeitplan des Neutrainings als Cron-Ausdruck (5 Felder, Ortszeit <see cref="TimeZoneId"/>). Standard: sonntags 04:00.</summary>
    public string RetrainingScheduleCron { get; set; } = "0 4 * * 0";

    /// <summary>Mindestanzahl Ereignisse im Trainingsfenster; darunter bleibt die regelbasierte Basislinie aktiv (Kaltstart).</summary>
    public int MinTrainingEvents { get; set; } = 10000;

    /// <summary>Trainingsfenster in Tagen (jüngste Historie). Standard 28.</summary>
    public int TrainingWindowDays { get; set; } = 28;

    /// <summary>Obergrenze der Trainingsereignisse (jüngste zuerst). Standard 200 000.</summary>
    public int MaxTrainingEvents { get; set; } = 200_000;

    /// <summary>Takt des Bewertungslaufs in Sekunden. Standard 30.</summary>
    public int ScoringIntervalSeconds { get; set; } = 30;

    /// <summary>Ereignisse je Bewertungsstapel. Standard 500.</summary>
    public int ScoringBatchSize { get; set; } = 500;

    /// <summary>Unbewertete Ereignisse, die älter sind, werden nicht mehr nachbewertet. Standard 30 Tage.</summary>
    public int BackfillDays { get; set; } = 30;

    /// <summary>Gleitendes Fenster für Serien (Ereignisse bzw. Löschungen je Subjekt) in Minuten. Standard 10.</summary>
    public int BurstWindowMinutes { get; set; } = 10;

    /// <summary>Löschungen eines Subjekts im Fenster, ab denen die Basislinie Score 0,95 vergibt. Standard 50.</summary>
    public int MassDeleteThreshold { get; set; } = 50;

    /// <summary>Ereignisse eines Subjekts im Fenster, ab denen eine Massenaktivität vorliegt. Standard 300.</summary>
    public int BulkActivityThreshold { get; set; } = 300;

    /// <summary>Beginn der Geschäftszeit (volle Stunde, Ortszeit, inklusive). Standard 7.</summary>
    public int BusinessHoursStart { get; set; } = 7;

    /// <summary>Ende der Geschäftszeit (volle Stunde, Ortszeit, exklusive). Standard 19.</summary>
    public int BusinessHoursEnd { get; set; } = 19;

    /// <summary>Zeitzone für Geschäftszeiten und Zeitplan (Windows- oder IANA-Id). Standard <c>W. Europe Standard Time</c>.</summary>
    public string TimeZoneId { get; set; } = "W. Europe Standard Time";

    /// <summary>Dateierweiterungen, die als sensibel gelten.</summary>
    public List<string> SensitiveExtensions { get; set; } = [".pst", ".bak", ".sql", ".key", ".pfx", ".kdbx", ".pem", ".p12"];

    /// <summary>Pfad-Stichwörter sensibler Verzeichnisse (ganze Pfadsegmente oder Teilwörter, ohne Groß-/Kleinschreibung).</summary>
    public List<string> SensitiveDirectoryKeywords { get; set; } = ["confidential", "hr", "payroll", "legal", "executive", "finance"];

    /// <summary>
    /// Pfadsegmente, deren Verkehr nicht bewertet und nicht trainiert wird (Test- und Generatorverkehr, z. B. Smoke- und Lasttestordner).
    /// Ein Ereignis zählt als ausgenommen, wenn ein Verzeichnissegment seines Pfads (ohne Groß-/Kleinschreibung, ganzes Segment)
    /// einem Eintrag entspricht. Ausgenommene Ereignisse erhalten Score 0 (Low), fließen nicht in die Serienzähler anderer Ereignisse
    /// und nicht ins Training ein. Standard leer: keine Ausnahme (in der Produktion nicht setzen).
    /// </summary>
    public List<string> ExcludedPathSegments { get; set; } = [];

    /// <summary>Löst <see cref="TimeZoneId"/> auf; unbekannte Ids fallen auf die lokale Zeitzone des Hosts zurück.</summary>
    public TimeZoneInfo ResolveTimeZone()
    {
        if (string.IsNullOrWhiteSpace(TimeZoneId))
            return TimeZoneInfo.Local;
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(TimeZoneId);
        }
        catch (TimeZoneNotFoundException)
        {
            return TimeZoneInfo.Local;
        }
        catch (InvalidTimeZoneException)
        {
            return TimeZoneInfo.Local;
        }
    }
}
