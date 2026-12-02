namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>Konfiguration Abschnitt <c>EventFeed</c>: Live-Feed (Tail über Id-Wasserzeichen) und Gap-Replay.</summary>
public sealed class EventFeedOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "EventFeed";

    /// <summary>Kleinstes zulässiges Abfrageintervall.</summary>
    public const int MinPollIntervalMs = 100;

    /// <summary>Größtes zulässiges Abfrageintervall.</summary>
    public const int MaxPollIntervalMs = 60_000;

    /// <summary>Größter zulässiger Batch je Abfrage.</summary>
    public const int MaxBatchSize = 1000;

    /// <summary>Größte zulässige Replay-Menge.</summary>
    public const int MaxReplayLimit = 2000;

    /// <summary>Größte zulässige Einschwingzeit.</summary>
    public const int MaxSettleMs = 30_000;

    /// <summary>Ausdrücklich ein-/ausschalten; ohne Angabe läuft der Feed nur, wenn eine Datenbank konfiguriert ist.</summary>
    public bool? Enabled { get; set; }

    /// <summary>Abfrageintervall des Tails in Millisekunden.</summary>
    public int PollIntervalMs { get; set; } = 1000;

    /// <summary>Höchstzahl Zeilen je Abfrage.</summary>
    public int BatchSize { get; set; } = 200;

    /// <summary>
    /// Einschwingzeit in Millisekunden: Zeilen, die jünger als diese Spanne sind (<c>IngestTime</c>), werden noch nicht ausgeliefert,
    /// damit parallel schreibende Watcher keine Zeile mit kleinerer Id hinter dem Wasserzeichen verstecken.
    /// </summary>
    public int SettleMs { get; set; } = 1000;

    /// <summary>Höchstzahl nachgelieferter Zeilen je <c>Resume</c>; darüber wird zum Neuladen über REST aufgefordert.</summary>
    public int ReplayMax { get; set; } = 500;

    /// <summary>Kopie mit auf sichere Grenzen gezwungenen Werten.</summary>
    public EventFeedOptions Normalized() => new()
    {
        Enabled = Enabled,
        PollIntervalMs = Math.Clamp(PollIntervalMs, MinPollIntervalMs, MaxPollIntervalMs),
        BatchSize = Math.Clamp(BatchSize, 1, MaxBatchSize),
        SettleMs = Math.Clamp(SettleMs, 0, MaxSettleMs),
        ReplayMax = Math.Clamp(ReplayMax, 1, MaxReplayLimit),
    };
}
