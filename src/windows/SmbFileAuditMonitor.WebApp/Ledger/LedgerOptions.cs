namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Konfiguration Abschnitt <c>LedgerSettings</c> (Spec 1b): Digest-Erzeugung, WORM-Ziel und Verifikationsplan.</summary>
public sealed class LedgerOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "LedgerSettings";

    /// <summary>
    /// Ausdrücklich ein-/ausschalten; ohne Angabe läuft alles nur, wenn Datenbank und <see cref="DigestStorageTarget"/> konfiguriert sind
    /// (wird beim Start aufgelöst).
    /// </summary>
    public bool? Enabled { get; set; }

    /// <summary>Intervall der geplanten Verifikation in Stunden (Standard 6).</summary>
    public int VerificationIntervalHours { get; set; } = 6;

    /// <summary>Intervall der Digest-Erzeugung in Minuten (Standard 30; bestimmt das ungeschützte Zeitfenster).</summary>
    public int DigestIntervalMinutes { get; set; } = 30;

    /// <summary>Wartezeit bis zur ersten geplanten Verifikation nach dem Start, damit eine Manipulation nicht bis zum nächsten Intervall unentdeckt bleibt.</summary>
    public int StartupVerificationDelaySeconds { get; set; } = 60;

    /// <summary>Verzeichnis des WORM-Shares (Lab: <c>\\LABWORM\LedgerDigests</c>); umgebungsspezifisch (Spec 0.3).</summary>
    public string DigestStorageTarget { get; set; } = string.Empty;

    /// <summary>Alarm per SignalR bei fehlgeschlagener Verifikation.</summary>
    public bool AlertOnVerificationFailure { get; set; } = true;

    /// <summary>Intervall mit sicheren Grenzen.</summary>
    public TimeSpan VerificationInterval => TimeSpan.FromHours(Math.Clamp(VerificationIntervalHours, 1, 24 * 7));

    /// <summary>Digest-Intervall mit sicheren Grenzen.</summary>
    public TimeSpan DigestInterval => TimeSpan.FromMinutes(Math.Clamp(DigestIntervalMinutes, 1, 24 * 60));

    /// <summary>Startverzögerung mit sicheren Grenzen.</summary>
    public TimeSpan StartupVerificationDelay => TimeSpan.FromSeconds(Math.Clamp(StartupVerificationDelaySeconds, 0, 24 * 3600));
}
