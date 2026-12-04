using System.Globalization;

namespace SmbFileAuditMonitor.LoadTests.Reporting;

/// <summary>Wachstum eines überwachten Prozesses (Watcher-Dienst, IIS-Arbeitsprozess) über den Soak-Zeitraum.</summary>
public sealed record ProcessGrowth(double MemoryGrowthPercent, double HandleGrowthPercent);

/// <summary>Gemessene Werte eines Laufs; nicht gemessene Größen bleiben <c>null</c> und werden nicht bewertet.</summary>
public sealed class Measurements
{
    /// <summary>REST: Latenz p95 (ms).</summary>
    public double? ApiP95Ms { get; set; }

    /// <summary>REST: Latenz p99 (ms).</summary>
    public double? ApiP99Ms { get; set; }

    /// <summary>REST: Anzahl Anfragen.</summary>
    public long? ApiRequests { get; set; }

    /// <summary>REST: fehlgeschlagene Anfragen (Status ≥ 400, Zeitüberschreitung, Verbindungsfehler).</summary>
    public long? ApiFailures { get; set; }

    /// <summary>SignalR: Zustell-Latenz p95 (ms).</summary>
    public double? HubP95Ms { get; set; }

    /// <summary>SignalR: erwartete, aber nicht zugestellte Ereignisse (über alle Clients).</summary>
    public long? HubLost { get; set; }

    /// <summary>SignalR: mehrfach zugestellte Ereignisse.</summary>
    public long? HubDuplicates { get; set; }

    /// <summary>Ledger: erwartete Ereignisse.</summary>
    public long? IngestExpected { get; set; }

    /// <summary>Ledger: verlorene Ereignisse.</summary>
    public long? IngestLost { get; set; }

    /// <summary>Ledger: doppelte Ereignisse.</summary>
    public long? IngestDuplicates { get; set; }

    /// <summary>Ledger: Latenz Dateioperation → Ledger p95 (ms).</summary>
    public double? IngestP95Ms { get; set; }

    /// <summary>Ledger: Latenz p99 (ms).</summary>
    public double? IngestP99Ms { get; set; }

    /// <summary>Zielrate des Generators (Ereignisse/s).</summary>
    public double? TargetRate { get; set; }

    /// <summary>Tatsächlich erzeugte Rate (Ereignisse/s).</summary>
    public double? AchievedRate { get; set; }

    /// <summary>Höchste Spool-Tiefe (Einträge).</summary>
    public double? SpoolMax { get; set; }

    /// <summary>Spool-Tiefe nach dem Abklingen (Einträge).</summary>
    public double? SpoolEnd { get; set; }

    /// <summary>Wachstum je Prozess (Schlüssel = Anzeigename).</summary>
    public Dictionary<string, ProcessGrowth> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>Eine Einzelprüfung.</summary>
public sealed record Check(string Name, string Measured, string Limit, bool Passed);

/// <summary>
/// Bestehens-Schwellwerte (dokumentiert in docs/testing-guide.md, Abschnitt Last und Soak). Verlust und Doppelung sind
/// immer null-tolerant; die übrigen Grenzen sind aus Spec Component 13 (100 Ereignisse/s je Server) und der
/// Bedienbarkeit der Konsole abgeleitet.
/// </summary>
public sealed record Thresholds(
    double ApiP95Ms = 500,
    double ApiP99Ms = 1500,
    double ApiErrorRatePercent = 0.1,
    double HubP95Ms = 3000,
    double IngestP95Ms = 10_000,
    double IngestP99Ms = 30_000,
    double MinRateFraction = 0.95,
    double MemoryGrowthPercent = 20,
    double HandleGrowthPercent = 10,
    double SpoolMax = 1000,
    double SpoolEnd = 0)
{
    /// <summary>Standardgrenzen.</summary>
    public static Thresholds Default { get; } = new();

    /// <summary>Bewertet alle vorhandenen Messwerte.</summary>
    public IReadOnlyList<Check> Evaluate(Measurements m)
    {
        ArgumentNullException.ThrowIfNull(m);
        var checks = new List<Check>();
        Max(checks, "API Latenz p95", m.ApiP95Ms, ApiP95Ms, "ms");
        Max(checks, "API Latenz p99", m.ApiP99Ms, ApiP99Ms, "ms");
        if (m.ApiRequests is > 0 && m.ApiFailures is { } failures)
        {
            Max(checks, "API Fehlerquote", 100.0 * failures / m.ApiRequests.Value, ApiErrorRatePercent, "%");
        }

        Max(checks, "SignalR Zustellung p95", m.HubP95Ms, HubP95Ms, "ms");
        Max(checks, "SignalR verlorene Zustellungen", m.HubLost, 0, "");
        Max(checks, "SignalR doppelte Zustellungen", m.HubDuplicates, 0, "");
        Max(checks, "Ledger verlorene Ereignisse", m.IngestLost, 0, "");
        Max(checks, "Ledger doppelte Ereignisse", m.IngestDuplicates, 0, "");
        Max(checks, "Ledger-Latenz p95", m.IngestP95Ms, IngestP95Ms, "ms");
        Max(checks, "Ledger-Latenz p99", m.IngestP99Ms, IngestP99Ms, "ms");
        if (m.TargetRate is > 0 && m.AchievedRate is { } rate)
        {
            var min = m.TargetRate.Value * MinRateFraction;
            checks.Add(new Check("Erzeugte Rate", F(rate) + " /s", "≥ " + F(min) + " /s", rate >= min));
        }

        Max(checks, "Spool-Tiefe max", m.SpoolMax, SpoolMax, "");
        Max(checks, "Spool-Tiefe am Ende", m.SpoolEnd, SpoolEnd, "");
        foreach (var (name, growth) in m.Processes.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            Max(checks, name + " Speicherwachstum", growth.MemoryGrowthPercent, MemoryGrowthPercent, "%");
            Max(checks, name + " Handle-Wachstum", growth.HandleGrowthPercent, HandleGrowthPercent, "%");
        }

        return checks;
    }

    private static void Max(List<Check> checks, string name, double? measured, double limit, string unit)
    {
        if (measured is { } value)
        {
            checks.Add(new Check(name, F(value) + Unit(unit), "≤ " + F(limit) + Unit(unit), value <= limit));
        }
    }

    private static string Unit(string unit) => unit.Length == 0 ? string.Empty : " " + unit;

    private static string F(double value) => value.ToString("0.##", CultureInfo.InvariantCulture);
}
