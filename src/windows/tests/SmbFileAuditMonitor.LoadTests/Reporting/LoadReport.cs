using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SmbFileAuditMonitor.LoadTests.Reporting;

/// <summary>Bericht eines Laufs: Kennzahlen, Prüfungen, Ergebnis; als JSON und Markdown (deutsch).</summary>
public sealed class LoadReport(string title)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>Titel.</summary>
    public string Title { get; } = title;

    /// <summary>Beginn (UTC).</summary>
    public DateTimeOffset StartedOn { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Ende (UTC).</summary>
    public DateTimeOffset FinishedOn { get; set; }

    /// <summary>Kennzahlen in Reihenfolge.</summary>
    public List<KeyValuePair<string, string>> Facts { get; } = [];

    /// <summary>Prüfungen.</summary>
    public List<Check> Checks { get; } = [];

    /// <summary>Bestanden, wenn alle Prüfungen bestehen (und es mindestens eine gibt).</summary>
    public bool Passed => Checks.Count > 0 && Checks.All(c => c.Passed);

    /// <summary>Fügt eine Kennzahl hinzu.</summary>
    public void Fact(string name, FormattableString value) => Facts.Add(new(name, value.ToString(CultureInfo.InvariantCulture)));

    /// <summary>Schreibt <c>report.json</c> und <c>report.md</c> und gibt die Markdown-Fassung zurück.</summary>
    public string Write(string folder)
    {
        Directory.CreateDirectory(folder);
        FinishedOn = FinishedOn == default ? DateTimeOffset.UtcNow : FinishedOn;
        var md = new StringBuilder();
        md.AppendLine(CultureInfo.InvariantCulture, $"# {Title}");
        md.AppendLine();
        md.AppendLine(CultureInfo.InvariantCulture, $"Zeitraum (UTC): {StartedOn:yyyy-MM-dd HH:mm:ss} bis {FinishedOn:yyyy-MM-dd HH:mm:ss}. Ergebnis: **{(Passed ? "BESTANDEN" : "NICHT BESTANDEN")}**");
        md.AppendLine();
        md.AppendLine("| Kennzahl | Wert |");
        md.AppendLine("|---|---|");
        foreach (var (k, v) in Facts)
        {
            md.AppendLine(CultureInfo.InvariantCulture, $"| {k} | {v} |");
        }

        md.AppendLine();
        md.AppendLine("| Prüfung | Gemessen | Grenze | Ergebnis |");
        md.AppendLine("|---|---|---|---|");
        foreach (var c in Checks)
        {
            md.AppendLine(CultureInfo.InvariantCulture, $"| {c.Name} | {c.Measured} | {c.Limit} | {(c.Passed ? "ok" : "FEHLER")} |");
        }

        var text = md.ToString();
        File.WriteAllText(Path.Combine(folder, "report.md"), text);
        File.WriteAllText(Path.Combine(folder, "report.json"), JsonSerializer.Serialize(new { Title, StartedOn, FinishedOn, Passed, Facts = Facts.Select(f => new { Name = f.Key, f.Value }), Checks }, Json));
        return text;
    }
}
