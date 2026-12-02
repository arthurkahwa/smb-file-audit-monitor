using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.Shared.Tests.Logging;

/// <summary>
/// Quelltext-Wächter (#53): Meldungstexte von Ausnahmen (<c>ex.Message</c>) dürfen weder in Logs noch in die Datenbank oder
/// API-Antworten gelangen, da sie Pfade, Konto- oder Benutzernamen enthalten können. Stattdessen
/// <c>SqlErrorDescription.Describe(ex)</c> bzw. Typ und strukturierte Angaben verwenden. Ausnahmen sind nur einzeln
/// begründete Stellen, deren Meldungstext nachweislich keine Identität enthält.
/// </summary>
public sealed partial class ExceptionMessageGuardTests
{
    private static readonly string[] Projects =
    [
        "SmbFileAuditMonitor.Shared",
        "SmbFileAuditMonitor.WatcherService",
        "SmbFileAuditMonitor.WebApp",
    ];

    /// <summary>Erlaubte Fundstellen: relativer Pfad und getrimmte Zeile, jeweils mit Begründung.</summary>
    private static readonly HashSet<(string File, string Line)> Allowed =
    [
        // Private FieldException, Meldung nur aus Feldnamen des Parsers gebildet (keine Feldwerte)
        ("SmbFileAuditMonitor.Shared/EventLog/SecurityEventXmlParser.cs", "return ctx.Fail(ex.Message);"),
        // Wird nicht protokolliert, sondern als Ausnahme weitergereicht; Meldung aus der eigenen Pfadprüfung
        // (konfiguriertes Secret-Verzeichnis, keine Benutzer- oder Kontonamen)
        ("SmbFileAuditMonitor.Shared/Secrets/SecretPathChain.cs",
            "throw new InvalidOperationException($\"Secret-Verzeichnis „{directory}“ wird nicht verwendet: {ex.Message}\", ex);"),
    ];

    [Fact]
    public void Quelltext_UebernimmtKeineAusnahmeMeldungstexte()
    {
        var src = RepoRoot();
        var findings = new List<string>();

        foreach (var project in Projects)
        {
            foreach (var file in Directory.EnumerateFiles(Path.Combine(src, project), "*.cs", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(src, file).Replace('\\', '/');
                if (relative.Contains("/obj/", StringComparison.Ordinal) || relative.Contains("/bin/", StringComparison.Ordinal))
                    continue;

                var lines = File.ReadAllLines(file);
                for (var i = 0; i < lines.Length; i++)
                {
                    var line = lines[i].Trim();
                    if (ExceptionMessage().IsMatch(line) && !Allowed.Contains((relative, line)))
                        findings.Add($"{relative}:{i + 1}: {line}");
                }
            }
        }

        Assert.True(findings.Count == 0,
            "Ausnahme-Meldungstexte gefunden (SqlErrorDescription.Describe verwenden):\n" + string.Join('\n', findings));
    }

    [Fact]
    public void Erlaubnisliste_EnthaeltNurVorhandeneStellen()
    {
        // Veraltete Einträge würden künftige Fundstellen an derselben Zeile stillschweigend freigeben
        var src = RepoRoot();
        foreach (var (file, line) in Allowed)
        {
            var lines = File.ReadAllLines(Path.Combine(src, file)).Select(l => l.Trim());
            Assert.Contains(line, lines);
        }
    }

    // Zugriff auf .Message einer Ausnahmevariablen (ex, e, exception, inner, error, err, …Exception)
    [GeneratedRegex(@"\b(ex|e|exc|exception|inner|innerException|error|err|\w+Exception|\w+Ex)\??\.Message\b")]
    private static partial Regex ExceptionMessage();

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SmbFileAuditMonitor.sln")))
                return dir.FullName;
        }
        throw new InvalidOperationException("Repository-Wurzel nicht gefunden.");
    }
}
