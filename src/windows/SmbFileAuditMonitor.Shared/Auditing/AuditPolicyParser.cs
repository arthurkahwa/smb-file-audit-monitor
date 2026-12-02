using System.Text;

namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>
/// Wertet die CSV-Ausgabe von <c>auditpol /get /subcategory:{GUID} /r</c> aus. Die Zeile wird über die GUID
/// gefunden; nur die Einstellung („Success“, „No Auditing“ …) ist lokalisiert und wird gegen eine feste Tabelle
/// geprüft. Alles Unbekannte ergibt ein Fehlerergebnis – nie „aktiv“ (fail closed).
/// </summary>
public static class AuditPolicyParser
{
    /// <summary>Obergrenze der auszuwertenden Ausgabe in Zeichen; mehr ist keine plausible auditpol-Antwort.</summary>
    public const int MaxOutputLength = 64 * 1024;

    private const int GuidColumn = 3;
    private const int InclusionColumn = 4;

    // Nur Wortlaute, die auf einem echten Host gesehen wurden bzw. sicher bekannt sind; der Rest scheitert geschlossen.
    private static readonly Dictionary<string, AuditPolicySetting> Vocabulary = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Success"] = new(true, false),
        ["Failure"] = new(false, true),
        ["Success and Failure"] = new(true, true),
        ["No Auditing"] = new(false, false),
        ["Erfolg"] = new(true, false),
        ["Fehler"] = new(false, true),
        ["Erfolg und Fehler"] = new(true, true),
        ["Keine Überwachung"] = new(false, false),
    };

    /// <summary>Liest die Einstellung der Unterkategorie aus der Ausgabe.</summary>
    public static AuditPolicyReading Parse(string? output, AuditSubcategory subcategory)
    {
        if (string.IsNullOrWhiteSpace(output))
            return AuditPolicyReading.Failed("auditpol lieferte keine Ausgabe.");
        if (output.Length > MaxOutputLength)
            return AuditPolicyReading.Failed("auditpol-Ausgabe überschreitet die zulässige Länge.");

        var wanted = AuditSubcategories.GuidOf(subcategory);
        AuditPolicySetting? found = null;
        var unrecognized = false;
        var rowSeen = false;

        foreach (var line in output.Split('\n'))
        {
            var fields = SplitCsv(line.TrimEnd('\r'));
            if (fields is null || fields.Count <= InclusionColumn)
                continue;
            if (!Guid.TryParse(fields[GuidColumn].Trim(), out var guid) || guid != wanted)
                continue;

            rowSeen = true;
            if (!Vocabulary.TryGetValue(fields[InclusionColumn].Trim(), out var setting))
            {
                unrecognized = true;
                continue;
            }

            if (found is not null && found != setting)
                return AuditPolicyReading.Failed("auditpol lieferte widersprüchliche Zeilen für die Unterkategorie.");
            found = setting;
        }

        if (!rowSeen)
            return AuditPolicyReading.Failed("auditpol-Ausgabe enthält keine Zeile für die Unterkategorie.");
        if (unrecognized || found is null)
            return AuditPolicyReading.Failed("Die Einstellung in der auditpol-Ausgabe ist unbekannt (lokalisierte Ausgabe?).");
        return AuditPolicyReading.Ok(found);
    }

    // Minimaler CSV-Leser (RFC 4180): Anführungszeichen, "" als Escape. Fehlerhafte Zeile -> null.
    private static List<string>? SplitCsv(string line)
    {
        var fields = new List<string>();
        var current = new StringBuilder();
        var quoted = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quoted)
            {
                if (c != '"')
                    current.Append(c);
                else if (i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                    quoted = false;
            }
            else if (c == '"' && current.Length == 0)
                quoted = true;
            else if (c == ',')
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
                current.Append(c);
        }

        if (quoted)
            return null;
        fields.Add(current.ToString());
        return fields;
    }
}
