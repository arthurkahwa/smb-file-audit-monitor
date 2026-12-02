using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Auskunftsexport nach Art. 15 DSGVO als JSON und als schlichtes PDF (ohne Fremdabhängigkeit).</summary>
public static class DsarExport
{
    private const int LinesPerPage = 48;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>JSON-Paket mit Stammdaten und allen Ereignissen.</summary>
    public static string ToJson(SubjectRecord subject, IReadOnlyList<DsarEvent> events, DateTimeOffset generatedOn)
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(events);
        var erased = subject.ErasedOn is not null;
        var package = new
        {
            subjectId = subject.Id,
            generatedOn,
            identity = erased ? null : new { userName = subject.UserName, displayName = subject.DisplayName, sid = subject.Sid },
            firstSeen = Utc(subject.FirstSeen),
            lastSeen = Utc(subject.LastSeen),
            erasedOn = subject.ErasedOn is { } e ? (DateTimeOffset?)Utc(e) : null,
            eventCount = events.Count,
            events = events.Select(x => new
            {
                id = x.Id,
                timestamp = Utc(x.Timestamp),
                action = x.Action,
                filePath = x.FilePath,
                oldFilePath = x.OldFilePath,
                machineName = x.MachineName,
                attributionState = x.AttributionState,
            }),
        };
        return JsonSerializer.Serialize(package, JsonOptions);
    }

    /// <summary>PDF-1.4-Dokument (Helvetica, Latin-1) mit denselben Inhalten.</summary>
    public static byte[] ToPdf(SubjectRecord subject, IReadOnlyList<DsarEvent> events, DateTimeOffset generatedOn)
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(events);
        var lines = new List<string>
        {
            "Auskunft nach Art. 15 DSGVO",
            $"Pseudonym (SubjectId): {subject.Id}",
            $"Erstellt am: {generatedOn.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC",
        };
        if (subject.ErasedOn is { } erasedOn)
        {
            lines.Add($"Identität gelöscht am: {erasedOn:yyyy-MM-dd HH:mm:ss} UTC");
        }
        else
        {
            lines.Add($"Benutzername: {subject.UserName}");
            lines.Add($"Anzeigename: {subject.DisplayName}");
            lines.Add($"SID: {subject.Sid}");
        }

        lines.Add($"Erstmals gesehen: {subject.FirstSeen:yyyy-MM-dd HH:mm:ss} UTC");
        lines.Add($"Zuletzt gesehen: {subject.LastSeen:yyyy-MM-dd HH:mm:ss} UTC");
        lines.Add($"Anzahl Ereignisse: {events.Count}");
        lines.Add(string.Empty);
        lines.AddRange(events.Select(x =>
            $"{x.Timestamp:yyyy-MM-dd HH:mm:ss} {x.Action} {x.MachineName} {x.FilePath}"
            + (x.OldFilePath is null ? string.Empty : $" (von {x.OldFilePath})")));

        return BuildPdf(lines);
    }

    private static DateTimeOffset Utc(DateTime value) => new(DateTime.SpecifyKind(value, DateTimeKind.Utc));

    private static byte[] BuildPdf(List<string> lines)
    {
        var pages = lines.Chunk(LinesPerPage).ToList();
        // Objekte: 1 Katalog, 2 Seitenbaum, 3 Schrift, danach je Seite (Seite, Inhalt)
        var kids = string.Join(' ', pages.Select((_, i) => $"{4 + (2 * i)} 0 R"));
        var objects = new List<string>
        {
            "<< /Type /Catalog /Pages 2 0 R >>",
            $"<< /Type /Pages /Kids [{kids}] /Count {pages.Count} >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        };
        for (var i = 0; i < pages.Count; i++)
        {
            var content = new StringBuilder("BT /F1 9 Tf 40 800 Td 14 TL\n");
            foreach (var line in pages[i])
            {
                content.Append('(').Append(Escape(line)).Append(") Tj T*\n");
            }

            content.Append("ET");
            objects.Add($"<< /Type /Page\n/Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {5 + (2 * i)} 0 R >>");
            objects.Add($"<< /Length {content.Length} >>\nstream\n{content}\nendstream");
        }

        var body = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        for (var n = 0; n < objects.Count; n++)
        {
            offsets.Add(body.Length);
            body.Append(CultureInfo.InvariantCulture, $"{n + 1} 0 obj\n{objects[n]}\nendobj\n");
        }

        var xref = body.Length;
        body.Append(CultureInfo.InvariantCulture, $"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (var o in offsets)
        {
            body.Append(CultureInfo.InvariantCulture, $"{o:D10} 00000 n \n");
        }

        body.Append(CultureInfo.InvariantCulture, $"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        return Encoding.Latin1.GetBytes(body.ToString());
    }

    // Klammern und Backslash maskieren; alles außerhalb Latin-1 und Steuerzeichen werden zu '?' (1 Zeichen = 1 Byte)
    private static string Escape(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            if (c is '(' or ')' or '\\')
            {
                sb.Append('\\').Append(c);
            }
            else
            {
                sb.Append(c is < ' ' or > 'ÿ' ? '?' : c);
            }
        }

        return sb.ToString();
    }
}
