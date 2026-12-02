using System.Text;
using System.Text.Json;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Auskunftsantrag (Art. 15 DSGVO): JSON- und PDF-Export (Issue #29).</summary>
public class DsarExportTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 21, 12, 0, 0, TimeSpan.Zero);
    private static readonly SubjectRecord Alice =
        new(7, @"LAB\alice", "Alice (Büro)", "S-1-5-21-1", new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2026, 9, 1, 0, 0, 0, DateTimeKind.Utc), false, null);

    private static DsarEvent Event(long id) =>
        new(id, new DateTime(2026, 5, 1, 8, 0, 0, DateTimeKind.Utc).AddMinutes(id), "Update", $@"\\FS01\Finance\a({id}).xlsx", null, "FS01", "Matched");

    private static int Num(string s) => int.Parse(s, System.Globalization.CultureInfo.InvariantCulture);

    [Fact]
    public void Json_enthaelt_Stammdaten_und_Ereignisse()
    {
        var json = DsarExport.ToJson(Alice, [Event(1), Event(2)], Now);

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal(7, root.GetProperty("subjectId").GetInt64());
        Assert.Equal(@"LAB\alice", root.GetProperty("identity").GetProperty("userName").GetString());
        Assert.Equal(2, root.GetProperty("events").GetArrayLength());
        Assert.Equal(2, root.GetProperty("eventCount").GetInt32());
        Assert.Equal(Now, root.GetProperty("generatedOn").GetDateTimeOffset());
    }

    [Fact]
    public void Json_geschredderte_Identitaet_wird_als_geloescht_ausgewiesen()
    {
        var erased = Alice with { UserName = null, DisplayName = null, Sid = null, ErasedOn = Now.UtcDateTime };

        using var doc = JsonDocument.Parse(DsarExport.ToJson(erased, [], Now));

        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("identity").ValueKind);
        Assert.Equal(Now, doc.RootElement.GetProperty("erasedOn").GetDateTimeOffset());
    }

    [Fact]
    public void Pdf_ist_gueltiges_Dokument_mit_korrekten_Offsets()
    {
        var pdf = DsarExport.ToPdf(Alice, [Event(1)], Now);
        var text = Encoding.Latin1.GetString(pdf);

        Assert.StartsWith("%PDF-1.4", text, StringComparison.Ordinal);
        Assert.EndsWith("%%EOF\n", text, StringComparison.Ordinal);
        Assert.Contains("alice", text, StringComparison.Ordinal);
        var startXref = Num(text[(text.LastIndexOf("startxref\n", StringComparison.Ordinal) + 10)..].Split('\n')[0]);
        Assert.StartsWith("xref", text[startXref..], StringComparison.Ordinal);
        // Jeder Eintrag der xref-Tabelle zeigt auf "<n> 0 obj"
        var lines = text[startXref..].Split('\n');
        var count = Num(lines[1].Split(' ')[1]);
        for (var n = 1; n < count; n++)
        {
            var offset = Num(lines[2 + n].Split(' ')[0]);
            Assert.StartsWith($"{n} 0 obj", text[offset..], StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Pdf_maskiert_Klammern_und_ersetzt_Nicht_Latin1()
    {
        var odd = Event(1) with { FilePath = @"\\FS01\a(b)\c€.txt" };

        var text = Encoding.Latin1.GetString(DsarExport.ToPdf(Alice, [odd], Now));

        Assert.Contains(@"\(b\)", text, StringComparison.Ordinal);
        Assert.DoesNotContain("€", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Pdf_viele_Ereignisse_erzeugen_mehrere_Seiten()
    {
        var events = Enumerable.Range(1, 200).Select(i => Event(i)).ToList();

        var text = Encoding.Latin1.GetString(DsarExport.ToPdf(Alice, events, Now));

        Assert.Contains("/Type /Pages", text, StringComparison.Ordinal);
        Assert.True(System.Text.RegularExpressions.Regex.Count(text, "/Type /Page\n") >= 4);
    }
}
