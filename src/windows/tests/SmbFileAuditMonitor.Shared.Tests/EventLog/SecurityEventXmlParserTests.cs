using System.Xml.Linq;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Tests.EventLog;

/// <summary>
/// Tabellentests für den Security-Event-Parser (Spec 3b.2, 3b.4 Punkt 7, 3b.7, 3b.10).
/// Fixtures unter <c>Fixtures/</c> haben die Struktur realer util01-Events; Identitäten sind fiktiv.
/// </summary>
public class SecurityEventXmlParserTests
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly SecurityEventXmlParser _parser = new();

    private static string Fixture(int eventId) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "EventLog", "Fixtures", $"{eventId}.xml"));

    /// <summary>Entfernt ein <c>Data</c>-Feld oder setzt dessen Wert.</summary>
    private static string WithData(int eventId, string name, string? value)
    {
        var doc = XDocument.Parse(Fixture(eventId));
        var data = doc.Descendants(Ns + "Data").Single(d => (string?)d.Attribute("Name") == name);
        if (value is null) data.Remove(); else data.Value = value;
        return doc.ToString();
    }

    /// <summary>Entfernt ein <c>System</c>-Element oder setzt dessen Wert bzw. das SystemTime-Attribut.</summary>
    private static string WithSystem(int eventId, string element, string? value)
    {
        var doc = XDocument.Parse(Fixture(eventId));
        var el = doc.Descendants(Ns + element).Single();
        if (value is null) el.Remove();
        else if (element == "TimeCreated") el.SetAttributeValue("SystemTime", value);
        else el.Value = value;
        return doc.ToString();
    }

    private static T Expect<T>(SecurityEventParseResult result) where T : SecurityEventParseResult =>
        Assert.IsType<T>(result);

    // ---------- Erfolgsfälle je Event-ID ----------

    [Fact]
    public void Parse_4663_LiefertDateizugriff()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(4663)));

        Assert.Equal(4663, r.Event.EventId);
        Assert.Equal(@"C:\Shares\folderwatcher\Projekte\Plan.dwg", r.Event.ObjectName);
        Assert.Equal(0x2u, r.Event.AccessMask);
        Assert.Equal(Alice, r.Event.Subject);
        Assert.Equal(new DateTime(2026, 10, 19, 14, 13, 48, DateTimeKind.Utc).AddTicks(3199603), r.Event.Timestamp);
        Assert.Equal(DateTimeKind.Utc, r.Event.Timestamp.Kind);
        Assert.Equal(3355602L, r.RecordId);
        Assert.Equal("0x490", r.HandleId);
        Assert.Equal("File", r.ObjectType);
        Assert.Null(r.ProcessName);
        Assert.Null(r.OldSd);
        Assert.Null(r.NewSd);
    }

    [Fact]
    public void Parse_4656_LiefertHandleAnforderung()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(4656)));

        Assert.Equal(4656, r.Event.EventId);
        Assert.Equal(@"C:\Shares\folderwatcher\Projekte\Plan.dwg", r.Event.ObjectName);
        Assert.Equal(0x10080u, r.Event.AccessMask);
        Assert.Equal(3355599L, r.RecordId);
        Assert.Equal("0x4ac", r.HandleId);
    }

    [Fact]
    public void Parse_4660_HatKeinenPfad_ZuordnungUeberHandle()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(4660)));

        Assert.Equal(4660, r.Event.EventId);
        Assert.Equal(string.Empty, r.Event.ObjectName);
        Assert.Equal((uint)AccessMaskFlags.Delete, r.Event.AccessMask);
        Assert.Equal("0x2f8", r.HandleId);
        Assert.Null(r.ObjectType);
        Assert.Equal(Alice, r.Event.Subject);
        Assert.Equal(3355411L, r.RecordId);
    }

    [Fact]
    public void Parse_4670_LiefertBerechtigungsaenderungMitSd()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(4670)));

        Assert.Equal(4670, r.Event.EventId);
        Assert.Equal(@"C:\Shares\folderwatcher\Projekte", r.Event.ObjectName);
        Assert.Equal((uint)AccessMaskFlags.WriteDac, r.Event.AccessMask);
        Assert.Equal("D:AI(A;OICI;FA;;;BA)", r.OldSd);
        Assert.Equal("D:AI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1002)", r.NewSd);
        Assert.Equal(new DateTime(2026, 10, 19, 14, 20, 1, DateTimeKind.Utc).AddTicks(1234567), r.Event.Timestamp);
    }

    [Fact]
    public void Parse_4670_WirdAlsBerechtigungsaenderungDekodiert()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(4670)));

        Assert.Equal(FileAction.PermissionChange, new ActionDecoder().Map(r.Event.AccessMask, true, false));
    }

    [Fact]
    public void Parse_5145_LiefertFreigabezugriffMitClientAdresse()
    {
        var r = Expect<ShareAccessParsed>(_parser.Parse(Fixture(5145)));

        Assert.Equal("192.168.2.150", r.ClientAddress);
        Assert.Equal(51544, r.ClientPort);
        Assert.Equal(@"\\*\folderwatcher", r.ShareName);
        Assert.Equal(@"\??\C:\Shares\folderwatcher", r.ShareLocalPath);
        Assert.Equal(@"Projekte\Plan.dwg", r.RelativeTargetName);
        Assert.Equal(0x120089u, r.AccessMask);
        Assert.Equal(Alice, r.Subject);
        Assert.Equal(3355590L, r.RecordId);
        Assert.Equal(new DateTime(2026, 10, 19, 14, 13, 48, 310, DateTimeKind.Utc), r.Timestamp);
    }

    // ---------- Feldvarianten ----------

    [Theory]
    [InlineData("LAB", "alice", @"LAB\alice")]
    [InlineData("", "alice", "alice")]
    [InlineData("-", "alice", "alice")]
    public void Parse_BenutzernameMitOderOhneDomaene(string domain, string user, string expected)
    {
        var xml = XDocument.Parse(WithData(4663, "SubjectDomainName", domain));
        xml.Descendants(Ns + "Data").Single(d => (string?)d.Attribute("Name") == "SubjectUserName").Value = user;

        var r = Expect<FileAccessParsed>(_parser.Parse(xml.ToString()));

        Assert.Equal(expected, r.Event.Subject.UserName);
    }

    [Fact]
    public void Parse_FehlendeDomaene_IstKeinFehler()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4663, "SubjectDomainName", null)));

        Assert.Equal("alice", r.Event.Subject.UserName);
    }

    [Theory]
    [InlineData("0x2", 0x2u)]
    [InlineData("0X10000", 0x10000u)]
    [InlineData(" 0x11c0100 ", 0x11c0100u)]
    [InlineData("0xffffffff", 0xffffffffu)]
    public void Parse_AccessMaskHexVarianten(string raw, uint expected)
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4663, "AccessMask", raw)));

        Assert.Equal(expected, r.Event.AccessMask);
    }

    [Theory]
    [InlineData("2026-10-19T14:13:48.319960300Z", 3199603L)]   // 9 Nachkommastellen wie von Windows geliefert
    [InlineData("2026-10-19T14:13:48.3199603Z", 3199603L)]
    [InlineData("2026-10-19T14:13:48.3Z", 3000000L)]
    [InlineData("2026-10-19T14:13:48Z", 0L)]
    public void Parse_ZeitstempelVarianten_ImmerUtc(string raw, long fractionTicks)
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithSystem(4663, "TimeCreated", raw)));

        Assert.Equal(new DateTime(2026, 10, 19, 14, 13, 48, DateTimeKind.Utc).AddTicks(fractionTicks), r.Event.Timestamp);
        Assert.Equal(DateTimeKind.Utc, r.Event.Timestamp.Kind);
    }

    [Theory]
    [InlineData("-", null)]
    [InlineData("", null)]
    [InlineData("abc", null)]
    public void Parse_5145_UngueltigerPort_WirdNull(string raw, int? expected)
    {
        var r = Expect<ShareAccessParsed>(_parser.Parse(WithData(5145, "IpPort", raw)));

        Assert.Equal(expected, r.ClientPort);
    }

    [Fact]
    public void Parse_5145_OhneShareLocalPath_IstKeinFehler()
    {
        var r = Expect<ShareAccessParsed>(_parser.Parse(WithData(5145, "ShareLocalPath", null)));

        Assert.Null(r.ShareLocalPath);
    }

    [Fact]
    public void Parse_4670_OhneSd_IstKeinFehler()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4670, "OldSd", null)));

        Assert.Null(r.OldSd);
    }

    [Fact]
    public void Parse_ProcessNameGesetzt_WirdUebernommen()
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4663, "ProcessName", @"C:\Windows\explorer.exe")));

        Assert.Equal(@"C:\Windows\explorer.exe", r.ProcessName);
    }

    [Theory]
    [InlineData(4656)]
    [InlineData(4660)]
    [InlineData(4663)]
    [InlineData(4670)]
    public void Parse_ProcessId_WirdAlsHexGelesen(int eventId)
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(Fixture(eventId)));

        Assert.Equal(0x4UL, r.ProcessId);
    }

    [Theory]
    [InlineData("0x1A2C", 0x1a2cUL)]
    [InlineData("0x1a2c", 0x1a2cUL)]
    public void Parse_ProcessIdGesetzt_WirdUebernommen(string roh, ulong erwartet)
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4660, "ProcessId", roh)));

        Assert.Equal(erwartet, r.ProcessId);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("-")]
    [InlineData("keinhex")]
    public void Parse_ProcessIdFehltOderUngueltig_IstNullUndKeinFehler(string? roh)
    {
        var r = Expect<FileAccessParsed>(_parser.Parse(WithData(4660, "ProcessId", roh)));

        Assert.Null(r.ProcessId);
    }

    // ---------- Fehlerpfad: nie stiller Verlust, nie Exception ----------

    [Theory]
    // Pflichtfelder je Event-ID
    [InlineData(4663, "ObjectName")]
    [InlineData(4663, "AccessMask")]
    [InlineData(4663, "HandleId")]
    [InlineData(4663, "SubjectUserSid")]
    [InlineData(4663, "SubjectUserName")]
    [InlineData(4656, "ObjectName")]
    [InlineData(4656, "AccessMask")]
    [InlineData(4656, "SubjectUserSid")]
    [InlineData(4660, "HandleId")]
    [InlineData(4660, "SubjectUserSid")]
    [InlineData(4670, "ObjectName")]
    [InlineData(4670, "SubjectUserName")]
    [InlineData(5145, "IpAddress")]
    [InlineData(5145, "ShareName")]
    [InlineData(5145, "RelativeTargetName")]
    [InlineData(5145, "AccessMask")]
    [InlineData(5145, "SubjectUserSid")]
    public void Parse_FehlendesPflichtfeld_LiefertFehler(int eventId, string field)
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithData(eventId, field, null)));

        Assert.Equal(eventId, f.EventId);
        Assert.NotNull(f.RecordId);
        Assert.Contains(field, f.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(4663, "ObjectName", "")]
    [InlineData(4663, "ObjectName", "-")]
    [InlineData(4663, "SubjectUserSid", "-")]
    [InlineData(4663, "SubjectUserName", "  ")]
    [InlineData(4663, "AccessMask", "")]
    [InlineData(4663, "AccessMask", "0x")]
    [InlineData(4663, "AccessMask", "0xZZ")]
    [InlineData(4663, "AccessMask", "2")]
    [InlineData(4663, "AccessMask", "0x100000000")]
    [InlineData(4656, "AccessMask", "-")]
    [InlineData(5145, "AccessMask", "abc")]
    [InlineData(5145, "IpAddress", "-")]
    [InlineData(5145, "RelativeTargetName", "")]
    public void Parse_UngueltigerFeldwert_LiefertFehler(int eventId, string field, string value)
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithData(eventId, field, value)));

        Assert.Equal(eventId, f.EventId);
        Assert.Contains(field, f.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("EventRecordID", null)]
    [InlineData("EventRecordID", "")]
    [InlineData("EventRecordID", "abc")]
    [InlineData("EventRecordID", "-5")]
    [InlineData("TimeCreated", null)]
    [InlineData("TimeCreated", "")]
    [InlineData("TimeCreated", "gestern")]
    [InlineData("TimeCreated", "2026-13-45T99:00:00Z")]
    public void Parse_UngueltigeSystemfelder_LiefernFehler(string element, string? value)
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithSystem(4663, element, value)));

        Assert.Equal(4663, f.EventId);
        Assert.Contains(element, f.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("abc")]
    public void Parse_UngueltigeEventId_LiefertFehler(string? value)
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithSystem(4663, "EventID", value)));

        Assert.Null(f.EventId);
        Assert.Equal(3355602L, f.RecordId);
        Assert.Contains("EventID", f.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("4624")]
    [InlineData("5140")]
    public void Parse_NichtUnterstuetzteEventId_LiefertFehler(string id)
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithSystem(4663, "EventID", id)));

        Assert.Equal(int.Parse(id, System.Globalization.CultureInfo.InvariantCulture), f.EventId);
        Assert.Contains("nicht unterstützt", f.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_EventIdMitQualifiers_WirdGelesen()
    {
        var doc = XDocument.Parse(Fixture(4663));
        doc.Descendants(Ns + "EventID").Single().SetAttributeValue("Qualifiers", "0");

        Expect<FileAccessParsed>(_parser.Parse(doc.ToString()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("<Event")]
    [InlineData("kein xml")]
    [InlineData("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'/>")]
    [InlineData("<Foo/>")]
    public void Parse_KaputtesXml_LiefertFehlerOhneException(string xml)
    {
        var f = Expect<ParseFailed>(_parser.Parse(xml));

        Assert.False(string.IsNullOrWhiteSpace(f.Reason));
    }

    [Fact]
    public void Parse_Null_LiefertFehler()
    {
        Expect<ParseFailed>(_parser.Parse(null!));
    }

    [Fact]
    public void Parse_FehlerEnthaeltKeineKlaridentitaet()
    {
        var f = Expect<ParseFailed>(_parser.Parse(WithData(4663, "ObjectName", null)));

        Assert.DoesNotContain("alice", f.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", f.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_DtdWirdAbgelehnt()
    {
        const string xml = "<?xml version='1.0'?><!DOCTYPE e [<!ENTITY x 'y'>]><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'/>";

        Expect<ParseFailed>(_parser.Parse(xml));
    }
}
