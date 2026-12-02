using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Json;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Logging;

namespace SmbFileAuditMonitor.Shared.Tests.Logging;

/// <summary>
/// Tests für die Serilog-Schwärzungsregel (Spec 10.9): Benutzername und SID erscheinen in keiner
/// Log-Ausgabe unterhalb der Audit-Grenze, weder im gerenderten Text noch in den Properties.
/// </summary>
public class IdentityRedactionTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private static readonly CorrelatedEvent AmbiguousEvent = new(
        @"d:\shares\finance\report.xlsx", @"D:\Shares\Finance\Report.xlsx", FileAction.Update, T0, null,
        Alice, AttributionState.Ambiguous, 0.5, [Alice, Bob]);

    private readonly CollectingSink _sink = new();
    private readonly ILogger _logger;

    public IdentityRedactionTests()
    {
        _logger = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WithIdentityRedaction()
            .WriteTo.Sink(_sink)
            .CreateLogger();
    }

    /// <summary>Gerenderte Nachricht plus vollständige JSON-Darstellung aller Properties.</summary>
    private string RenderSingle()
    {
        var e = Assert.Single(_sink.Events);
        using var writer = new StringWriter();
        writer.WriteLine(e.RenderMessage(System.Globalization.CultureInfo.InvariantCulture));
        new JsonFormatter(renderMessage: true).Format(e, writer);
        return writer.ToString();
    }

    private static void AssertNoIdentity(string output)
    {
        Assert.DoesNotContain("alice", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bob", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", output, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("Subjekt {Subject}")]
    [InlineData("Subjekt {@Subject}")]
    [InlineData("Subjekt {$Subject}")]
    public void SubjectIdentity_WirdGeschwaerzt(string template)
    {
        _logger.Information(template, Alice);

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Ereignis {Event}")]
    [InlineData("Ereignis {$Event}")]
    public void CorrelatedEvent_Skalar_WirdGeschwaerzt(string template)
    {
        _logger.Information(template, AmbiguousEvent);

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Fact]
    public void CorrelatedEvent_Destrukturiert_IdentitaetGeschwaerzt_RestBleibt()
    {
        _logger.Information("Ereignis {@Event}", AmbiguousEvent);

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);

        var structure = Assert.IsType<StructureValue>(Assert.Single(_sink.Events).Properties["Event"]);
        var props = structure.Properties.ToDictionary(p => p.Name, p => p.Value);
        Assert.Equal(@"D:\Shares\Finance\Report.xlsx", ((ScalarValue)props["DisplayPath"]).Value);
        Assert.Equal(0.5, ((ScalarValue)props["CorrelationConfidence"]).Value);
    }

    [Fact]
    public void SecurityAuditEvent_Destrukturiert_IdentitaetGeschwaerzt()
    {
        _logger.Information("Security {@Audit}", new SecurityAuditEvent(4663, @"D:\Shares\a.txt", 0x2, Alice, T0));

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains("4663", output, StringComparison.Ordinal);
    }

    [Fact]
    public void Sammlung_VonSubjekten_WirdGeschwaerzt()
    {
        _logger.Information("Kandidaten {@Candidates}", new[] { Alice, Bob });

        AssertNoIdentity(RenderSingle());
    }

    [Theory]
    [InlineData(@"LAB\alice")]
    [InlineData(@"lab.local\alice")]
    [InlineData("S-1-5-21-1-2-3-1001")]
    public void RoherString_MitIdentitaet_WirdGeschwaerzt(string value)
    {
        _logger.Information("Benutzer {User}", value);

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Fact]
    public void SidImFliesstext_WirdErsetzt_RestBleibt()
    {
        _logger.Information("Zugriff von {Text}", "Benutzer S-1-5-21-1-2-3-1001 hat zugegriffen");

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains($"Benutzer {IdentityRedaction.Placeholder} hat zugegriffen", output, StringComparison.Ordinal);
    }

    [Fact]
    public void Identitaet_AusLogContext_WirdGeschwaerzt()
    {
        var logger = new LoggerConfiguration()
            .Enrich.FromLogContext()
            .WithIdentityRedaction()
            .WriteTo.Sink(_sink)
            .CreateLogger();

        using (Serilog.Context.LogContext.PushProperty("Account", @"LAB\alice"))
            logger.Information("Kontext");

        AssertNoIdentity(RenderSingle());
    }

    [Fact]
    public void Pfad_SubjectId_UndWellKnownSid_BleibenUnveraendert()
    {
        _logger.Information("Pfad {Path} Subjekt {SubjectId} System {System}",
            @"D:\Shares\Finance\Report.xlsx", 42L, "S-1-5-18");

        var props = Assert.Single(_sink.Events).Properties;
        Assert.Equal(@"D:\Shares\Finance\Report.xlsx", ((ScalarValue)props["Path"]).Value);
        Assert.Equal(42L, ((ScalarValue)props["SubjectId"]).Value);
        Assert.Equal("S-1-5-18", ((ScalarValue)props["System"]).Value);
    }

    [Theory]
    [InlineData(@"\\fs01\Finance")]
    [InlineData(@"Finance\Q1\Bericht.docx")]
    [InlineData(@"C:\Temp")]
    public void UncUndRelativePfade_BleibenUnveraendert(string path)
    {
        _logger.Information("Freigabe {Share}", path);

        Assert.Equal(path, ((ScalarValue)Assert.Single(_sink.Events).Properties["Share"]).Value);
    }

    [Theory]
    [InlineData(@"LAB\alice smith")]
    [InlineData(@"LAB\o'brien")]
    [InlineData(@"LAB\alice#1")]
    [InlineData(@"MÜLLER-AG\jörg")]
    [InlineData(@"ÄRZTE\alice")]
    [InlineData("alice@lab.local")]
    [InlineData("ALICE.MUELLER@AP-ARCHITEKTEN.LOCAL")]
    public void DomainUserUndUpn_VarianteFormen_WerdenGeschwaerzt(string value)
    {
        _logger.Information("Wert {Value}", value);

        var output = RenderSingle();
        Assert.DoesNotContain("alice", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("brien", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("jörg", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("j\\u00F6rg", output, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Mail an alice.mueller@ap-architekten.local versendet")]
    [InlineData(@"Benutzer MÜLLER-AG\alice, Freigabe Finance")]
    public void UpnUndDomainUserImFliesstext_WerdenGeschwaerzt(string text)
    {
        _logger.Information("Hinweis {Text}", text);

        var value = (string)((ScalarValue)Assert.Single(_sink.Events).Properties["Text"]).Value!;
        Assert.DoesNotContain("alice", value, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(IdentityRedaction.Placeholder, value, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("User")]
    [InlineData("userName")]
    [InlineData("ACCOUNT")]
    [InlineData("Sid")]
    [InlineData("subject")]
    public void IdentitaetsbenanntesProperty_WirdVollstaendigGeschwaerzt(string name)
    {
        _logger.Information("Wert {" + name + "}", "alice");

        var value = ((ScalarValue)Assert.Single(_sink.Events).Properties[name]).Value;
        Assert.Equal(IdentityRedaction.Placeholder, value);
    }

    [Fact]
    public void IdentitaetsbenanntesFeld_InStruktur_WirdGeschwaerzt()
    {
        _logger.Information("Anmeldung {@Login}", new { UserName = "alice", Workstation = "PC01" });

        var output = RenderSingle();
        Assert.DoesNotContain("alice", output, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("PC01", output, StringComparison.Ordinal);
    }

    private static LogEventPropertyValue DictEntry(LogEventPropertyValue dict, string key) =>
        Assert.IsType<DictionaryValue>(dict).Elements[new ScalarValue(key)];

    private static LogEventPropertyValue Field(LogEventPropertyValue structure, string name) =>
        Assert.IsType<StructureValue>(structure).Properties.Single(p => p.Name == name).Value;

    private static void AssertPlaceholder(LogEventPropertyValue value) =>
        Assert.Equal(IdentityRedaction.Placeholder, Assert.IsType<ScalarValue>(value).Value);

    [Fact]
    public void Dictionary_IdentitaetsbenannterSchluessel_SkalarWirdGeschwaerzt()
    {
        _logger.Information("Daten {Map}", new Dictionary<string, string> { ["UserName"] = "x", ["Ort"] = "y" });

        var map = Assert.Single(_sink.Events).Properties["Map"];
        AssertPlaceholder(DictEntry(map, "UserName"));
        Assert.Equal("y", ((ScalarValue)DictEntry(map, "Ort")).Value);
    }

    [Fact]
    public void Dictionary_IdentitaetsbenannterSchluessel_SequenzWirdGeschwaerzt()
    {
        _logger.Information("Daten {Map}", new Dictionary<string, string[]> { ["user"] = ["a", "b"] });

        AssertPlaceholder(DictEntry(Assert.Single(_sink.Events).Properties["Map"], "user"));
    }

    [Fact]
    public void Struktur_IdentitaetsbenanntesFeld_VerschachteltesObjektWirdGeschwaerzt()
    {
        _logger.Information("Daten {@Data}", new { Sid = new { Value = "abc", Rid = 1001 }, Path = "p" });

        var data = Assert.Single(_sink.Events).Properties["Data"];
        AssertPlaceholder(Field(data, "Sid"));
        Assert.Equal("p", ((ScalarValue)Field(data, "Path")).Value);
    }

    [Fact]
    public void Struktur_InListe_IdentitaetsbenanntesFeldWirdGeschwaerzt()
    {
        _logger.Information("Daten {@Data}",
            new { Items = new[] { new { Account = new { Name = "x" }, Id = 1 } } });

        var items = Assert.IsType<SequenceValue>(Field(Assert.Single(_sink.Events).Properties["Data"], "Items"));
        var item = Assert.Single(items.Elements);
        AssertPlaceholder(Field(item, "Account"));
        Assert.Equal(1, ((ScalarValue)Field(item, "Id")).Value);
    }

    [Fact]
    public void TopLevel_IdentitaetsbenanntesProperty_SequenzWirdGeschwaerzt()
    {
        _logger.Information("Daten {@User}", new List<string> { "a", "b" });

        AssertPlaceholder(Assert.Single(_sink.Events).Properties["User"]);
    }

    [Theory]
    [InlineData("s-1-5-21-1-2-3-1001")]
    [InlineData("userS-1-5-21-1-2-3-1001")]
    [InlineData("S-1-5-21-1-2-3-1001_alt")]
    public void Sid_Kleinschreibung_UndAngeklebt_WirdGeschwaerzt(string text)
    {
        _logger.Information("Hinweis {Text}", text);

        var output = RenderSingle();
        Assert.DoesNotContain("1-2-3-1001", output, StringComparison.Ordinal);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Fact]
    public void Dictionary_KollidierendeGeschwaerzteSchluessel_FailClosed()
    {
        var map = new Dictionary<string, int>
        {
            [IdentityRedaction.Placeholder + "#2"] = 1,
            [@"LAB\alice"] = 2,
            [@"LAB\bob"] = 3,
        };

        _logger.Information("Zuordnung {Map}", map);

        var output = RenderSingle();
        AssertNoIdentity(output);
        var dict = Assert.IsType<DictionaryValue>(Assert.Single(_sink.Events).Properties["Map"]);
        Assert.Equal(3, dict.Elements.Count);
    }

    /// <summary>
    /// Serilog stringifiziert fremde Typen schon beim Erfassen; ein Enricher kann aber rohe Objekte als
    /// <see cref="ScalarValue"/> anhängen, die erst der Sink per ToString() rendert.
    /// </summary>
    private Logger LoggerWithRawScalar(string name, object value) => new LoggerConfiguration()
        .Enrich.With(new AddPropertyEnricher(name, new ScalarValue(value)))
        .WithIdentityRedaction()
        .WriteTo.Sink(_sink)
        .CreateLogger();

    [Fact]
    public void FremderSkalarTyp_ToStringMitIdentitaet_WirdGeschwaerzt()
    {
        LoggerWithRawScalar("Owner", new Opaque(@"LAB\alice S-1-5-21-1-2-3-1001")).Information("Besitzer");

        var output = RenderSingle();
        AssertNoIdentity(output);
        Assert.Contains(IdentityRedaction.Placeholder, output, StringComparison.Ordinal);
    }

    [Fact]
    public void FremderSkalarTyp_ToStringWirft_WirdPlatzhalter()
    {
        LoggerWithRawScalar("Owner", new ThrowingToString()).Information("Pfad {Path}", @"D:\Shares\a.txt");

        var props = Assert.Single(_sink.Events).Properties;
        Assert.Equal(IdentityRedaction.Placeholder, ((ScalarValue)props["Owner"]).Value);
        Assert.Equal(@"D:\Shares\a.txt", ((ScalarValue)props["Path"]).Value);
    }

    [Fact]
    public void SichereSkalare_BleibenTypisiert()
    {
        var id = Guid.NewGuid();
        _logger.Information("{Id} {On} {Action} {Flag} {Amount}", id, T0, FileAction.Update, true, 1.5m);

        var props = Assert.Single(_sink.Events).Properties;
        Assert.Equal(id, ((ScalarValue)props["Id"]).Value);
        Assert.Equal(T0, ((ScalarValue)props["On"]).Value);
        Assert.Equal(FileAction.Update, ((ScalarValue)props["Action"]).Value);
        Assert.Equal(true, ((ScalarValue)props["Flag"]).Value);
        Assert.Equal(1.5m, ((ScalarValue)props["Amount"]).Value);
    }

    [Fact]
    public void FehlerImEnricher_SchwaerztAlleProperties_FailClosed()
    {
        var logger = new LoggerConfiguration()
            .Enrich.With(new AddPropertyEnricher("Broken", new ThrowingValue()))
            .WithIdentityRedaction()
            .WriteTo.Sink(_sink)
            .CreateLogger();

        logger.Information("Benutzer {Text} Pfad {Path}", "alice", @"D:\Shares\a.txt");

        var props = Assert.Single(_sink.Events).Properties;
        Assert.Equal(3, props.Count);
        Assert.All(props.Values, v => Assert.Equal(IdentityRedaction.Placeholder, ((ScalarValue)v).Value));
    }

    private sealed class Opaque(string text)
    {
        public override string ToString() => text;
    }

    private sealed class ThrowingToString
    {
        public override string ToString() => throw new InvalidOperationException("ToString schlägt fehl");
    }

    /// <summary>Unbekannter Property-Werttyp, dessen Darstellung scheitert.</summary>
    private sealed class ThrowingValue : LogEventPropertyValue
    {
        public override void Render(TextWriter output, string? format = null, IFormatProvider? formatProvider = null) =>
            throw new InvalidOperationException("Render schlägt fehl");
    }

    private sealed class AddPropertyEnricher(string name, LogEventPropertyValue value) : ILogEventEnricher
    {
        public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory) =>
            logEvent.AddOrUpdateProperty(new LogEventProperty(name, value));
    }

    private sealed class CollectingSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];

        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }
}
