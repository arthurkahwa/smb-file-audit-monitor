using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Whitelist-Validierung der Abfrageparameter des Ereignisprotokolls (Issue #26).</summary>
public sealed class EventFilterParserTests
{
    private static (bool Ok, EventFilter? Filter, string? Error) Parse(params (string Key, string Value)[] q)
    {
        var dict = q.ToDictionary(x => x.Key, x => new StringValues(x.Value));
        var ok = EventFilterParser.TryParse(new QueryCollection(dict), out var filter, out var error);
        return (ok, filter, error);
    }

    [Fact]
    public void Ohne_Parameter_gelten_Standardwerte()
    {
        var (ok, f, _) = Parse();

        Assert.True(ok);
        Assert.Equal(EventFilterParser.DefaultPageSize, f!.PageSize);
        Assert.Null(f.ServerId);
        Assert.Null(f.BeforeId);
    }

    // Jede Zuordnung, die die Engine schreibt, muss filterbar sein (#50: Inferred)
    public static TheoryData<string> Zuordnungen =>
        new(Enum.GetNames<SmbFileAuditMonitor.Shared.CollectionEngine.AttributionState>());

    [Theory]
    [MemberData(nameof(Zuordnungen))]
    public void Jede_Zuordnung_der_Engine_ist_filterbar(string zuordnung)
    {
        var (ok, f, _) = Parse(("attribution", zuordnung));

        Assert.True(ok);
        Assert.Equal(zuordnung, f!.AttributionState);
    }

    [Fact]
    public void Alle_Filter_werden_uebernommen()
    {
        var (ok, f, _) = Parse(("serverId", "3"), ("shareId", "4"), ("action", "Delete"), ("attribution", "NoSubject"),
            ("from", "2026-01-01T00:00:00Z"), ("to", "2026-01-02T00:00:00Z"), ("subjectId", "42"), ("before", "900"), ("pageSize", "25"));

        Assert.True(ok);
        Assert.Equal(3, f!.ServerId);
        Assert.Equal(4, f.ShareId);
        Assert.Equal("Delete", f.Action);
        Assert.Equal("NoSubject", f.AttributionState);
        Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), f.FromUtc);
        Assert.Equal(new DateTime(2026, 1, 2, 0, 0, 0, DateTimeKind.Utc), f.ToUtc);
        Assert.Equal(42, f.SubjectId);
        Assert.Equal(900, f.BeforeId);
        Assert.Equal(25, f.PageSize);
    }

    [Fact]
    public void Seitengroesse_wird_auf_das_Maximum_gekappt()
    {
        var (ok, f, _) = Parse(("pageSize", "1000000"));

        Assert.True(ok);
        Assert.Equal(EventFilterParser.MaxPageSize, f!.PageSize);
    }

    [Theory]
    [InlineData("pageSize", "0")]
    [InlineData("pageSize", "-5")]
    [InlineData("pageSize", "abc")]
    [InlineData("serverId", "0")]
    [InlineData("serverId", "x")]
    [InlineData("shareId", "-1")]
    [InlineData("subjectId", "0")]
    [InlineData("before", "-1")]
    [InlineData("action", "DropTable")]
    [InlineData("action", "delete'OR1=1--")]
    [InlineData("attribution", "Unbekannt")]
    [InlineData("from", "gestern")]
    [InlineData("to", "32.13.2026")]
    public void Ungueltige_Werte_werden_abgelehnt(string key, string value)
    {
        var (ok, f, error) = Parse((key, value));

        Assert.False(ok);
        Assert.Null(f);
        Assert.False(string.IsNullOrWhiteSpace(error));
        Assert.DoesNotContain(value, error, StringComparison.Ordinal); // keine Eingabe im Fehlertext
    }

    [Fact]
    public void Von_nach_Bis_wird_abgelehnt()
    {
        var (ok, _, _) = Parse(("from", "2026-02-01T00:00:00Z"), ("to", "2026-01-01T00:00:00Z"));

        Assert.False(ok);
    }

    [Fact]
    public void Mehrfachwerte_werden_abgelehnt()
    {
        var q = new QueryCollection(new Dictionary<string, StringValues> { ["action"] = new(["Create", "Delete"]) });

        Assert.False(EventFilterParser.TryParse(q, out _, out _));
    }

    [Fact]
    public void Zeitangabe_ohne_Zone_gilt_als_UTC()
    {
        var (ok, f, _) = Parse(("from", "2026-01-01T08:00:00"));

        Assert.True(ok);
        Assert.Equal(DateTimeKind.Utc, f!.FromUtc!.Value.Kind);
        Assert.Equal(8, f.FromUtc.Value.Hour);
    }
}
