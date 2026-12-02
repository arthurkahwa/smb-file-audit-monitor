using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.Shared.Tests.Data;

/// <summary>
/// Testdoppel für eine <c>SqlException</c> (die sich nicht direkt erzeugen lässt): trägt Nummer, Status, Klasse und
/// Prozedur über <see cref="ISqlErrorDetails"/>. Der Meldungstext steht bewusst für mögliche Klaridentitäten.
/// </summary>
internal sealed class FakeSqlException(int number, byte state = 1, byte @class = 16, string? procedure = null,
    string message = @"Anmeldung für LAB\alice (alice@lab.local) fehlgeschlagen") : Exception(message), ISqlErrorDetails
{
    public int Number { get; } = number;
    public byte State { get; } = state;
    public byte Class { get; } = @class;
    public string? Procedure { get; } = procedure;
}

/// <summary>SQL-Fehlerangaben fürs Log (Issue #48): Nummer, Status, Klasse, Prozedur und Hinweis – nie Meldungstext.</summary>
public sealed class SqlErrorDescriptionTests
{
    [Fact]
    public void Format_NenntNummerStatusKlasseUndProzedur()
    {
        var text = SqlErrorDescription.Format(new SqlErrorDetails(1934, 1, 16, "usp_Watcher_Register"));

        Assert.Contains("SQL-Fehler 1934", text, StringComparison.Ordinal);
        Assert.Contains("Status 1", text, StringComparison.Ordinal);
        Assert.Contains("Klasse 16", text, StringComparison.Ordinal);
        Assert.Contains("Prozedur usp_Watcher_Register", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Format_OhneProzedur_LaesstProzedurWeg()
    {
        var text = SqlErrorDescription.Format(new SqlErrorDetails(18456, 8, 14, null));

        Assert.Contains("SQL-Fehler 18456", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Prozedur", text, StringComparison.Ordinal);
    }

    public static TheoryData<int> KnownNumbers()
    {
        var data = new TheoryData<int> { 1934, 18456 };
        for (var n = 50001; n <= 50012; n++)
            data.Add(n);
        return data;
    }

    [Theory]
    [MemberData(nameof(KnownNumbers))]
    public void BekannteNummern_HabenDeutschenHinweis_DerImTextErscheint(int number)
    {
        var hint = SqlErrorDescription.Hint(number);

        Assert.False(string.IsNullOrWhiteSpace(hint));
        Assert.Contains(hint, SqlErrorDescription.Format(new SqlErrorDetails(number, 1, 16, null)), StringComparison.Ordinal);
    }

    [Fact]
    public void Hinweis1934_NenntQuotedIdentifier()
    {
        Assert.Contains("QUOTED_IDENTIFIER", SqlErrorDescription.Hint(1934), StringComparison.Ordinal);
    }

    [Fact]
    public void Hinweis50011_NenntRoleWatcher()
    {
        Assert.Contains("role_watcher", SqlErrorDescription.Hint(50011), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(547)]
    [InlineData(50999)]
    [InlineData(0)]
    public void UnbekannteNummer_OhneHinweis(int number)
    {
        Assert.Null(SqlErrorDescription.Hint(number));
    }

    [Fact]
    public void Describe_SqlFehler_OhneMeldungstext()
    {
        var text = SqlErrorDescription.Describe(new FakeSqlException(50011, 1, 16, "usp_Watcher_Heartbeat"));

        Assert.Contains("SQL-Fehler 50011", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_Heartbeat", text, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Anmeldung für", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Describe_AndereAusnahme_NurTypname()
    {
        Assert.Equal("TimeoutException", SqlErrorDescription.Describe(new TimeoutException(@"LAB\alice")));
    }

    [Fact]
    public void Describe_InnereSqlAusnahme_WirdGefunden_AeussererTypBleibtSichtbar()
    {
        var text = SqlErrorDescription.Describe(new InvalidOperationException("x", new FakeSqlException(1934)));

        Assert.StartsWith("InvalidOperationException", text, StringComparison.Ordinal);
        Assert.Contains("SQL-Fehler 1934", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Describe_AggregateException_FindetSqlFehler()
    {
        var text = SqlErrorDescription.Describe(new AggregateException(new IOException(), new FakeSqlException(18456, 8, 14)));

        Assert.Contains("SQL-Fehler 18456", text, StringComparison.Ordinal);
        Assert.Contains("Status 8", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Find_OhneSqlFehler_Null()
    {
        Assert.Null(SqlErrorDescription.Find(new InvalidOperationException("x", new IOException())));
    }
}
