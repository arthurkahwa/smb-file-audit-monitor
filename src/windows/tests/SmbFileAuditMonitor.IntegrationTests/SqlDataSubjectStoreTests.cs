using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Integrationstests für <c>DataSubjects</c> (Spec 10.1).</summary>
[Collection(SqlCollection.Name)]
public class SqlDataSubjectStoreTests(SqlServerFixture db)
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly SqlDataSubjectStore _sut = new(db.ConnectionString);

    private static string NewKey() => Guid.NewGuid().ToString("N");
    private static SubjectIdentity Identity(string user = @"LAB\alice") => new("S-1-5-21-1-2-3-1001", user);

    [Fact]
    public async Task FindId_ReserviertesUnknown_IstVorhanden()
    {
        var id = await _sut.FindIdAsync(SubjectPseudonymizer.UnknownSubjectKey, CancellationToken.None);

        Assert.NotNull(id);
    }

    [Fact]
    public async Task GetMany_LiefertNurVorhandeneSubjekteInEinerAbfrage()
    {
        var admin = new SqlDataSubjectAdminStore(db.ConnectionString);
        var a = await _sut.UpsertAsync(NewKey(), Identity(@"LAB\anna.many"), T0, CancellationToken.None);
        var b = await _sut.UpsertAsync(NewKey(), Identity(@"LAB\ben.many"), T0, CancellationToken.None);

        var many = await admin.GetManyAsync([a, b, long.MaxValue], CancellationToken.None);

        Assert.Equal(2, many.Count);
        Assert.Equal(@"LAB\anna.many", many[a].UserName);
        Assert.False(many.ContainsKey(long.MaxValue));
        Assert.Empty(await admin.GetManyAsync([], CancellationToken.None));
    }

    [Fact]
    public async Task ListActive_NennetAktiveSubjekteMitNamen()
    {
        var admin = new SqlDataSubjectAdminStore(db.ConnectionString);
        var id = await _sut.UpsertAsync(NewKey(), Identity(@"LAB\carla.active"), T0, CancellationToken.None);

        var list = await admin.ListActiveAsync(5000, CancellationToken.None);

        Assert.Contains(list, s => s.Id == id && s.UserName == @"LAB\carla.active");
        Assert.All(list, s => Assert.Null(s.ErasedOn));
    }

    [Fact]
    public async Task FindId_UnbekannterSchluessel_Null()
    {
        Assert.Null(await _sut.FindIdAsync(NewKey(), CancellationToken.None));
    }

    [Fact]
    public async Task Upsert_Neu_LegtZeileMitIdentitaetAn()
    {
        var key = NewKey();
        var who = Identity();

        var id = await _sut.UpsertAsync(key, who, T0, CancellationToken.None);

        Assert.Equal(id, await _sut.FindIdAsync(key, CancellationToken.None));
        Assert.Equal(who.UserName, await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(who.Sid, await db.ScalarAsync<string>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT FirstSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
    }

    [Fact]
    public async Task Upsert_Vorhanden_GleicheId_LastSeenVor_FirstSeenBleibt_NieRueckwaerts()
    {
        var key = NewKey();
        var id = await _sut.UpsertAsync(key, Identity(), T0, CancellationToken.None);

        Assert.Equal(id, await _sut.UpsertAsync(key, Identity(@"LAB\alice.neu"), T0.AddDays(1), CancellationToken.None));
        await _sut.UpsertAsync(key, Identity(@"LAB\alice.neu"), T0.AddHours(1), CancellationToken.None);

        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT FirstSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(T0.AddDays(1), await db.ScalarAsync<DateTime>("SELECT LastSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(@"LAB\alice.neu", await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
    }

    [Fact]
    public async Task Upsert_Parallel_GleicherSchluessel_GenauEineZeile()
    {
        var key = NewKey();

        var ids = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(_ => _sut.UpsertAsync(key, Identity(), T0, CancellationToken.None)));

        Assert.Single(ids.Distinct());
        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.DataSubjects WHERE SubjectKey = @k", ("@k", key)));
    }

    [Fact]
    public async Task Upsert_GeschreddertesSubjekt_StelltIdentitaetNichtWiederHer()
    {
        var key = NewKey();
        var id = await _sut.UpsertAsync(key, Identity(), T0, CancellationToken.None);
        await db.ScalarAsync<int>(
            "UPDATE dbo.DataSubjects SET UserName = NULL, DisplayName = NULL, Sid = NULL, ErasedOn = SYSUTCDATETIME() WHERE Id = @id; SELECT 0",
            ("@id", id));

        Assert.Equal(id, await _sut.UpsertAsync(key, Identity(), T0.AddDays(1), CancellationToken.None));

        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
    }
}
