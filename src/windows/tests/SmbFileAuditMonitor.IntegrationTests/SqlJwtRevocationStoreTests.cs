using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>JWT-Sperrliste gegen das echte Schema (Issue #71): Speichern, Laden, Überschreiben und Aufräumen.</summary>
[Collection(SqlCollection.Name)]
public class SqlJwtRevocationStoreTests(SqlServerFixture db)
{
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);

    private static string Unique(string prefix) => prefix + Guid.NewGuid().ToString("N");

    [Fact]
    public async Task Sperren_werden_gespeichert_und_geladen()
    {
        var store = new SqlJwtRevocationStore(db.ConnectionString);
        var jti = Unique("jti-");
        var user = Unique("anna");

        await store.AddAsync(new JwtRevocation(JwtRevocationKind.Token, jti, Now, Now.AddHours(8)), CancellationToken.None);
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.User, user, Now, Now.AddHours(24)), CancellationToken.None);

        var loaded = await store.LoadActiveAsync(Now, CancellationToken.None);
        Assert.Contains(new JwtRevocation(JwtRevocationKind.Token, jti, Now, Now.AddHours(8)), loaded);
        Assert.Contains(new JwtRevocation(JwtRevocationKind.User, user.ToUpperInvariant(), Now, Now.AddHours(24)), loaded);
    }

    [Fact]
    public async Task Erneute_Sperre_ist_idempotent_und_verlaengert_nur()
    {
        var store = new SqlJwtRevocationStore(db.ConnectionString);
        var user = Unique("bert");

        await store.AddAsync(new JwtRevocation(JwtRevocationKind.User, user, Now, Now.AddHours(24)), CancellationToken.None);
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.User, user.ToUpperInvariant(), Now.AddHours(1), Now.AddHours(25)), CancellationToken.None);

        var key = user.ToUpperInvariant();
        var rows = (await store.LoadActiveAsync(Now, CancellationToken.None)).Where(r => r.Key == key).ToList();
        Assert.Equal(new JwtRevocation(JwtRevocationKind.User, key, Now.AddHours(1), Now.AddHours(25)), Assert.Single(rows));
    }

    [Fact]
    public async Task Abgelaufene_Sperren_werden_beim_Laden_geloescht()
    {
        var store = new SqlJwtRevocationStore(db.ConnectionString);
        var jti = Unique("alt-");
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.Token, jti, Now, Now.AddMinutes(5)), CancellationToken.None);

        var loaded = await store.LoadActiveAsync(Now.AddMinutes(10), CancellationToken.None);

        Assert.DoesNotContain(loaded, r => r.Key == jti);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.JwtRevocations WHERE RevocationKey = @k", ("@k", jti)));
    }

    [Fact]
    public async Task Neustart_der_Sperrliste_laedt_Sperren_aus_der_Datenbank()
    {
        var store = new SqlJwtRevocationStore(db.ConnectionString);
        var jti = Unique("jti-");
        var time = new FixedTime(Now);
        using (var before = new JwtRevocationList(store, time, Microsoft.Extensions.Logging.Abstractions.NullLogger<JwtRevocationList>.Instance))
        {
            await before.RevokeAsync(jti, time.GetUtcNow().AddHours(1), CancellationToken.None);
        }

        using var after = new JwtRevocationList(new SqlJwtRevocationStore(db.ConnectionString), time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<JwtRevocationList>.Instance);

        Assert.True(await after.IsRevokedAsync(jti, "olaf", time.GetUtcNow(), CancellationToken.None));
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
